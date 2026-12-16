// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/surfshark/dausos-crypto/encryption"
)

var (
	clientWireAddr = netip.MustParseAddrPort("198.51.100.7:40000")
	otherWireAddr  = netip.MustParseAddrPort("203.0.113.9:50000")
)

// encryptSide is a running TransporterEncrypt with a fake socket behind it.
type encryptSide struct {
	t        *TransporterEncrypt
	tunReadC chan *Frame
	conn     *fakeConn
}

func newEncryptSide(t *testing.T, send *encryption.Send) *encryptSide {
	t.Helper()

	s := &encryptSide{
		tunReadC: make(chan *Frame, 16),
		conn:     newFakeConn(),
	}

	s.t = newTransporterEncrypt(NewChanPool(4, 1500), s.tunReadC, s.conn, send, testMTU)
	s.t.Work()
	t.Cleanup(s.t.Close)

	return s
}

// encrypt pushes packet in as if it was read from the TUN and returns what reached the socket.
func (s *encryptSide) encrypt(t *testing.T, packet []byte) []byte {
	t.Helper()

	s.tunReadC <- frameOf(packet)

	return s.conn.next(t).b
}

// decryptSide is a running TransporterDecrypt with a fake TUN and fake sockets.
type decryptSide struct {
	t         *TransporterDecrypt
	connReadC chan *Frame
	tun       *fakeTUN
	conns     []*fakeConn
}

func newDecryptSide(t *testing.T, recv *encryption.Receive, filter packetFilter, connCount int) *decryptSide {
	t.Helper()

	s := &decryptSide{
		connReadC: make(chan *Frame, 16),
		tun:       newFakeTUN(),
	}

	conns := make([]Conn, connCount)
	for i := range conns {
		c := newFakeConn()
		s.conns = append(s.conns, c)
		conns[i] = c
	}

	s.t = newTransporterDecrypt(NewChanPool(4, 1500), s.tun, conns, s.connReadC, recv, filter)
	s.t.Work()
	t.Cleanup(s.t.Close)

	return s
}

// deliver pushes wire in as if it was read from socket connIdx, sent by from.
func (s *decryptSide) deliver(wire []byte, from netip.AddrPort, connIdx int) {
	f := frameOf(wire)
	f.addr = from
	f.recvConnIdx = connIdx

	s.connReadC <- f
}

// expectOnly checks that the next TUN write is want and that nothing else was
// written before it. The worker handles frames in order, so delivering a good
// packet after a bad one and calling expectOnly proves the bad one was dropped.
func (s *decryptSide) expectOnly(t *testing.T, want []byte) {
	t.Helper()

	if got := s.tun.next(t); !bytes.Equal(got, want) {
		t.Fatalf("TUN got %d bytes %x, want %d bytes %x", len(got), got, len(want), want)
	}
}

func TestTransportersRoundTrip(t *testing.T) {
	t.Parallel()

	directions := []struct {
		name           string
		senderIsServer bool
	}{
		{"client to server", false},
		{"server to client", true},
	}

	for _, ta := range testAlgorithms {
		for _, td := range directions {
			t.Run(ta.name+"/"+td.name, func(t *testing.T) {
				t.Parallel()

				secret := testSecret(1)
				send := newTestSend(t, ta.alg, td.senderIsServer, secret)
				enc := newEncryptSide(t, send)
				dec := newDecryptSide(t, newTestReceive(t, ta.alg, !td.senderIsServer, secret), packetFilter{}, 1)

				ns, ov := send.GetNonceAndOverheadSizes()

				small := ipv4{src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: 40000, dport: 53}.bytes()
				full := ipv4{
					src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: 40000, dport: 53,
					payload: bytes.Repeat([]byte{0xAB}, testMTU-ipv4MinHeaderLen-2*portSize),
				}.bytes()

				if len(full) != testMTU {
					t.Fatalf("full packet is %d bytes, want %d", len(full), testMTU)
				}

				var wireBytes uint64

				// The small packet goes last: the encrypt buffer is reused, so
				// it must not carry anything over from the full one.
				for _, packet := range [][]byte{small, full, small} {
					wire := enc.encrypt(t, packet)

					if want := ns + len(packet) + ov; len(wire) != want {
						t.Fatalf("wire packet is %d bytes, want %d", len(wire), want)
					}

					if bytes.Contains(wire, packet[:ipv4MinHeaderLen]) {
						t.Fatal("wire packet contains the plaintext header")
					}

					dec.deliver(wire, clientWireAddr, 0)
					dec.expectOnly(t, packet)

					wireBytes += uint64(len(wire))
				}

				waitFor(t, "tx counter", func() bool { return enc.t.tx.Load() == wireBytes })
				waitFor(t, "rx counter", func() bool { return dec.t.rx.Load() == wireBytes })
			})
		}
	}
}

// Nothing that fails authentication may reach the TUN, move the return
// address or count as received.
func TestDecryptDropsInvalidPackets(t *testing.T) {
	t.Parallel()

	const alg = encryption.AlgorithmAES256GCM

	secret := testSecret(1)
	packet := ipv4{src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: 40000, dport: 53}.bytes()
	good := seal(newTestSend(t, alg, false, secret), packet)

	tampered := bytes.Clone(good)
	tampered[len(tampered)-1] ^= 0x01

	tamperedNonce := bytes.Clone(good)
	tamperedNonce[0] ^= 0x01

	for _, tc := range []struct {
		name string
		wire []byte
	}{
		{"tampered ciphertext", tampered},
		{"tampered nonce", tamperedNonce},
		{"wrong secret", seal(newTestSend(t, alg, false, testSecret(2)), packet)},
		{"wrong direction", seal(newTestSend(t, alg, true, secret), packet)},
		{"truncated", good[:len(good)-1]},
		{"shorter than a nonce", good[:4]},
		{"empty", nil},
		{"garbage", bytes.Repeat([]byte{0xFF}, 100)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			send := newTestSend(t, alg, false, secret)
			dec := newDecryptSide(t, newTestReceive(t, alg, true, secret), packetFilter{}, 1)

			dec.deliver(tc.wire, otherWireAddr, 0)

			sentinel := seal(send, packet)
			dec.deliver(sentinel, clientWireAddr, 0)
			dec.expectOnly(t, packet)

			waitFor(t, "rx counter", func() bool { return dec.t.rx.Load() == uint64(len(sentinel)) })

			if got := dec.conns[0].writeAddrs(); len(got) != 1 || got[0] != clientWireAddr {
				t.Fatalf("return addresses %v, want only %v", got, clientWireAddr)
			}
		})
	}
}

func TestDecryptDropsReplay(t *testing.T) {
	t.Parallel()

	const alg = encryption.AlgorithmAES256GCM

	secret := testSecret(1)
	send := newTestSend(t, alg, false, secret)
	dec := newDecryptSide(t, newTestReceive(t, alg, true, secret), packetFilter{}, 1)

	first := ipv4{src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: 1, dport: 53}.bytes()
	second := ipv4{src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: 2, dport: 53}.bytes()

	wire := seal(send, first)

	dec.deliver(wire, clientWireAddr, 0)
	dec.expectOnly(t, first)

	// The same wire packet again, from an attacker's address.
	dec.deliver(wire, otherWireAddr, 0)

	dec.deliver(seal(send, second), clientWireAddr, 0)
	dec.expectOnly(t, second)

	for _, addr := range dec.conns[0].writeAddrs() {
		if addr != clientWireAddr {
			t.Fatalf("a replayed packet moved the return address to %v", addr)
		}
	}
}

// Rekey: after Reconfigure on both sides traffic flows on the new key and the
// old key is no longer accepted.
func TestTransportersRekey(t *testing.T) {
	t.Parallel()

	const alg = encryption.AlgorithmAES256GCM

	oldSecret, newSecret := testSecret(1), testSecret(2)
	oldSend := newTestSend(t, alg, false, oldSecret)

	enc := newEncryptSide(t, oldSend)
	dec := newDecryptSide(t, newTestReceive(t, alg, true, oldSecret), packetFilter{}, 1)

	before := ipv4{src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: 1, dport: 53}.bytes()
	after := ipv4{src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: 2, dport: 53}.bytes()

	dec.deliver(enc.encrypt(t, before), clientWireAddr, 0)
	dec.expectOnly(t, before)

	// A nil config must leave the current key in place.
	enc.t.Reconfigure(nil)
	dec.t.Reconfigure(nil)

	dec.deliver(enc.encrypt(t, before), clientWireAddr, 0)
	dec.expectOnly(t, before)

	enc.t.Reconfigure(newTestSend(t, alg, false, newSecret))
	dec.t.Reconfigure(newTestReceive(t, alg, true, newSecret))

	// A packet still sealed with the old key is dropped.
	dec.deliver(seal(oldSend, before), clientWireAddr, 0)

	wire := enc.encrypt(t, after)
	dec.deliver(wire, clientWireAddr, 0)
	dec.expectOnly(t, after)

	// The new key really is in use on the wire, not just accepted.
	if _, err := newTestReceive(t, alg, true, oldSecret).Decrypt(bytes.Clone(wire), len(wire)); err == nil {
		t.Fatal("packet sent after rekey still opens with the old secret")
	}
}

// Only IPv4 packets are forwarded, and the server forwards only those whose
// inner source is the session's client.
func TestDecryptPacketFilter(t *testing.T) {
	t.Parallel()

	const alg = encryption.AlgorithmAES256GCM

	secret := testSecret(1)

	filter, err := newSourcePacketFilter("10.0.0.2/32")
	if err != nil {
		t.Fatalf("newSourcePacketFilter: %v", err)
	}

	allowed := ipv4{src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: 40000, dport: 53}.bytes()

	ipv6 := make([]byte, 60)
	ipv6[0] = 6 << 4
	copy(ipv6[ipv4SrcAddrStart:], []byte{10, 0, 0, 2}) // looks right at the IPv4 offsets

	for _, tc := range []struct {
		name  string
		inner []byte
	}{
		{"another client's address", ipv4{src: "10.0.0.3", dst: "1.1.1.1", proto: protocolUDP, sport: 40000, dport: 53}.bytes()},
		{"the server's address", ipv4{src: "10.0.0.1", dst: "1.1.1.1", proto: protocolUDP, sport: 40000, dport: 53}.bytes()},
		{"client address as destination only", ipv4{src: "1.1.1.1", dst: "10.0.0.2", proto: protocolUDP, sport: 53, dport: 40000}.bytes()},
		{"ipv6", ipv6},
		{"shorter than an IPv4 header", allowed[:ipv4MinHeaderLen-1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			send := newTestSend(t, alg, false, secret)
			dec := newDecryptSide(t, newTestReceive(t, alg, true, secret), filter, 1)

			dec.deliver(seal(send, tc.inner), clientWireAddr, 0)

			sentinel := seal(send, allowed)
			dec.deliver(sentinel, clientWireAddr, 0)
			dec.expectOnly(t, allowed)

			// Dropped packets are not counted as received.
			waitFor(t, "rx counter", func() bool { return dec.t.rx.Load() == uint64(len(sentinel)) })
		})
	}

	t.Run("without a source any IPv4 packet gets through", func(t *testing.T) {
		t.Parallel()

		send := newTestSend(t, alg, true, secret)
		dec := newDecryptSide(t, newTestReceive(t, alg, false, secret), packetFilter{}, 1)

		other := ipv4{src: "10.0.0.3", dst: "1.1.1.1", proto: protocolUDP, sport: 40000, dport: 53}.bytes()

		dec.deliver(seal(send, ipv6), clientWireAddr, 0)
		dec.deliver(seal(send, nil), clientWireAddr, 0)
		dec.deliver(seal(send, other), clientWireAddr, 0)
		dec.expectOnly(t, other)
	})
}

// The server answers on the address the last authenticated packet of a stream
// came from, and only authenticated packets may change it.
func TestDecryptLearnsReturnAddress(t *testing.T) {
	t.Parallel()

	const alg = encryption.AlgorithmAES256GCM

	secret := testSecret(1)
	send := newTestSend(t, alg, false, secret)

	filter, err := newSourcePacketFilter("10.0.0.2/32")
	if err != nil {
		t.Fatalf("newSourcePacketFilter: %v", err)
	}

	dec := newDecryptSide(t, newTestReceive(t, alg, true, secret), filter, 2)

	packet := ipv4{src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: 40000, dport: 53}.bytes()
	roamedAddr := netip.MustParseAddrPort("198.51.100.99:41000")

	// Stream 1: a packet from the client.
	dec.deliver(seal(send, packet), clientWireAddr, 1)
	dec.expectOnly(t, packet)

	// Stream 1: garbage from somewhere else must not take the stream over.
	dec.deliver(bytes.Repeat([]byte{0xFF}, 100), otherWireAddr, 1)

	// Stream 0: a keepalive. It is empty, so nothing goes to the TUN, but it
	// is authenticated, so the server learns where to answer.
	keepalive := seal(send, nil)
	dec.deliver(keepalive, roamedAddr, 0)

	sentinel := seal(send, packet)
	dec.deliver(sentinel, clientWireAddr, 1)
	dec.expectOnly(t, packet)

	if got, want := dec.conns[1].writeAddrs(), []netip.AddrPort{clientWireAddr, clientWireAddr}; !equalAddrs(got, want) {
		t.Errorf("stream 1 return addresses %v, want %v", got, want)
	}

	if got, want := dec.conns[0].writeAddrs(), []netip.AddrPort{roamedAddr}; !equalAddrs(got, want) {
		t.Errorf("stream 0 return addresses %v, want %v", got, want)
	}

	// The keepalive is not counted: rx is traffic that reached the TUN.
	wantRx := uint64(2 * len(sentinel))
	waitFor(t, "rx counter", func() bool { return dec.t.rx.Load() == wantRx })
}

func equalAddrs(a, b []netip.AddrPort) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}
