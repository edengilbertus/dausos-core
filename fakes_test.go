// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/surfshark/dausos-crypto/encryption"
)

const (
	testMTU     = 1400
	testTimeout = 5 * time.Second
)

var testAlgorithms = []struct {
	name string
	alg  encryption.Algorithm
}{
	{"aegis256x2", encryption.AlgorithmAEGIS256x2},
	{"chacha20poly1305", encryption.AlgorithmChaCha20Poly1305},
	{"aes256gcm", encryption.AlgorithmAES256GCM},
}

// testSecret returns a 32-byte secret filled with seed.
func testSecret(seed byte) []byte {
	return bytes.Repeat([]byte{seed}, 32)
}

func newTestSend(t *testing.T, alg encryption.Algorithm, server bool, secret []byte) *encryption.Send {
	t.Helper()

	s, err := encryption.NewSend(alg, server, secret)
	if err != nil {
		t.Fatalf("NewSend: %v", err)
	}

	return s
}

func newTestReceive(t *testing.T, alg encryption.Algorithm, server bool, secret []byte) *encryption.Receive {
	t.Helper()

	r, err := encryption.NewReceive(alg, server, secret)
	if err != nil {
		t.Fatalf("NewReceive: %v", err)
	}

	return r
}

// seal encrypts plain into a fresh buffer, the way a peer would put it on the wire.
func seal(send *encryption.Send, plain []byte) []byte {
	ns, ov := send.GetNonceAndOverheadSizes()

	return send.Encrypt(make([]byte, ns, ns+len(plain)+ov), plain, len(plain))
}

// fakeWrite is one Write call seen by a fakeConn.
type fakeWrite struct {
	b  []byte
	at time.Time
}

// fakeConn is an in-memory Conn. It records what core writes to the socket
// and which return addresses core sets.
type fakeConn struct {
	writes chan fakeWrite

	mux   sync.Mutex
	addrs []netip.AddrPort
}

func newFakeConn() *fakeConn {
	return &fakeConn{writes: make(chan fakeWrite, 64)}
}

func (c *fakeConn) StartReading(int)       {}
func (c *fakeConn) Close() error           { return nil }
func (c *fakeConn) Reconnect(string) error { return nil }

func (c *fakeConn) Write(b []byte) (int, error) {
	c.writes <- fakeWrite{b: bytes.Clone(b), at: time.Now()}

	return len(b), nil
}

func (c *fakeConn) SetWriteAddr(addr netip.AddrPort) {
	c.mux.Lock()
	defer c.mux.Unlock()

	c.addrs = append(c.addrs, addr)
}

func (c *fakeConn) writeAddrs() []netip.AddrPort {
	c.mux.Lock()
	defer c.mux.Unlock()

	return append([]netip.AddrPort(nil), c.addrs...)
}

// next returns the next write, failing the test if none arrives.
func (c *fakeConn) next(t *testing.T) fakeWrite {
	t.Helper()

	select {
	case w := <-c.writes:
		return w
	case <-time.After(testTimeout):
		t.Fatal("timed out waiting for a conn write")

		return fakeWrite{}
	}
}

// fakeTUN is an in-memory TUN. The test feeds packets into in, as the OS
// would, and reads what core wrote from out.
type fakeTUN struct {
	in  chan []byte
	out chan []byte

	closed    chan struct{}
	closeOnce sync.Once
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{
		in:     make(chan []byte, 64),
		out:    make(chan []byte, 64),
		closed: make(chan struct{}),
	}
}

func (t *fakeTUN) Read(b []byte) (int, error) {
	select {
	case p := <-t.in:
		return copy(b, p), nil
	case <-t.closed:
		return 0, os.ErrClosed
	}
}

func (t *fakeTUN) Write(b []byte) (int, error) {
	t.out <- bytes.Clone(b)

	return len(b), nil
}

func (t *fakeTUN) Close() error {
	t.closeOnce.Do(func() { close(t.closed) })

	return nil
}

func (t *fakeTUN) StopReading(error) bool { return true }

// next returns the next packet written to the TUN, failing the test if none arrives.
func (t *fakeTUN) next(tb *testing.T) []byte {
	tb.Helper()

	select {
	case p := <-t.out:
		return p
	case <-time.After(testTimeout):
		tb.Fatal("timed out waiting for a TUN write")

		return nil
	}
}

// nextFrame returns the next frame on c, failing the test if none arrives.
func nextFrame(t *testing.T, c <-chan *Frame) *Frame {
	t.Helper()

	select {
	case f := <-c:
		return f
	case <-time.After(testTimeout):
		t.Fatal("timed out waiting for a frame")

		return nil
	}
}

// waitFor polls cond until it holds, failing the test if it never does.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(testTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}

		time.Sleep(time.Millisecond)
	}
}

// ipv4 describes a test IPv4 packet.
type ipv4 struct {
	src, dst     string
	proto        byte
	sport, dport uint16
	options      int // bytes of IP options, a multiple of 4
	payload      []byte
}

// bytes builds the packet: IPv4 header, options, 4 bytes of ports (or of
// anything, for protocols without ports), then the payload.
func (p ipv4) bytes() []byte {
	hdrLen := ipv4MinHeaderLen + p.options
	b := make([]byte, hdrLen+2*portSize+len(p.payload))

	b[0] = ipv4Version<<4 | byte(hdrLen/4)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[8] = 64 // TTL
	b[ipv4ProtocolOffset] = p.proto

	src := netip.MustParseAddr(p.src).As4()
	dst := netip.MustParseAddr(p.dst).As4()
	copy(b[ipv4SrcAddrStart:], src[:])
	copy(b[ipv4DstAddrOffset:], dst[:])

	binary.BigEndian.PutUint16(b[hdrLen:], p.sport)
	binary.BigEndian.PutUint16(b[hdrLen+portSize:], p.dport)
	copy(b[hdrLen+2*portSize:], p.payload)

	return b
}

// frameOf returns a pooled-size frame holding packet.
func frameOf(packet []byte) *Frame {
	f := &Frame{b: make([]byte, 1500)}
	f.n = copy(f.b, packet)

	return f
}
