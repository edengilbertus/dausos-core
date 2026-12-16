// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"bytes"
	"testing"
	"time"

	"github.com/surfshark/dausos-crypto/encryption"
)

const keepaliveAlg = encryption.AlgorithmAES256GCM

// newTestKeepalive returns a keepalive over n fake conns. interval replaces
// the whole-second interval so timer tests stay fast.
func newTestKeepalive(t *testing.T, n int, secret []byte, interval time.Duration) (*keepalive, []*fakeConn) {
	t.Helper()

	fakes := make([]*fakeConn, n)
	conns := make([]Conn, n)

	for i := range fakes {
		fakes[i] = newFakeConn()
		conns[i] = fakes[i]
	}

	k := newKeepalive(conns, newTestSend(t, keepaliveAlg, false, secret), 0)
	k.interval = interval
	t.Cleanup(k.Close)

	return k, fakes
}

// expectKeepalive checks that wire is what the server expects of a keepalive:
// it authenticates and carries no payload.
func expectKeepalive(t *testing.T, recv *encryption.Receive, wire []byte) {
	t.Helper()

	plain, err := recv.Decrypt(bytes.Clone(wire), len(wire))
	if err != nil {
		t.Fatalf("keepalive does not authenticate: %v", err)
	}

	if len(plain) != 0 {
		t.Fatalf("keepalive carries %d bytes of payload, want none", len(plain))
	}
}

func expectNoWrites(t *testing.T, conns []*fakeConn, wait time.Duration) {
	t.Helper()

	time.Sleep(wait)

	for i, c := range conns {
		if n := len(c.writes); n != 0 {
			t.Fatalf("conn %d got %d unexpected keepalives", i, n)
		}
	}
}

// A forced keepalive goes out once on every connection. With no interval
// configured nothing else is ever sent.
func TestKeepaliveFire(t *testing.T) {
	t.Parallel()

	secret := testSecret(1)
	k, conns := newTestKeepalive(t, 3, secret, 0)
	recv := newTestReceive(t, keepaliveAlg, true, secret)

	k.Work()
	expectNoWrites(t, conns, 50*time.Millisecond)

	for range 2 {
		k.Fire()

		for _, c := range conns {
			expectKeepalive(t, recv, c.next(t).b)
		}
	}

	expectNoWrites(t, conns, 50*time.Millisecond)
}

func TestKeepaliveTimer(t *testing.T) {
	t.Parallel()

	const interval = 50 * time.Millisecond

	secret := testSecret(1)
	k, conns := newTestKeepalive(t, 2, secret, interval)
	recv := newTestReceive(t, keepaliveAlg, true, secret)

	start := time.Now()
	k.Work()

	last := start

	for range 3 {
		w := conns[0].next(t)
		expectKeepalive(t, recv, w.b)
		expectKeepalive(t, recv, conns[1].next(t).b)

		if gap := w.at.Sub(last); gap < interval {
			t.Fatalf("keepalive sent %v after the previous one, want at least %v", gap, interval)
		}

		last = w.at
	}
}

// A forced keepalive pushes the next timed one a full interval away.
func TestKeepaliveFireRestartsTimer(t *testing.T) {
	t.Parallel()

	const interval = 300 * time.Millisecond

	k, conns := newTestKeepalive(t, 1, testSecret(1), interval)

	start := time.Now()
	k.Work()

	time.Sleep(interval / 2)
	k.Fire()

	forced := conns[0].next(t)
	if forced.at.Sub(start) >= interval {
		t.Skip("machine too slow: the timer fired before the forced keepalive")
	}

	timed := conns[0].next(t)
	if gap := timed.at.Sub(forced.at); gap < interval {
		t.Fatalf("timed keepalive came %v after the forced one, want at least %v", gap, interval)
	}
}

// After a rekey keepalives must be sealed with the new key, or the server
// drops them and the NAT mapping is lost.
func TestKeepaliveReconfigure(t *testing.T) {
	t.Parallel()

	oldSecret, newSecret := testSecret(1), testSecret(2)
	k, conns := newTestKeepalive(t, 1, oldSecret, 0)

	k.Work()

	k.Reconfigure(nil) // must keep the current key
	k.Fire()
	expectKeepalive(t, newTestReceive(t, keepaliveAlg, true, oldSecret), conns[0].next(t).b)

	k.Reconfigure(newTestSend(t, keepaliveAlg, false, newSecret))
	k.Fire()

	wire := conns[0].next(t).b
	expectKeepalive(t, newTestReceive(t, keepaliveAlg, true, newSecret), wire)

	if _, err := newTestReceive(t, keepaliveAlg, true, oldSecret).Decrypt(bytes.Clone(wire), len(wire)); err == nil {
		t.Fatal("keepalive sent after rekey still opens with the old secret")
	}
}

// The server device has no keepalive and calls every method on a nil one.
func TestKeepaliveNil(t *testing.T) {
	t.Parallel()

	var k *keepalive

	k.Work()
	k.Fire()
	k.Reconfigure(newTestSend(t, keepaliveAlg, false, testSecret(1)))
	k.Close()
}

func TestKeepaliveCloseTwice(t *testing.T) {
	t.Parallel()

	k, _ := newTestKeepalive(t, 1, testSecret(1), 0)

	k.Work()
	k.Work()
	k.Close()
	k.Close()
}
