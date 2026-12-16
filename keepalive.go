// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-crypto/encryption"
)

// keepalive sends an empty encrypted packet on every client connection.
//
// The server authenticates the packet, records where it came from as that
// stream's return address, and writes nothing to its TUN. A keepalive therefore
// opens the stream's NAT mapping and tells the server where to answer, without
// any traffic from the tunnel.
//
// One goroutine does all the sending, so keepalives never overlap. It restarts
// the timer after every send, so a forced keepalive pushes the next timed one a
// full interval away.
//
// A nil keepalive does nothing.
type keepalive struct {
	conns    []Conn
	interval time.Duration

	encryption atomic.Pointer[keepaliveEncryption]

	fireC chan struct{}

	doneC     chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

func newKeepalive(conns []Conn, enc *encryption.Send, seconds int) *keepalive {
	k := &keepalive{
		conns:    conns,
		interval: time.Duration(seconds) * time.Second,
		fireC:    make(chan struct{}, 1),
		doneC:    make(chan struct{}),
	}

	k.encryption.Store(newKeepaliveEncryption(enc))

	return k
}

// keepaliveEncryption is the send encryption with a buffer sized for it.
type keepaliveEncryption struct {
	send *encryption.Send
	buf  []byte
}

func newKeepaliveEncryption(send *encryption.Send) *keepaliveEncryption {
	ns, ov := send.GetNonceAndOverheadSizes()

	return &keepaliveEncryption{
		send: send,
		buf:  make([]byte, ns, ns+ov),
	}
}

func (k *keepalive) Work() {
	if k == nil {
		return
	}

	k.startOnce.Do(func() {
		go k.work()
	})
}

func (k *keepalive) Fire() {
	if k == nil {
		return
	}

	select {
	case k.fireC <- struct{}{}:
	default:
	}
}

func (k *keepalive) Reconfigure(e *encryption.Send) {
	if k != nil && e != nil {
		k.encryption.Store(newKeepaliveEncryption(e))
	}
}

func (k *keepalive) Close() {
	if k == nil {
		return
	}

	k.closeOnce.Do(func() {
		close(k.doneC)
	})
}

func (k *keepalive) work() {
	var (
		timer *time.Timer
		tickC <-chan time.Time
	)

	if k.interval > 0 {
		timer = time.NewTimer(k.interval)
		defer timer.Stop()

		tickC = timer.C
	}

	for {
		select {
		case <-k.doneC:
			log.Debug("Stopped keepalive worker")
			return
		case <-k.fireC:
		case <-tickC:
		}

		k.send()

		if timer != nil {
			timer.Reset(k.interval)
		}
	}
}

// send writes one keepalive to every connection.
func (k *keepalive) send() {
	e := k.encryption.Load()

	for _, conn := range k.conns {
		_, _ = conn.Write(e.send.Encrypt(e.buf, nil, 0))
	}
}
