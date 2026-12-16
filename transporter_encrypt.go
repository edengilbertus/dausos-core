// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"sync/atomic"

	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-crypto/encryption"
)

type TransporterEncrypt struct {
	fp       *ChanPool
	tunReadC <-chan *Frame
	conn     Conn

	encryption atomic.Pointer[encryption.Send]

	encryptedBuf []byte

	tx atomic.Uint64

	closed atomic.Bool
	doneC  chan struct{}
}

func newTransporterEncrypt(
	fp *ChanPool,
	tunReadC <-chan *Frame,
	conn Conn,
	encryption *encryption.Send,
	mtu int,
) *TransporterEncrypt {
	ns, ov := encryption.GetNonceAndOverheadSizes()

	t := &TransporterEncrypt{
		fp:           fp,
		tunReadC:     tunReadC,
		conn:         conn,
		doneC:        make(chan struct{}),
		encryptedBuf: make([]byte, ns, ns+mtu+ov),
	}

	t.encryption.Store(encryption)

	return t
}

func (t *TransporterEncrypt) Work() {
	go func() {
		for {
			select {
			case <-t.doneC:
				log.Debug("Stopped TransporterEncrypt worker")
				return
			case f := <-t.tunReadC:
				t.handleFrame(f)
			}
		}
	}()
}

func (t *TransporterEncrypt) Reconfigure(e *encryption.Send) {
	if e != nil {
		t.encryption.Store(e)
	}
}

func (t *TransporterEncrypt) Close() {
	if old := t.closed.Swap(true); old {
		return
	}

	close(t.doneC)
}

// handleFrame encrypts f and writes it to this worker's connection.
func (t *TransporterEncrypt) handleFrame(f *Frame) {
	t.encryptedBuf = t.encryption.Load().Encrypt(t.encryptedBuf, f.b, f.n)

	t.fp.Put(f)

	n, _ := t.conn.Write(t.encryptedBuf)
	t.tx.Add(uint64(n))
}
