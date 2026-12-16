// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"sync/atomic"

	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-crypto/encryption"
)

type TransporterDecrypt struct {
	fp        *ChanPool
	tun       TUN
	conns     []Conn
	connReadC <-chan *Frame

	encryption atomic.Pointer[encryption.Receive]

	filter packetFilter

	rx atomic.Uint64

	closed atomic.Bool
	doneC  chan struct{}
}

func newTransporterDecrypt(
	fp *ChanPool,
	tun TUN,
	conns []Conn,
	connReadC <-chan *Frame,
	encryption *encryption.Receive,
	filter packetFilter,
) *TransporterDecrypt {
	t := &TransporterDecrypt{
		fp:        fp,
		tun:       tun,
		conns:     conns,
		connReadC: connReadC,
		filter:    filter,
		doneC:     make(chan struct{}),
	}

	t.encryption.Store(encryption)

	return t
}

func (t *TransporterDecrypt) Work() {
	go func() {
		for {
			select {
			case <-t.doneC:
				log.Debug("Stopped TransporterDecrypt worker")
				return
			case f := <-t.connReadC:
				plain, err := t.encryption.Load().Decrypt(f.b, f.n)
				if err == nil {
					t.conns[f.recvConnIdx].SetWriteAddr(f.addr) // client: no-op; server: records the sender

					if t.filter.accept(plain) {
						_, _ = t.tun.Write(plain)
						t.rx.Add(uint64(f.n))
					}
				}

				t.fp.Put(f)
			}
		}
	}()
}

func (t *TransporterDecrypt) Reconfigure(e *encryption.Receive) {
	if e != nil {
		t.encryption.Store(e)
	}
}

func (t *TransporterDecrypt) Close() {
	if old := t.closed.Swap(true); old {
		return
	}

	close(t.doneC)
}
