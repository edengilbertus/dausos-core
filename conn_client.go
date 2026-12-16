// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/surfshark/dausos-core/utils"
)

type ConnClient struct {
	conn  atomic.Pointer[net.UDPConn]
	fp    *ChanPool
	readC chan *Frame

	serverAddr string
	callbackFn func(fd int) bool

	doneC     chan struct{}
	closeOnce sync.Once
}

func newClientConn(
	serverAddr *net.UDPAddr,
	cb func(fd int) bool,
	fp *ChanPool,
	rc chan *Frame,
) (*ConnClient, error) {
	d := net.Dialer{
		Control: func(_, _ string, rc syscall.RawConn) error {
			return utils.TuneRawConn(rc, cb)
		},
		Timeout: 5 * time.Second,
	}

	conn, err := d.Dial("udp", serverAddr.String())
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}

	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("expected UDPConn; got %T", conn)
	}

	c := &ConnClient{
		readC:      rc,
		serverAddr: serverAddr.String(),
		callbackFn: cb,
		doneC:      make(chan struct{}),
		fp:         fp,
	}

	c.conn.Store(udpConn)

	return c, nil
}

func (c *ConnClient) StartReading(n int) {
	conn := c.conn.Load()

	for range n {
		go func() {
			var err error
			for {
				f := c.fp.Get()

				f.n, err = conn.Read(f.b)
				if err != nil {
					c.fp.Put(f)

					if errors.Is(err, net.ErrClosed) {
						return
					}

					continue
				}

				select {
				case <-c.doneC:
					c.fp.Put(f)

					return
				case c.readC <- f:
				}
			}
		}()
	}
}

func (c *ConnClient) Read(b []byte) (int, error) {
	return c.conn.Load().Read(b)
}

func (c *ConnClient) Write(b []byte) (int, error) {
	return c.conn.Load().Write(b)
}

func (c *ConnClient) Close() error {
	c.closeOnce.Do(func() {
		close(c.doneC)
		_ = c.conn.Load().Close()
	})

	return nil
}

func (c *ConnClient) SetWriteAddr(_ netip.AddrPort) {}

func (c *ConnClient) Reconnect(serverAddr string) error {
	d := net.Dialer{
		Control: func(_, _ string, rc syscall.RawConn) error {
			return utils.TuneRawConn(rc, c.callbackFn)
		},
		Timeout: 5 * time.Second,
	}

	if serverAddr != "" {
		c.serverAddr = serverAddr
	}

	conn, err := d.Dial("udp", c.serverAddr)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}

	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()

		return fmt.Errorf("expected UDPConn; got %T", conn)
	}

	_ = c.conn.Swap(udpConn).Close()

	return nil
}
