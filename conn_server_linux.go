// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build linux && !android

package core

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-core/utils"
)

type ConnServer struct {
	fp    *ChanPool
	readC chan *Frame
	conn  *net.UDPConn
	idx   int

	clientAddr atomic.Pointer[netip.AddrPort]

	doneC     chan struct{}
	closeOnce sync.Once
}

func newConnServer(
	fp *ChanPool,
	listenAddr *net.UDPAddr,
	idx int,
	bindIfName string,
	rc chan *Frame,
) (*ConnServer, error) {
	conn, err := net.ListenUDP("udp", listenAddr)
	if err != nil {
		return nil, err
	}

	if err = utils.TuneUDPConn(conn, func(fd int) bool {
		if bindIfName == "" {
			return true
		}

		if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, bindIfName); err != nil {
			log.Error(fmt.Sprintf("bind to device %s: %v", bindIfName, err))

			return false
		}

		return true
	}); err != nil {
		_ = conn.Close()

		return nil, fmt.Errorf("tune udp conn: %w", err)
	}

	c := &ConnServer{
		fp:    fp,
		conn:  conn,
		idx:   idx,
		readC: rc,
		doneC: make(chan struct{}),
	}

	c.clientAddr.Store(&netip.AddrPort{})

	return c, nil
}

func (c *ConnServer) StartReading(n int) {
	for range n {
		go func() {
			var err error
			for {
				f := c.fp.Get()

				f.n, f.addr, err = c.conn.ReadFromUDPAddrPort(f.b)
				if err != nil {
					c.fp.Put(f)

					if errors.Is(err, net.ErrClosed) {
						log.Debug("Stopped CONN reader (reason - closed)")
						return
					}

					continue
				}

				f.recvConnIdx = c.idx

				select {
				case <-c.doneC:
					log.Debug("Stopped CONN reader")
					c.fp.Put(f)

					return
				case c.readC <- f:
				}
			}
		}()
	}
}

func (c *ConnServer) Write(b []byte) (int, error) {
	return c.conn.WriteToUDPAddrPort(b, *c.clientAddr.Load())
}

func (c *ConnServer) Close() error {
	c.closeOnce.Do(func() {
		close(c.doneC)
		_ = c.conn.Close()
	})

	return nil
}

func (c *ConnServer) SetWriteAddr(clientAddr netip.AddrPort) {
	if current := c.clientAddr.Load(); *current == clientAddr {
		return
	}

	c.clientAddr.Store(new(clientAddr))
}

func (c *ConnServer) Reconnect(_ string) error {
	return errors.New("reconnect not supported on a server connection")
}
