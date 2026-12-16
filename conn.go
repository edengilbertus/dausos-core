// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import "net/netip"

type Conn interface {
	StartReading(n int)
	Close() error
	Write(b []byte) (int, error)
	SetWriteAddr(addr netip.AddrPort) // server only
	Reconnect(addr string) error      // client only
}
