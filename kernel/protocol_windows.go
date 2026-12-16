// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build windows

// Package kernel drives the Dausos Windows driver (dausos.sys) from Go, over
// its control device.
//
// The structs here mirror include/dausos_protocol.h byte for byte; the size
// assertions at the bottom fail the build if they drift.
package kernel

import (
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	KeyBytes      = 32
	NonceBytes    = 12
	TagBytes      = 16
	FrameOverhead = NonceBytes + TagBytes
	PortSlots     = 16
	MTULimit      = 1500

	controlDevicePath = `\\.\DausosControl`
)

// Apply names the fields of TunnelConfig the driver should act on.
type Apply uint32

const (
	ApplyKey Apply = 1 << iota
	ApplyServer
	ApplyPorts
	ApplyKeepalive
)

// SockaddrInet mirrors SOCKADDR_INET: a 28-byte union of sockaddr_in and
// sockaddr_in6. The port field is ignored by the driver.
type SockaddrInet [28]byte

// Set fills the address from ip, choosing the family from its length.
func (s *SockaddrInet) Set(ip net.IP) {
	*s = SockaddrInet{}
	if v4 := ip.To4(); v4 != nil {
		s[0] = byte(windows.AF_INET)
		copy(s[4:8], v4)
		return
	}
	s[0] = byte(windows.AF_INET6)
	copy(s[8:24], ip.To16())
}

// TunnelConfig is what DAUSOS_IOCTL_CONFIGURE takes. Tunnel is filled in by
// the library.
type TunnelConfig struct {
	Tunnel    uint64
	Apply     Apply
	PortCount uint32
	Ports     [PortSlots]uint16
	Server    SockaddrInet
	TxKey     [KeyBytes]byte // seals client to server
	RxKey     [KeyBytes]byte // opens server to client

	// KeepaliveSeconds is how often the driver sends an empty frame on every
	// socket; 0 means no timer. The driver also sends one when it is
	// activated, after it has rebuilt the sockets and when the system resumes
	// from sleep.
	KeepaliveSeconds uint32
}

type Counters struct {
	SentBytes     uint64 // wire bytes: nonce, ciphertext and tag
	ReceivedBytes uint64 // wire bytes: nonce, ciphertext and tag
}

// TunnelStatus is what DAUSOS_IOCTL_STATUS returns. The key is never returned.
type TunnelStatus struct {
	Tunnel    uint64
	Active    uint32
	HasKey    uint32
	PortCount uint32
	Ports     [PortSlots]uint16
	Server    SockaddrInet
	Counters  Counters
}

type activation struct {
	Tunnel   uint64
	Active   uint32
	Reserved uint32
}

// CTL_CODE(0xDA05, 0x900 + n, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
const (
	ioctlBase      = 0xDA05<<16 | 3<<14
	ioctlConfigure = ioctlBase | 0x901<<2
	ioctlStatus    = ioctlBase | 0x902<<2
	ioctlActivate  = ioctlBase | 0x903<<2
)

// Layout pins against dausos_protocol.h as compiled by MSVC. The structs are
// all fixed-width fields, so x64 and ARM64 share one layout.
var (
	_ [144 - unsafe.Sizeof(TunnelConfig{})]struct{}
	_ [unsafe.Sizeof(TunnelConfig{}) - 144]struct{}
	_ [96 - unsafe.Sizeof(TunnelStatus{})]struct{}
	_ [unsafe.Sizeof(TunnelStatus{}) - 96]struct{}
	_ [16 - unsafe.Sizeof(activation{})]struct{}
	_ [unsafe.Sizeof(activation{}) - 16]struct{}
)
