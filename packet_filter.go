// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"fmt"
	"net/netip"
)

const (
	ipv4Version      = 4
	ipv4MinHeaderLen = 20
	ipv4SrcAddrStart = 12
	ipv4SrcAddrEnd   = 16
)

// packetFilter lets through only IPv4 packets and, when it has a source,
// only those sent from that address.
type packetFilter struct {
	src *[4]byte
}

// newSourcePacketFilter builds a filter for the address part of an IPv4 CIDR.
func newSourcePacketFilter(addrCIDR string) (packetFilter, error) {
	prefix, err := netip.ParsePrefix(addrCIDR)
	if err != nil {
		return packetFilter{}, fmt.Errorf("client address: %w", err)
	}

	if !prefix.Addr().Is4() {
		return packetFilter{}, fmt.Errorf("client address %s: only IPv4 is supported", prefix.Addr())
	}

	src := prefix.Addr().As4()

	return packetFilter{src: &src}, nil
}

// accept reports whether a packet may enter the tunnel.
func (f packetFilter) accept(packet []byte) bool {
	if len(packet) < ipv4MinHeaderLen || packet[0]>>4 != ipv4Version {
		return false
	}

	return f.src == nil || [4]byte(packet[ipv4SrcAddrStart:ipv4SrcAddrEnd]) == *f.src
}
