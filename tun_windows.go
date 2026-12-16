// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build windows

package core

import "github.com/surfshark/dausos-core/kernel"

// tunHandle carries the dausos.sys adapter for the default device.
// The caller creates the adapter and keeps it for routing, logs, and release.
type tunHandle struct {
	tunnel *kernel.Tunnel
}

// NewTunHandle returns the TUN handle accepted by the default device.
// A nil tunnel returns a nil handle.
func NewTunHandle(tunnel *kernel.Tunnel) TunHandle {
	if tunnel == nil {
		return nil
	}

	return &tunHandle{tunnel: tunnel}
}
