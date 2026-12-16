// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build (!linux && !windows) || android

package core

import (
	"errors"
	"net"
)

// Stub
func newConnServer(
	_ *ChanPool,
	_ *net.UDPAddr,
	_ int,
	_ string,
	_ chan *Frame,
) (Conn, error) {
	return nil, errors.New("server mode not supported for this OS")
}
