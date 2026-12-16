// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package core

import (
	"errors"
	"os"

	"github.com/surfshark/dausos-core/utils"
	"golang.org/x/sys/unix"
)

type tunnel struct {
	f *os.File
}

func newNativeTunnel(h *tunHandle, addrCIDR string, mtu int) (*tunnel, error) {
	fd, err := utils.SetupTUN(h.FD, h.IfName, addrCIDR, mtu)
	if err != nil {
		return nil, err
	}

	return &tunnel{
		f: os.NewFile(uintptr(fd), h.IfName),
	}, nil
}

func (t *tunnel) Read(b []byte) (int, error) {
	return t.f.Read(b)
}

func (t *tunnel) Write(b []byte) (int, error) {
	return t.f.Write(b)
}

func (t *tunnel) Close() error {
	_ = t.f.Close()

	return nil
}

func (t *tunnel) StopReading(err error) bool {
	return errors.Is(err, os.ErrClosed) ||
		errors.Is(err, unix.EBADFD) ||
		errors.Is(err, unix.EIO)
}
