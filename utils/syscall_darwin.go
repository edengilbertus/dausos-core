// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package utils

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/surfshark/dausos-core/log"
	"golang.org/x/sys/unix"
)

const sockOptNetServiceTypeBE = 0

// SetupTUN prepares given FD to work as tunnel.
// Returns duplicate FD of given TUN FD and an error if exists.
func SetupTUN(fd int) (int, error) {
	if fd <= 0 {
		return 0, fmt.Errorf("a valid tun file descriptor must be provided, got %d", fd)
	}

	dupFd, err := newTunDup(fd)
	if err != nil {
		return 0, err
	}

	if err = tuneTun(dupFd); err != nil {
		_ = unix.Close(dupFd)
		return 0, err
	}

	return dupFd, nil
}

func newTunDup(fd int) (int, error) {
	dupFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("dup tun fd: %w", err)
	}

	if err = unix.SetNonblock(dupFD, true); err != nil {
		_ = unix.Close(dupFD)

		return 0, fmt.Errorf("set non block: %w", err)
	}

	return dupFD, nil
}

func tuneTun(fd int) error {
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_NOSIGPIPE, 1); err != nil {
		return fmt.Errorf("no sig pipe: %w", err)
	}

	return unix.SetsockoptInt(
		fd,
		unix.SOL_SOCKET,
		unix.SO_NET_SERVICE_TYPE,
		sockOptNetServiceTypeBE,
	)
}

func TuneUDPConn(c *net.UDPConn, cb func(fd int) bool) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}

	return TuneRawConn(raw, cb)
}

func TuneRawConn(rc syscall.RawConn, cb func(fd int) bool) error {
	var tuneErr error

	if err := rc.Control(func(fd uintptr) {
		tuneErr = TuneConnFD(int(fd), cb)
	}); err != nil {
		return err
	}

	return tuneErr
}

func TuneConnFD(fd int, cb func(fd int) bool) error {
	if !cb(fd) {
		return errors.New("socket callback failed")
	}

	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_NOSIGPIPE, 1); err != nil {
		log.Debug(fmt.Sprintf("no sig pipe: %v", err))
	}

	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_NET_SERVICE_TYPE, sockOptNetServiceTypeBE); err != nil {
		log.Debug(fmt.Sprintf("net service type: %v", err))
	}

	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TOS, 0); err != nil {
		log.Debug(fmt.Sprintf("ip tos: %v", err))
	}

	return nil
}
