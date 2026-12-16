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

const (
	defaultSocketBufferSize = 524288 // 512KB per socket
	defaultTunnelOpenPath   = "/dev/net/tun"
)

var ErrNotMultiQueue = errors.New("existing TUN device is not multi-queue")

// SetupTUN prepares given FD to work as tunnel.
// If fd <= 0, a new TUN is created with the given name.
// Otherwise, a duplicate FD of given TUN FD is created.
func SetupTUN(fd int, name string, addrCIDR string, mtu int) (int, error) {
	if fd <= 0 {
		return newTun(name, addrCIDR, mtu)
	}

	dupFd, err := newTunDup(fd)
	if err != nil {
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

// newTun opens or creates a TUN device with IFF_MULTI_QUEUE and returns a new queue FD.
// Call this repeatedly with the same name to obtain additional FDs (queues).
// The interface is configured (addrCIDR, mtu, up) idempotently on each call.
func newTun(name, addrCIDR string, mtu int) (int, error) {
	fd, err := openTunFD(name, true /* multiQueue */)
	if err != nil {
		return 0, err
	}

	// If configuration fails, close fd to avoid leaking resources.
	if err = configureInterface(name, addrCIDR, mtu); err != nil {
		_ = unix.Close(fd)
		return 0, err
	}

	return fd, nil
}

func openTunFD(name string, multiQueue bool) (int, error) {
	fd, err := unix.Open(defaultTunnelOpenPath, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", defaultTunnelOpenPath, err)
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return 0, fmt.Errorf("interface name %q: %w", name, err)
	}

	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if multiQueue {
		flags |= unix.IFF_MULTI_QUEUE
	}

	ifr.SetUint16(flags)

	// Attach/create device
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EBUSY) {
			return 0, fmt.Errorf("ioctl(TUNSETIFF %s): %w", name, ErrNotMultiQueue)
		}
		return 0, fmt.Errorf("ioctl(TUNSETIFF %s): %w", name, err)
	}

	return fd, nil
}

func TuneUDPConn(c *net.UDPConn, cb func(fd int) bool) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return fmt.Errorf("get rc: %w", err)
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

	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, defaultSocketBufferSize); err != nil {
		log.Debug(fmt.Sprintf("set rcv buf: %v", err))
	}

	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, defaultSocketBufferSize); err != nil {
		log.Debug(fmt.Sprintf("set snd buf: %v", err))
	}

	return nil
}

func configureInterface(name, addrCIDR string, mtu int) error {
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}

	defer func() {
		_ = unix.Close(sock)
	}()

	ip, nw, err := net.ParseCIDR(addrCIDR)
	if err != nil {
		return fmt.Errorf("parse CIDR: %w", err)
	}

	ip4 := ip.To4()
	if ip4 == nil {
		return fmt.Errorf("only IPv4 supported")
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return fmt.Errorf("interface name %q: %w", name, err)
	}

	if err = ifr.SetInet4Addr(ip4); err != nil {
		return err
	}

	if err = unix.IoctlIfreq(sock, unix.SIOCSIFADDR, ifr); err != nil {
		return fmt.Errorf("SIOCSIFADDR %s: %w", name, err)
	}

	if err = ifr.SetInet4Addr(nw.Mask); err != nil {
		return err
	}

	if err = unix.IoctlIfreq(sock, unix.SIOCSIFNETMASK, ifr); err != nil {
		return fmt.Errorf("SIOCSIFNETMASK %s: %w", name, err)
	}

	if mtu > 0 {
		ifr.SetUint32(uint32(mtu))

		if err = unix.IoctlIfreq(sock, unix.SIOCSIFMTU, ifr); err != nil {
			return fmt.Errorf("SIOCSIFMTU %s: %w", name, err)
		}
	}

	ifr.SetUint32(10000)

	if err = unix.IoctlIfreq(sock, unix.SIOCSIFTXQLEN, ifr); err != nil {
		return fmt.Errorf("SIOCSIFTXQLEN %s: %w", name, err)
	}

	if err = unix.IoctlIfreq(sock, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("SIOCGIFFLAGS %s: %w", name, err)
	}

	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP | unix.IFF_RUNNING)

	if err = unix.IoctlIfreq(sock, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("SIOCSIFFLAGS %s: %w", name, err)
	}

	return nil
}
