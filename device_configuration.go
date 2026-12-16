// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package core

import (
	"errors"
	"fmt"

	"github.com/surfshark/dausos-core/utils"
	"github.com/surfshark/dausos-crypto/encryption"
)

type Validator interface{ Validate() error }

const (
	defaultReaderCSize = 4096

	ipv4Overhead = 20
	udpOverhead  = 8

	maxPorts = 16
)

type connConfig struct {
	ListenAddr       string
	ClientAddrCIDR   string
	CallbackFn       func(fd int) bool
	BindIfName       string
	ReadCSize        int
	ReaderCount      int
	KeepaliveSeconds int

	DeviceDynamicConnConfig
}

func MaxTunnelMTU(linkMTU int, algorithm encryption.Algorithm) int {
	if linkMTU > 1500 {
		linkMTU = 1500
	}

	return linkMTU - ipv4Overhead - udpOverhead - encryption.GetEncryptionOverhead(algorithm)
}

type DeviceTUNConfig struct {
	// Defines how much TUN file descriptors to create for one tunnel.
	//
	// If no value is set default of 1 will be used.
	Count int

	// Defines TUN interface address in CIDR format.
	AddrCIDR string

	TunHandle TunHandle

	// Defines TUN MTU value. Required, 576..1500.
	MTU int

	// Defines TUN shared channel size for read packets.
	// If no value is set default of 4096 will be used.
	ReadCSize int

	// Defines how much read workers will be for one TUN FD.
	// If no value is set default of 1 will be used.
	ReaderCount int
}

func (d *DeviceTUNConfig) Validate() error {
	if d.Count <= 0 {
		d.Count = 1
	}

	if d.TunHandle == nil {
		return errors.New("tun handle is required")
	}

	if d.AddrCIDR == "" {
		return errors.New("tun address cidr is required")
	}

	if d.MTU < utils.MinMTU || d.MTU > utils.MaxMTU {
		return fmt.Errorf("tun mtu must be %d..%d, got %d", utils.MinMTU, utils.MaxMTU, d.MTU)
	}

	if d.ReadCSize <= 0 {
		d.ReadCSize = defaultReaderCSize
	}

	if d.ReaderCount <= 0 {
		d.ReaderCount = 1
	}

	return nil
}

// ClientConnConfig is the client socket setup plus its initial server address.
type ClientConnConfig struct {
	// Defines callback function for a client dial to bypass the VPN tunnel.
	CallbackFn func(fd int) bool

	// Defines Conn shared channel size for read packets.
	// If no value is set default of 4096 will be used.
	ReadCSize int

	// Defines how much read workers will be for one Conn.
	// If no value is set default of 1 will be used.
	ReaderCount int

	// Defines how often an empty encrypted packet is sent on every Conn.
	// 0 disables the timer.
	KeepaliveSeconds int

	// Includes fields which can be updated after device start.
	DeviceDynamicConnConfig
}

// ServerConnConfig is the server socket setup.
type ServerConnConfig struct {
	// Defines Conn listen address. Required: an empty address is dialed, not listened on.
	ListenAddr string

	// Interface the server binds its UDP sockets to.
	// Linux only; leave empty to bind to any.
	BindIfName string

	// Defines open ports for user connections.
	// This also shows how much UDP connections to open.
	Ports []uint32

	// Defines Conn shared channel size for read packets.
	// If no value is set default of 4096 will be used.
	ReadCSize int

	// Defines how much read workers will be for one Conn.
	// If no value is set default of 1 will be used.
	ReaderCount int

	// Defines the tunnel address assigned to this session's client, in CIDR
	// format. Required, IPv4. Decrypted packets from any other source address
	// are dropped, so a client cannot send as another client or as the server.
	ClientAddrCIDR string
}

// DeviceDynamicConnConfig is the part of a client connection that UpdateConn can change.
type DeviceDynamicConnConfig struct {
	// Defines the server address.
	ServerAddr string

	// Defines open ports for user connections.
	// This also shows how much UDP connections to open.
	// Note that ports number should stay the same on updates
	Ports []uint32
}

func (c *ClientConnConfig) Validate() error {
	if c.ServerAddr == "" {
		return errors.New("server address is required")
	}

	if c.CallbackFn == nil {
		return errors.New("callback function is required")
	}

	if len(c.Ports) <= 0 || len(c.Ports) > maxPorts {
		return fmt.Errorf("ports count must be 1..%d, got %d", maxPorts, len(c.Ports))
	}

	if c.KeepaliveSeconds < 0 {
		return errors.New("keepalive seconds must not be negative")
	}

	if c.ReadCSize <= 0 {
		c.ReadCSize = defaultReaderCSize
	}

	if c.ReaderCount <= 0 {
		c.ReaderCount = 1
	}

	return nil
}

func (c *ServerConnConfig) Validate() error {
	if c.ListenAddr == "" {
		return errors.New("listen address is required")
	}

	if len(c.Ports) <= 0 || len(c.Ports) > maxPorts {
		return fmt.Errorf("ports count must be 1..%d, got %d", maxPorts, len(c.Ports))
	}

	if c.ClientAddrCIDR == "" {
		return errors.New("client address cidr is required")
	}

	if c.ReadCSize <= 0 {
		c.ReadCSize = defaultReaderCSize
	}

	if c.ReaderCount <= 0 {
		c.ReaderCount = 1
	}

	return nil
}

type DeviceEncryptionConfig struct {
	Algorithm encryption.Algorithm // default: AEGIS256x2
	Secret    []byte

	// Defines how much workers there will be to try to encrypt and write to Conn.
	// If no value is set default of 1 will be used.
	EncryptTransporterCount int
}

func (d *DeviceEncryptionConfig) Validate() error {
	if d.Secret == nil {
		return errors.New("secret is required")
	}

	if d.EncryptTransporterCount <= 0 {
		d.EncryptTransporterCount = 1
	}

	return nil
}

func validateConfigs(
	tunConf Validator,
	connConfig Validator,
	encryptionConf Validator,
) error {
	if err := tunConf.Validate(); err != nil {
		return err
	}

	if err := connConfig.Validate(); err != nil {
		return err
	}

	return encryptionConf.Validate()
}
