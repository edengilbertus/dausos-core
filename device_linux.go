// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build linux && !android

package core

// newDevice builds a userspace device.
func newDevice(
	tunConf *DeviceTUNConfig,
	connConfig *connConfig,
	encryptionConf *DeviceEncryptionConfig,
	server bool,
) (Device, error) {
	return newUserspaceDevice(tunConf, connConfig, encryptionConf, server)
}
