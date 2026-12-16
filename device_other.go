// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build (!linux && !windows) || android

package core

import "errors"

// newDevice builds a userspace device.
func newDevice(
	tunConf *DeviceTUNConfig,
	connConfig *connConfig,
	encryptionConf *DeviceEncryptionConfig,
	server bool,
) (Device, error) {
	if server {
		return nil, errors.New("server mode not supported for this OS")
	}

	return newUserspaceDevice(tunConf, connConfig, encryptionConf, server)
}
