// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build windows

package kernel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf16"
	"unsafe"

	corelog "github.com/surfshark/dausos-core/log"
	"golang.org/x/sys/windows"
)

// Driver stages and removes the dausos.sys driver package. Both operations
// need administrator rights.
type Driver struct {
	api *winapi
}

func NewDriver() *Driver {
	return &Driver{api: newWinAPI()}
}

// Install copies the INF, dausos.sys and dausos.cat beside it into the driver
// store so PnP can bind the driver to tunnel devices.
func (d *Driver) Install(infPath string) error {
	full, err := filepath.Abs(infPath)
	if err != nil {
		return err
	}

	source, _ := windows.UTF16PtrFromString(full)
	var staged [windows.MAX_PATH]uint16

	ok, _, err := d.api.setupCopyOEMInf.Call(
		uintptr(unsafe.Pointer(source)),
		0, 0, 0, // no source media, SPOST_NONE, no copy style
		uintptr(unsafe.Pointer(&staged[0])),
		uintptr(len(staged)),
		0, 0)
	if ok == 0 {
		return fmt.Errorf("staging the driver package: %w", err)
	}

	return nil
}

// Versions lists the DriverVer version of every published package whose
// hardware ID is Dausos, in the order those packages are found.
// An empty list means the package is not installed.
func (d *Driver) Versions() ([]string, error) {
	paths, err := d.publishedPackages()
	if err != nil {
		return nil, err
	}

	versions := make([]string, 0, len(paths))
	for _, path := range paths {
		text, err := d.readInfText(path)
		if err != nil {
			return nil, fmt.Errorf("reading the driver version: %w", err)
		}

		version, err := d.driverVersion(text)
		if err != nil {
			return nil, fmt.Errorf("reading the driver version from %s: %w", filepath.Base(path), err)
		}

		versions = append(versions, version)
	}

	return versions, nil
}

// Remove tears the driver down: deleting the tunnel node lets the driver unload
// once the last adapter is gone. It then deletes every published package whose
// hardware ID is Dausos.
func (d *Driver) Remove() (bool, error) {
	if err := RemoveNode(); err != nil {
		corelog.Warn(fmt.Sprintf("remove tunnel node before uninstall: %v", err))
	}

	paths, err := d.publishedPackages()
	if err != nil {
		return false, err
	}

	if len(paths) == 0 {
		return false, errors.New("the driver package is not installed")
	}

	var reboot bool
	for _, path := range paths {
		needs, err := d.removePackage(path)
		if needs {
			reboot = true
		}

		if err != nil {
			return reboot, err
		}
	}

	return reboot, nil
}

// removePackage uninstalls the package described by infPath.
func (d *Driver) removePackage(infPath string) (bool, error) {
	full, err := filepath.Abs(infPath)
	if err != nil {
		return false, err
	}

	path, err := windows.UTF16PtrFromString(full)
	if err != nil {
		return false, err
	}

	var reboot int32

	ok, _, err := d.api.diUninstallDriver.Call(0, uintptr(unsafe.Pointer(path)), 0, uintptr(unsafe.Pointer(&reboot)))
	runtime.KeepAlive(path)
	if ok == 0 {
		return false, fmt.Errorf("removing the driver package: %w", err)
	}

	return reboot != 0, nil
}

// publishedPackages returns the %SystemRoot%\INF\oemN.inf copies whose
// hardware ID is Dausos. SetupCopyOEMInf leaves those files in place after
// the tunnel device is gone. Reading them skips the Net class driver list,
// which parses every inbox network INF.
func (d *Driver) publishedPackages() ([]string, error) {
	windir, err := windows.GetWindowsDirectory()
	if err != nil {
		return nil, fmt.Errorf("finding the published driver package: %w", err)
	}

	dir := filepath.Join(windir, "INF")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("finding the published driver package: %w", err)
	}

	var paths []string
	for _, entry := range entries {
		if entry.IsDir() || !d.isOEMInf(entry.Name()) {
			continue
		}

		path := filepath.Join(dir, entry.Name())
		text, err := d.readInfText(path)
		if err != nil {
			return nil, fmt.Errorf("finding the published driver package: %w", err)
		}

		if !d.infHasHardwareID(text, hardwareID) {
			continue
		}

		paths = append(paths, path)
	}

	return paths, nil
}

// readInfText returns the INF contents. Published oem INFs are UTF-16.
func (d *Driver) readInfText(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	switch {
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		return d.decodeUTF16(b[2:], binary.LittleEndian), nil
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		return d.decodeUTF16(b[2:], binary.BigEndian), nil
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		return string(b[3:]), nil
	case d.looksLikeUTF16LE(b):
		return d.decodeUTF16(b, binary.LittleEndian), nil
	default:
		return string(b), nil
	}
}

func (d *Driver) decodeUTF16(b []byte, order binary.ByteOrder) string {
	if len(b)%2 == 1 {
		b = b[:len(b)-1]
	}

	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = order.Uint16(b[i*2:])
	}

	return string(utf16.Decode(units))
}

// looksLikeUTF16LE reports whether ASCII text was stored as UTF-16 LE without a BOM.
func (d *Driver) looksLikeUTF16LE(b []byte) bool {
	if len(b) < 2 || len(b)%2 != 0 {
		return false
	}

	n := len(b) / 2
	if n > 32 {
		n = 32
	}

	nuls := 0
	for i := 0; i < n; i++ {
		if b[i*2+1] == 0 {
			nuls++
		}
	}

	return nuls*2 >= n
}

// infHasHardwareID reports whether an INF names id as a hardware or compatible ID.
func (d *Driver) infHasHardwareID(text, id string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}

		_, values, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}

		for token := range strings.SplitSeq(values, ",") {
			token = strings.Trim(strings.TrimSpace(token), `"`)
			if strings.EqualFold(token, id) {
				return true
			}
		}
	}

	return false
}

// isOEMInf reports whether name is a published INF, oemN.inf.
func (d *Driver) isOEMInf(name string) bool {
	rest, ok := strings.CutPrefix(strings.ToLower(name), "oem")
	if !ok {
		return false
	}

	rest, ok = strings.CutSuffix(rest, ".inf")
	if !ok || rest == "" {
		return false
	}

	for _, r := range rest {
		if r < '0' || r > '9' {
			return false
		}
	}

	return true
}

// driverVersion returns the dotted version from a DriverVer line.
func (d *Driver) driverVersion(text string) (string, error) {
	for line := range strings.SplitSeq(text, "\n") {
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)

		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "DriverVer") {
			continue
		}

		_, version, ok := strings.Cut(value, ",")
		if !ok {
			return "", fmt.Errorf("driver version %q", strings.TrimSpace(value))
		}

		version = strings.Trim(strings.TrimSpace(version), `"`)
		if version == "" {
			return "", fmt.Errorf("driver version %q", strings.TrimSpace(value))
		}

		return version, nil
	}

	return "", fmt.Errorf("driver version is missing")
}
