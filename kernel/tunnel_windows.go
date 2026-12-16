// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build windows

package kernel

import (
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Tunnel is one adapter plus a handle to the driver's control device. Every
// request carries the adapter's NET_LUID so the driver knows which tunnel it
// is for.
type Tunnel struct {
	api              *winapi
	control          windows.Handle
	device           uintptr // HSWDEVICE; zero once released
	deviceInstanceID string
	luid             uint64
}

// Create makes the tunnel adapter, named name in the network connections
// list; Device Manager shows it as "Dausos Tunnel" under hidden devices.
// There is a single device node whatever the name, so only one adapter exists
// at a time. Release removes the adapter and leaves the node hidden for the
// next Create. RemoveNode deletes that node. If the process exits without
// releasing, the adapter disappears and the node stays hidden. A node behind
// which no adapter runs, because it was disabled, is deleted and created
// anew. Requires administrator rights.
func Create(name string) (*Tunnel, error) {
	if name == "" {
		return nil, errors.New("the tunnel name must not be empty")
	}

	a := newWinAPI()

	t, err := a.create()
	if errors.Is(err, windows.ERROR_DEV_NOT_EXIST) {
		if err := removeDevice(a); err != nil {
			return nil, err
		}

		t, err = a.create()
	}

	if err != nil {
		return nil, err
	}

	deviceInstanceID := t.deviceInstanceID

	if err := a.setFriendlyName(deviceInstanceID); err != nil {
		t.Release()
		_ = removeDevice(a)

		return nil, err
	}

	if err := a.setAlias(deviceInstanceID, t.luid, name); err != nil {
		t.Release()
		_ = removeDevice(a)

		return nil, err
	}

	return t, nil
}

// create makes the device node (or reuses the hidden one), opens the control
// device and checks that the driver answers for the adapter. A node that was
// disabled is reused by SwDeviceCreate as it is, with no adapter behind it;
// the status request then fails with ERROR_DEV_NOT_EXIST, which Create takes
// as the cue to delete the node and start over.
func (a *winapi) create() (*Tunnel, error) {
	device, deviceInstanceID, err := a.createDevice()
	if err != nil {
		return nil, err
	}

	t, err := a.open(deviceInstanceID, device)
	if err != nil {
		a.closeDevice(device)
		return nil, err
	}

	if _, err := t.Status(); err != nil {
		t.Release()
		return nil, err
	}

	return t, nil
}

// Release closes the control handle and removes the adapter. The device node
// stays hidden and the next Create reuses it. RemoveNode deletes the node.
func (t *Tunnel) Release() {
	if t.device == 0 {
		return
	}

	_ = windows.CloseHandle(t.control)
	t.api.closeDevice(t.device)
	t.device = 0
}

// RemoveNode deletes the tunnel device node. No Tunnel is required: the node
// has one fixed instance ID, so a node left hidden by Release or by a process
// that exited is deleted too. A missing node is success. Requires
// administrator rights. Release a tunnel this process created before calling
// this; that software-device handle has to be closed first.
func RemoveNode() error {
	return removeDevice(newWinAPI())
}

// LUID is the adapter's NET_LUID value, for IP Helper.
func (t *Tunnel) LUID() uint64 {
	return t.luid
}

// Configure applies the fields named by config.Apply. Supplying the server
// address or the ports rebuilds the UDP sockets; ApplyKey alone
// leaves them untouched.
func (t *Tunnel) Configure(config *TunnelConfig) error {
	request := *config
	request.Tunnel = t.luid
	err := t.ioctl(ioctlConfigure, unsafe.Pointer(&request), uint32(unsafe.Sizeof(request)), 0)
	clear(request.TxKey[:])
	clear(request.RxKey[:])
	runtime.KeepAlive(&request)

	if err != nil {
		return fmt.Errorf("configuring the tunnel: %w", err)
	}

	return nil
}

// Status reads the running configuration (without the key) and the counters.
func (t *Tunnel) Status() (*TunnelStatus, error) {
	status := &TunnelStatus{Tunnel: t.luid}
	size := uint32(unsafe.Sizeof(*status))

	if err := t.ioctl(ioctlStatus, unsafe.Pointer(status), size, size); err != nil {
		return nil, fmt.Errorf("reading the tunnel status: %w", err)
	}

	return status, nil
}

// Activate starts or stops the data path. Stopping drops the configuration.
func (t *Tunnel) Activate(active bool) error {
	request := activation{Tunnel: t.luid}
	if active {
		request.Active = 1
	}

	if err := t.ioctl(ioctlActivate, unsafe.Pointer(&request), uint32(unsafe.Sizeof(request)), 0); err != nil {
		return fmt.Errorf("activating the tunnel: %w", err)
	}

	return nil
}

func (a *winapi) open(deviceInstanceID string, device uintptr) (*Tunnel, error) {
	luid, err := a.resolveLUID(deviceInstanceID)
	if err != nil {
		return nil, err
	}

	path, _ := windows.UTF16PtrFromString(controlDevicePath)
	deadline := time.Now().Add(createTimeout)

	for {
		control, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)

		if err == nil {
			return &Tunnel{api: a, control: control, device: device, deviceInstanceID: deviceInstanceID, luid: luid}, nil
		}

		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || time.Now().After(deadline) {
			return nil, fmt.Errorf("opening the control device: %w", err)
		}

		time.Sleep(luidPoll)
	}
}

// setAlias renames the adapter to alias. The rename is skipped when the node
// already carries it, which happens when a previous run left the node behind
// without releasing.
func (a *winapi) setAlias(deviceInstanceID string, luid uint64, alias string) error {
	if current, err := a.currentAlias(luid); err == nil && current == alias {
		return nil
	}

	class, err := a.openClassKey(deviceInstanceID)
	if err != nil {
		return err
	}

	defer class.Close()

	guidText, _, err := class.GetStringValue("NetCfgInstanceId")
	if err != nil {
		return err
	}

	guid, err := windows.GUIDFromString(guidText)
	if err != nil {
		return err
	}

	name, err := windows.UTF16PtrFromString(alias)
	if err != nil {
		return fmt.Errorf("invalid adapter alias %q: %w", alias, err)
	}

	r, _, _ := a.nciSetConnectionName.Call(uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(name)))
	switch windows.Errno(r) {
	case 0:
		return nil
	case windows.ERROR_DUP_NAME:
		return fmt.Errorf("renaming the adapter: alias %q is already used by another adapter", alias)
	default:
		return fmt.Errorf("renaming the adapter to %q: %w", alias, windows.Errno(r))
	}
}

// currentAlias reads the adapter's interface alias, the name Get-NetAdapter
// and net.InterfaceByName see.
func (a *winapi) currentAlias(luid uint64) (string, error) {
	var buf [ifMaxStringSize + 1]uint16
	r, _, _ := a.convertInterfaceLuidToAlias.Call(
		uintptr(unsafe.Pointer(&luid)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)))
	if r != 0 {
		return "", fmt.Errorf("reading the adapter alias: %w", windows.Errno(r))
	}

	return windows.UTF16ToString(buf[:]), nil
}

func (t *Tunnel) ioctl(code uint32, request unsafe.Pointer, size, outSize uint32) error {
	var returned uint32

	return windows.DeviceIoControl(t.control, code, (*byte)(request), size, (*byte)(request), outSize, &returned, nil)
}

func removeDevice(winapi *winapi) error {
	return winapi.removeDevice(deviceNodeID)
}
