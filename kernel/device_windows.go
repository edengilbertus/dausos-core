// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build windows

package kernel

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	enumerator    = "DausosTunnel"
	hardwareID    = "Dausos"
	parentDevice  = `HTREE\ROOT\0`
	createTimeout = 15 * time.Second
	luidPoll      = 50 * time.Millisecond

	// There is exactly one tunnel device node. A fixed instance ID means every
	// Create reuses it, whatever the adapter is called, so leftovers cannot
	// pile up under different names.
	instanceID   = "Tunnel"
	deviceNodeID = `SWD\` + enumerator + `\` + instanceID

	// deviceDescription is what Device Manager shows for the adapter.
	deviceDescription = "Dausos Tunnel"

	// IF_MAX_STRING_SIZE: the longest interface alias, in UTF-16 code units.
	ifMaxStringSize = 256

	// SilentInstall | NoDisplayInUI | DriverRequired
	deviceCapabilities = 2 | 4 | 8
)

// swDeviceCreateInfo mirrors SW_DEVICE_CREATE_INFO on 64-bit Windows (x64 and
// ARM64 use the same LLP64 layout).
type swDeviceCreateInfo struct {
	size               uint32
	_                  uint32
	instanceID         *uint16
	hardwareIDs        *uint16
	compatibleIDs      *uint16
	containerID        uintptr
	capabilities       uint32
	_                  uint32
	description        *uint16
	location           *uint16
	securityDescriptor uintptr
}

// createDevice asks PnP for a software device that dausos.sys will bind to.
// It returns the HSWDEVICE and the full device instance ID PnP assigned.
func (a *winapi) createDevice() (uintptr, string, error) {
	enum, _ := windows.UTF16PtrFromString(enumerator)
	parent, _ := windows.UTF16PtrFromString(parentDevice)
	inst, _ := windows.UTF16PtrFromString(instanceID)
	desc, _ := windows.UTF16PtrFromString(deviceDescription)
	hwids, _ := windows.UTF16FromString(hardwareID)
	hwids = append(hwids, 0) // REG_MULTI_SZ: double NUL

	info := &swDeviceCreateInfo{
		size:         uint32(unsafe.Sizeof(swDeviceCreateInfo{})),
		instanceID:   inst,
		hardwareIDs:  &hwids[0],
		capabilities: deviceCapabilities,
		description:  desc,
	}
	// The callback reaches wait through its context argument, so it has to
	// stay alive until the callback can no longer run.
	wait := &createWait{done: make(chan struct{})}
	defer runtime.KeepAlive(wait)

	var device uintptr
	hr, _, _ := a.swDeviceCreate.Call(
		uintptr(unsafe.Pointer(enum)),
		uintptr(unsafe.Pointer(parent)),
		uintptr(unsafe.Pointer(info)),
		0, 0,
		deviceCreatedCallback(),
		uintptr(unsafe.Pointer(wait)),
		uintptr(unsafe.Pointer(&device)))
	runtime.KeepAlive(info)
	runtime.KeepAlive(hwids)

	if int32(hr) < 0 {
		return 0, "", fmt.Errorf("creating the tunnel device: HRESULT %#08x", uint32(hr))
	}

	select {
	case <-wait.done:
	case <-time.After(createTimeout):
		// SwDeviceClose returns only once the callback can no longer run.
		a.closeDevice(device)
		return 0, "", fmt.Errorf("creating the tunnel device: timed out")
	}

	if int32(wait.result) < 0 {
		a.closeDevice(device)
		return 0, "", fmt.Errorf("the tunnel device failed to start: HRESULT %#08x", uint32(wait.result))
	}

	return device, wait.deviceInstanceID, nil
}

var errNoDevice = errors.New("the tunnel device node does not exist")

// withDevice locates the tunnel's device node through SetupAPI and hands it to
// fn. Nodes that are not present are included, so a node left by a closed or
// crashed tunnel is found too.
func (a *winapi) withDevice(deviceInstanceID string, fn func(windows.DevInfo, *windows.DevInfoData) error) error {
	set, err := windows.SetupDiGetClassDevsEx(nil, `SWD\`+enumerator, 0, windows.DIGCF_ALLCLASSES, 0, "")
	if err != nil {
		return fmt.Errorf("enumerating tunnel devices: %w", err)
	}

	defer set.Close()

	for i := 0; ; i++ {
		data, err := set.EnumDeviceInfo(i)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return errNoDevice
		}

		if err != nil {
			return fmt.Errorf("enumerating tunnel devices: %w", err)
		}

		if id, err := set.DeviceInstanceID(data); err == nil && strings.EqualFold(id, deviceInstanceID) {
			return fn(set, data)
		}
	}
}

func (a *winapi) closeDevice(device uintptr) {
	_, _, _ = a.swDeviceClose.Call(device)
}

// removeDevice deletes the adapter's device node.
func (a *winapi) removeDevice(deviceInstanceID string) error {
	err := a.withDevice(deviceInstanceID, func(set windows.DevInfo, data *windows.DevInfoData) error {
		params := windows.RemoveDeviceParams{
			ClassInstallHeader: *windows.MakeClassInstallHeader(windows.DIF_REMOVE),
			Scope:              windows.DI_REMOVEDEVICE_GLOBAL,
		}
		if err := set.SetClassInstallParams(data, &params.ClassInstallHeader, uint32(unsafe.Sizeof(params))); err != nil {
			return err
		}

		return set.CallClassInstaller(windows.DIF_REMOVE, data)
	})

	if errors.Is(err, errNoDevice) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("removing the tunnel device: %w", err)
	}

	return nil
}

// setFriendlyName pins the name Device Manager shows to deviceDescription.
func (a *winapi) setFriendlyName(deviceInstanceID string) error {
	name, err := windows.UTF16FromString(deviceDescription)
	if err != nil {
		return err
	}
	value := unsafe.Slice((*byte)(unsafe.Pointer(&name[0])), len(name)*2)

	err = a.withDevice(deviceInstanceID, func(set windows.DevInfo, data *windows.DevInfoData) error {
		return set.SetDeviceRegistryProperty(data, windows.SPDRP_FRIENDLYNAME, value)
	})
	runtime.KeepAlive(name)

	if err != nil {
		return fmt.Errorf("naming the tunnel device: %w", err)
	}

	return nil
}

// openClassKey follows the device node's Driver value to its network class
// key, where the class installer records the adapter's identity.
func (a *winapi) openClassKey(deviceInstanceID string) (registry.Key, error) {
	enum, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\`+deviceInstanceID, registry.QUERY_VALUE)
	if err != nil {
		return 0, err
	}

	defer enum.Close()

	driver, _, err := enum.GetStringValue("Driver")
	if err != nil {
		return 0, err
	}

	return registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Class\`+driver, registry.QUERY_VALUE)
}

// readLUID assembles the adapter's NET_LUID from the values the network class
// installer writes once the device node is bound to the driver.
func (a *winapi) readLUID(deviceInstanceID string) (uint64, error) {
	class, err := a.openClassKey(deviceInstanceID)
	if err != nil {
		return 0, err
	}

	defer class.Close()

	index, _, err := class.GetIntegerValue("NetLuidIndex")
	if err != nil {
		return 0, err
	}

	ifType, _, err := class.GetIntegerValue("*IfType")
	if err != nil {
		return 0, err
	}

	return index<<24 | ifType<<48, nil
}

// resolveLUID polls readLUID; the values can lag PnP's create callback.
func (a *winapi) resolveLUID(deviceInstanceID string) (uint64, error) {
	deadline := time.Now().Add(createTimeout)
	for {
		luid, err := a.readLUID(deviceInstanceID)
		if err == nil {
			return luid, nil
		}

		if time.Now().After(deadline) {
			return 0, fmt.Errorf("waiting for the adapter LUID: %w", err)
		}
		time.Sleep(luidPoll)
	}
}
