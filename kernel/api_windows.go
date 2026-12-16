// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build windows

package kernel

import (
	"sync"

	"golang.org/x/sys/windows"
)

// winapi holds the few Win32 entry points x/sys/windows does not wrap.
type winapi struct {
	swDeviceCreate              *windows.LazyProc
	swDeviceClose               *windows.LazyProc
	setupCopyOEMInf             *windows.LazyProc
	diUninstallDriver           *windows.LazyProc
	nciSetConnectionName        *windows.LazyProc
	convertInterfaceLuidToAlias *windows.LazyProc
}

func newWinAPI() *winapi {
	cfgmgr := windows.NewLazySystemDLL("cfgmgr32.dll")
	setupapi := windows.NewLazySystemDLL("setupapi.dll")
	newdev := windows.NewLazySystemDLL("newdev.dll")
	nci := windows.NewLazySystemDLL("nci.dll")
	iphlpapi := windows.NewLazySystemDLL("iphlpapi.dll")

	return &winapi{
		swDeviceCreate:              cfgmgr.NewProc("SwDeviceCreate"),
		swDeviceClose:               cfgmgr.NewProc("SwDeviceClose"),
		setupCopyOEMInf:             setupapi.NewProc("SetupCopyOEMInfW"),
		diUninstallDriver:           newdev.NewProc("DiUninstallDriverW"),
		nciSetConnectionName:        nci.NewProc("NciSetConnectionName"),
		convertInterfaceLuidToAlias: iphlpapi.NewProc("ConvertInterfaceLuidToAlias"),
	}
}

// createWait carries the result of SwDeviceCreate's callback back to the caller.
type createWait struct {
	done             chan struct{}
	result           uintptr // HRESULT
	deviceInstanceID string
}

// deviceCreatedCallback is the one SW_DEVICE_CREATE_CALLBACK every create
// shares. Go never frees a callback slot, so it is created once rather than
// per winapi; the create it answers arrives as the context argument.
var deviceCreatedCallback = sync.OnceValue(func() uintptr {
	return windows.NewCallback(onDeviceCreated)
})

// onDeviceCreated is the SW_DEVICE_CREATE_CALLBACK. Its context is the
// createWait that createDevice handed to SwDeviceCreate.
func onDeviceCreated(_, result uintptr, w *createWait, deviceInstanceID *uint16) uintptr {
	w.result = result
	if deviceInstanceID != nil {
		w.deviceInstanceID = windows.UTF16PtrToString(deviceInstanceID)
	}
	close(w.done)

	return 0
}
