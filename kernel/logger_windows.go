// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build windows

package kernel

import (
	"fmt"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	corelog "github.com/surfshark/dausos-core/log"
)

// Logger consumes the driver's ETW log events and forwards them to core/log.
//
// The driver (logging.c) is the ETW provider; this is the consumer. Start opens
// a real-time session on the provider GUID and pumps every event into corelog
// on its own goroutine; Stop tears the session down. Logging is decoupled from
// any tunnel, so Start/Stop can bracket connect/disconnect or the whole process
// lifetime.
//
// Each event's user data is laid out by the driver's TraceLoggingWrite as a
// little-endian UInt64 Luid followed by the ANSI, NUL-terminated Message; the
// severity is the event descriptor's level.
type Logger struct {
	mu    sync.Mutex
	trace uint64        // TRACEHANDLE from OpenTrace
	done  chan struct{} // closed when ProcessTrace returns; nil while stopped
}

// logProviderGUID matches the driver's TRACELOGGING_DEFINE_PROVIDER:
// {c9b4e2a1-7f3d-4a8e-b6c5-0d1e2f3a4b5c}.
var logProviderGUID = windows.GUID{
	Data1: 0xc9b4e2a1,
	Data2: 0x7f3d,
	Data3: 0x4a8e,
	Data4: [8]byte{0xb6, 0xc5, 0x0d, 0x1e, 0x2f, 0x3a, 0x4b, 0x5c},
}

const logSessionName = "Dausos-Log"

var logSessionNameW, _ = windows.UTF16PtrFromString(logSessionName)

// logEventCallback is the one EVENT_RECORD callback every Logger shares. Go
// never frees a callback slot, so it is created once rather than per Logger.
var logEventCallback = sync.OnceValue(func() uintptr {
	return windows.NewCallback(onLogEvent)
})

const (
	wnodeFlagTracedGUID         = 0x00020000
	eventTraceRealTimeMode      = 0x00000100
	processTraceModeRealTime    = 0x00000100
	processTraceModeEventRecord = 0x10000000
	eventControlCodeEnable      = 1
	eventTraceControlStop       = 1
	errorAlreadyExists          = 183
	invalidTraceHandle          = ^uint64(0)

	// WINEVENT levels the driver maps DAUSOS_LOG_LEVEL onto.
	winEventLevelError   = 2
	winEventLevelWarning = 3
)

var (
	advapi32           = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW    = advapi32.NewProc("StartTraceW")
	procEnableTraceEx2 = advapi32.NewProc("EnableTraceEx2")
	procOpenTraceW     = advapi32.NewProc("OpenTraceW")
	procProcessTrace   = advapi32.NewProc("ProcessTrace")
	procControlTraceW  = advapi32.NewProc("ControlTraceW")
	procCloseTrace     = advapi32.NewProc("CloseTrace")
)

// --- ETW structures, x64 layout --------------------------------------------

type wnodeHeader struct {
	BufferSize        uint32
	ProviderId        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadId      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

// tracePropsBuf is the properties block plus trailing room for the LoggerName.
type tracePropsBuf struct {
	props eventTraceProperties
	name  [1024]uint16
}

// Opaque sub-structs of EVENT_TRACE_LOGFILEW. The consumer never reads them;
// their x64 sizes fix the offsets of the fields that follow (EVENT_TRACE = 88,
// TRACE_LOGFILE_HEADER = 280). Verify against the SDK headers for your target.
type eventTrace struct{ _ [88]byte }
type traceLogfileHeader struct{ _ [280]byte }

type eventTraceLogfile struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32 // union with LogFileMode
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr // union with EventCallback
	IsKernelTrace       uint32
	Context             uintptr
}

type eventDescriptor struct {
	Id      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadId        uint32
	ProcessId       uint32
	TimeStamp       int64
	ProviderId      windows.GUID
	EventDescriptor eventDescriptor
	Timing          [8]byte // union of kernel/user/processor time
	ActivityId      windows.GUID
}

type etwBufferContext struct {
	ProcessorNumber uint8
	Alignment       uint8
	LoggerId        uint16
}

type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     etwBufferContext
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          unsafe.Pointer
	UserContext       uintptr
}

// NewLogger creates a Logger. Requires administrator rights to Start.
func NewLogger() *Logger {
	return &Logger{}
}

// Start opens the real-time session and begins forwarding events. It is a
// no-op if already started.
func (l *Logger) Start() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.done != nil {
		return nil
	}

	session, err := startLogSession()
	if err != nil {
		return err
	}

	r, _, _ := procEnableTraceEx2.Call(
		uintptr(session), uintptr(unsafe.Pointer(&logProviderGUID)),
		eventControlCodeEnable, 0xff, 0, 0, 0, 0)
	if r != 0 {
		stopLogSession()
		return fmt.Errorf("enable dausos provider: %w", windows.Errno(r))
	}

	logfile := &eventTraceLogfile{
		LoggerName:          logSessionNameW,
		ProcessTraceMode:    processTraceModeRealTime | processTraceModeEventRecord,
		EventRecordCallback: logEventCallback(),
	}

	th, _, e := procOpenTraceW.Call(uintptr(unsafe.Pointer(logfile)))
	if uint64(th) == invalidTraceHandle {
		stopLogSession()
		return fmt.Errorf("open etw trace: %w", e)
	}

	trace, done := uint64(th), make(chan struct{})
	l.trace, l.done = trace, done

	go func() {
		defer close(done)

		_, _, _ = procProcessTrace.Call(uintptr(unsafe.Pointer(&trace)), 1, 0, 0)
	}()

	return nil
}

// Stop ends the session and waits for the consumer goroutine to exit. Call it
// last on teardown; it does not wait for lines still buffered in the session.
func (l *Logger) Stop() {
	l.mu.Lock()
	trace, done := l.trace, l.done
	l.done = nil
	l.mu.Unlock()

	if done == nil {
		return
	}

	stopLogSession()
	_, _, _ = procCloseTrace.Call(uintptr(trace)) // makes ProcessTrace return
	<-done
}

// startLogSession starts the real-time session and returns its handle.
func startLogSession() (uint64, error) {
	var session uint64

	start := func() uintptr {
		r, _, _ := procStartTraceW.Call(
			uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(logSessionNameW)),
			uintptr(unsafe.Pointer(newTraceProps())))

		return r
	}

	r := start()
	if r == errorAlreadyExists {
		// A session leaked by an earlier crash; stop it and retry once.
		stopLogSession()

		r = start()
	}

	if r != 0 {
		return 0, fmt.Errorf("start etw session: %w", windows.Errno(r))
	}

	return session, nil
}

func stopLogSession() {
	_, _, _ = procControlTraceW.Call(0, uintptr(unsafe.Pointer(logSessionNameW)), uintptr(unsafe.Pointer(newTraceProps())), eventTraceControlStop)
}

func newTraceProps() *tracePropsBuf {
	buf := &tracePropsBuf{}
	buf.props.Wnode.BufferSize = uint32(unsafe.Sizeof(*buf))
	buf.props.Wnode.Flags = wnodeFlagTracedGUID
	buf.props.Wnode.ClientContext = 1 // QPC
	buf.props.LogFileMode = eventTraceRealTimeMode
	buf.props.LoggerNameOffset = uint32(unsafe.Sizeof(buf.props))
	return buf
}

// onLogEvent is the EVENT_RECORD callback. It filters to the Dausos provider,
// reads the severity from the event descriptor and the message from the user
// data (an 8-byte Luid prefix followed by the ANSI, NUL-terminated text).
func onLogEvent(rec *eventRecord) uintptr {
	if rec.EventHeader.ProviderId != logProviderGUID || rec.UserDataLength <= 8 || rec.UserData == nil {
		return 0
	}

	data := unsafe.Slice((*byte)(rec.UserData), int(rec.UserDataLength))
	msg := "kernel: " + cString(data[8:])

	switch rec.EventHeader.EventDescriptor.Level {
	case winEventLevelError:
		corelog.Error(msg)
	case winEventLevelWarning:
		corelog.Warn(msg)
	default:
		corelog.Info(msg)
	}
	return 0
}

// cString returns the bytes up to the first NUL as a string.
func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
