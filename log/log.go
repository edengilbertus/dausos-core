// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package log

import (
	"sync/atomic"
)

type Level int8

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

// Hook receives every message at or above the configured level.
type Hook func(level Level, msg string)

var (
	logHook  atomic.Pointer[Hook]
	minLevel atomic.Int32 // default LevelDebug
)

func SetLogHook(h Hook) {
	if h == nil {
		logHook.Store(nil)

		return
	}

	logHook.Store(&h)
}

func SetMinLevel(l Level) { minLevel.Store(int32(l)) }

func Debug(msg string) { emit(LevelDebug, msg) }
func Info(msg string)  { emit(LevelInfo, msg) }
func Warn(msg string)  { emit(LevelWarn, msg) }
func Error(msg string) { emit(LevelError, msg) }

func emit(l Level, msg string) {
	if int32(l) < minLevel.Load() {
		return
	}

	h := logHook.Load()
	if h == nil {
		return
	}

	(*h)(l, msg)
}
