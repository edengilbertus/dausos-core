// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package core

// Stats are cumulative data-path byte counters, kept for the lifetime of the
// data-path. They never reset: per-session or per-interval values are the
// difference between two reads.
//
// Bytes are wire payload: nonce, ciphertext and tag. IP and UDP headers are
// not included.
type Stats struct {
	TxBytes uint64
	RxBytes uint64
}
