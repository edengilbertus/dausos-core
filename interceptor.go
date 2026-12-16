// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package core

// Interceptor handles packets read from the TUN before encryption.
type Interceptor interface {
	// Init is called once, before any Handle, with the sink used to finish taken packets.
	Init(sink PacketSink) error

	// Handle runs on the TUN reader goroutine.
	// Return false and do not retain p: core encrypts and sends the packet.
	// Return true to take ownership. Finish p later with the sink from Init, exactly once.
	Handle(p Packet) (taken bool)

	// Close is called by Device.RemoveInterceptor and Device.Stop.
	Close() error
}

// Packet is one TUN packet handed to an Interceptor.
type Packet interface {
	// Bytes returns the packet. The slice shares the packet buffer, so Bytes()[:0] is valid scratch.
	Bytes() []byte
}

// PacketSink is where an Interceptor finishes a packet it took.
// *Tunnel implements it. A device passes one tunnel at Init; every tunnel shares its pool and reinject channels.
type PacketSink interface {
	// Write sends b to the TUN.
	Write(b []byte) (int, error)

	// Release returns p to the pool.
	Release(p Packet)

	// Reinject sends p on through the encrypt path.
	// If the tunnel is already closed, p is released instead.
	Reinject(p Packet)
}
