# dausos-core

<img src="https://raw.githubusercontent.com/surfshark/dausos/main/.github/logo.svg" alt="Dausos logo" width="160">

The Dausos data path for Go: tunnel interfaces, UDP sockets, the encrypt and decrypt workers between them, and the binding that hands a client session to the Windows kernel driver instead. dausos-client and dausos-server are built on it.

## Install

```sh
go get github.com/surfshark/dausos-core
```

Requires Go 1.27.4 or newer.

Linux, macOS, Android and iOS run the userspace data path (server mode on Linux only); Windows clients use the dausos-windows-kernel driver through `kernel/`.

## Contents

| Path | Purpose |
| --- | --- |
| `device*.go` | `Device`: one session's tunnel, sockets and keys; userspace and Windows-kernel variants, chosen by `NewClientDevice` / `NewServerDevice` |
| `device_configuration.go` | `DeviceTUNConfig`, `ClientConnConfig`, `ServerConnConfig`, `DeviceEncryptionConfig`, `MaxTunnelMTU` |
| `tun*.go` | Tunnel interface per platform; `TunHandle` wraps a file descriptor or a driver tunnel |
| `conn*.go` | Client (dial) and server (listen, learn peer per port) UDP sockets |
| `transporter_*.go` | Workers: tunnel → seal → UDP and UDP → open → tunnel |
| `frame_pool.go` | Packet buffers and the flow hash that keeps a flow on one port |
| `keepalive.go` | Client keepalive datagrams on every port: at start, on reconnect and on a timer |
| `packet_filter.go` | Check that an opened packet is IPv4 and, on a server, from the client's tunnel address |
| `interceptor.go` | Hook to inspect or consume packets read from the tunnel |
| `kernel/` | IOCTL and ETW bindings for the dausos-windows-kernel driver |
| `models/` | JSON messages of the control plane |
| `log/` | Log hook used by every Dausos module |

Implements the data plane of the [Dausos Protocol Specification v1.0](https://github.com/surfshark/dausos/blob/v1.1.0/SPECIFICATION.md) (§5, §6.1) and its control-plane messages (§3.2).

## Build

```sh
go vet ./...
GOOS=linux go vet ./...
GOOS=windows go vet ./...
```

## License

Dausos is licensed under the Apache License 2.0 (see LICENSE). That licence includes a patent licence for this code (section 3).
Implementing the protocol without this code is a different matter: see
[PATENTS.md](https://github.com/surfshark/dausos/blob/main/PATENTS.md) in the dausos repository.

## Trademarks

"Dausos" and the Dausos logo are trademarks of Surfshark Holding B.V. See [TRADEMARKS.md](https://github.com/surfshark/dausos/blob/main/TRADEMARKS.md).
If you build on this code, please say so: "based on Dausos by Surfshark".

## Security

Please report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every commit is signed off under the DCO (`git commit -s`).

## Governance

Dausos is maintained by Netflow UAB (Surfshark), part of the Surfshark group.
See [GOVERNANCE.md](https://github.com/surfshark/dausos/blob/main/GOVERNANCE.md).
