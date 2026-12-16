// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package models

type ConnectClientMessage struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	CurvePublic []byte `json:"curve_key"`
	KemPublic   []byte `json:"kem_key"`
	LinkMTU     int    `json:"link_mtu"`

	EncryptionAlgorithm   int `json:"encryption_algorithm"`
	EncryptTransportCount int `json:"encrypt_transport_count"`
	DecryptTransportCount int `json:"decrypt_transport_count"`
	TUNReaderCount        int `json:"tun_reader_count"`
	UDPReaderCount        int `json:"udp_reader_count"`
	ExpectedMultistream   int `json:"expected_multistream"`
	ProtocolVersion       int `json:"protocol_version"`
}

type SessionServerMessage struct {
	ExitIP               string   `json:"exit_ip"`
	Ports                []uint32 `json:"ports"`
	InternalAddress      string   `json:"internal_address"`
	ServerAddress        string   `json:"peer_address"`
	SessionID            string   `json:"session_id"`
	CurvePublic          []byte   `json:"curve_key"`
	CipherText           []byte   `json:"cipher_text"`
	ConfirmationTag      []byte   `json:"confirmation_tag"`
	TunnelMTU            int      `json:"tunnel_mtu"`
	RekeyIntervalSeconds int      `json:"rekey_interval_seconds"`
	RekeyGracePeriod     int      `json:"rekey_grace_period"`
	ProtocolVersion      int      `json:"protocol_version"`
}

type DisconnectClientMessage struct {
	Username   string `json:"username"`
	SessionID  string `json:"session_id"`
	ControlKey []byte `json:"control_key"`
}

type RekeyClientMessage struct {
	SessionID   string `json:"session_id"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	CurvePublic []byte `json:"curve_key"`
	KemPublic   []byte `json:"kem_key"`
	ControlKey  []byte `json:"control_key"`
}
