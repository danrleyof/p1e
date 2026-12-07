// language: Go, file: agent/internal/wire/wire.go
// Envelope de mensagens do P1E: 4 bytes big-endian de tamanho + JSON.
// Os campos binários são []byte (JSON serializa como base64).
package wire

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

const MaxFrame = 8 << 20

type AgentInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"` // blob cifrado com P1E_NAME_KEY (só o master decifra)
	Status   string `json:"status,omitempty"`
	Approved bool   `json:"approved,omitempty"`
	LastSeen int64  `json:"last_seen,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	OS       string `json:"os,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Version  string `json:"version,omitempty"`
}

type Msg struct {
	Type string `json:"t"`

	Token string `json:"token,omitempty"`
	CSR   []byte `json:"csr,omitempty"`
	Cert  []byte `json:"cert,omitempty"`

	AgentID  string `json:"agent_id,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	OS       string `json:"os,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Version  string `json:"version,omitempty"`

	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`

	TS   int64  `json:"ts,omitempty"`
	Load string `json:"load,omitempty"`

	Agents []AgentInfo `json:"agents,omitempty"`
	Name   string      `json:"name,omitempty"`

	SessionID   string `json:"sid,omitempty"`
	Kind        string `json:"kind,omitempty"`
	MasterEph   []byte `json:"meph,omitempty"`
	MasterSig   []byte `json:"msig,omitempty"`
	MasterChain []byte `json:"mchain,omitempty"`
	AgentEph    []byte `json:"aeph,omitempty"`
	AgentSig    []byte `json:"asig,omitempty"`
	AgentChain  []byte `json:"achain,omitempty"`
	Payload     []byte `json:"payload,omitempty"`

	OK     bool   `json:"ok,omitempty"`
	Reason string `json:"reason,omitempty"`
	Err    string `json:"err,omitempty"`
}

func Write(w io.Writer, m *Msg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > MaxFrame {
		return fmt.Errorf("frame grande demais: %d", len(b))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func Read(r io.Reader) (*Msg, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrame {
		return nil, fmt.Errorf("frame inválido: %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	var m Msg
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}
