// language: Go, file: agent/internal/wire/wire_test.go
package wire

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := &Msg{
		Type:      "data",
		SessionID: "abc",
		Payload:   []byte{0, 1, 2, 255},
		Agents:    []AgentInfo{{ID: "x", Status: "online"}},
	}
	if err := Write(&buf, in); err != nil {
		t.Fatal(err)
	}
	out, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if out.Type != in.Type || out.SessionID != in.SessionID {
		t.Fatal("campos divergem")
	}
	if !bytes.Equal(out.Payload, in.Payload) {
		t.Fatal("payload divergente")
	}
	if len(out.Agents) != 1 || out.Agents[0].ID != "x" {
		t.Fatal("agents divergentes")
	}
}

func TestRejectOversizeHeader(t *testing.T) {
	// header anunciando 0 bytes deve ser recusado
	buf := bytes.NewBuffer([]byte{0, 0, 0, 0})
	if _, err := Read(buf); err == nil {
		t.Fatal("frame vazio deveria falhar")
	}
}
