// language: Go, file: agent/internal/update/remote_test.go
package update

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/danrleyof/p1e/internal/config"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller falhou")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

// TestHandlerRejectsBadSignature garante que o handler só instala depois de
// completar o payload e que assinatura inválida devolve ok:false sem tocar
// no executável.
func TestHandlerRejectsBadSignature(t *testing.T) {
	root := repoRoot(t)
	cfg := &config.Config{
		UpdatePub: filepath.Join(root, "certs", "update.pub"),
		StateDir:  t.TempDir(),
	}
	h := NewHandler(cfg)
	var reply []byte
	if err := h.Start(func(b []byte) error {
		reply = append([]byte(nil), b...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	payload := []byte("binario-qualquer")
	hdr, _ := json.Marshal(header{
		Version: "9.9.9",
		Size:    int64(len(payload)),
		Sig:     base64.StdEncoding.EncodeToString(make([]byte, 64)),
	})
	h.OnData(append(hdr, '\n'))
	if len(reply) != 0 {
		t.Fatalf("respondeu antes de completar o payload: %s", reply)
	}
	h.OnData(payload)
	if len(reply) == 0 {
		t.Fatal("não respondeu depois do payload")
	}
	var res struct {
		OK  bool   `json:"ok"`
		Err string `json:"err"`
	}
	if err := json.Unmarshal(reply, &res); err != nil {
		t.Fatalf("resposta inválida: %v (%s)", err, reply)
	}
	if res.OK {
		t.Fatal("aceitou assinatura inválida")
	}
	if res.Err == "" {
		t.Fatal("erro vazio")
	}
}
