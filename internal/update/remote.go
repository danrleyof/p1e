// language: Go, file: agent/internal/update/remote.go
// Handler da sessão `update`: recebe um header JSON + o binário assinado,
// verifica SHA-256/Ed25519, instala e reinicia o próprio processo.
// O master só alcança esta sessão com certificado de master válido (E2E).
package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/danrleyof/p1e/internal/config"
)

const maxUpdateSize = 64 << 20

type header struct {
	Version string `json:"version"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256,omitempty"`
	Sig     string `json:"sig"`
}

// Handler implementa o contrato de sessão do transport
// (Start/OnData/Close/Done).
type Handler struct {
	cfg  *config.Config
	send func([]byte) error

	mu     sync.Mutex
	buf    []byte
	hdr    *header
	data   []byte
	failed bool

	done chan struct{}
	once sync.Once
}

func NewHandler(cfg *config.Config) *Handler {
	return &Handler{cfg: cfg, done: make(chan struct{})}
}

func (h *Handler) Start(send func([]byte) error) error {
	h.send = send
	return nil
}

func (h *Handler) Done() <-chan struct{} { return h.done }

func (h *Handler) Close() {
	h.once.Do(func() { close(h.done) })
}

func (h *Handler) OnData(b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failed {
		return
	}
	if h.hdr == nil {
		h.buf = append(h.buf, b...)
		i := bytes.IndexByte(h.buf, '\n')
		if i < 0 {
			if len(h.buf) > 4096 {
				h.failLocked("header grande demais")
			}
			return
		}
		var hd header
		if err := json.Unmarshal(h.buf[:i], &hd); err != nil {
			h.failLocked("header inválido: " + err.Error())
			return
		}
		if hd.Version == "" || hd.Size <= 0 || hd.Size > maxUpdateSize || hd.Sig == "" {
			h.failLocked("header incompleto")
			return
		}
		h.hdr = &hd
		h.data = make([]byte, 0, hd.Size)
		rest := h.buf[i+1:]
		h.buf = nil
		h.appendLocked(rest)
		return
	}
	h.appendLocked(b)
}

func (h *Handler) appendLocked(b []byte) {
	if len(h.data)+len(b) > int(h.hdr.Size) {
		h.failLocked("payload maior que o declarado")
		return
	}
	h.data = append(h.data, b...)
	if len(h.data) == int(h.hdr.Size) {
		h.installLocked()
	}
}

func (h *Handler) installLocked() {
	hdr := h.hdr
	data := h.data

	sum := sha256.Sum256(data)
	if hdr.SHA256 != "" && !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(hdr.SHA256)) {
		h.failLocked("sha256 não confere")
		return
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr.Sig))
	if err != nil || len(sig) == 0 {
		h.failLocked("assinatura ausente ou inválida")
		return
	}
	self, err := ApplyBytes(h.cfg, data, sig, hdr.Version, hdr.SHA256)
	if err != nil {
		h.failLocked(err.Error())
		return
	}
	h.reply(map[string]any{"ok": true, "version": hdr.Version})
	go func() {
		// dá tempo do "ok" sair pelo TLS antes de trocar a imagem do processo
		time.Sleep(700 * time.Millisecond)
		_ = restartSelf(self)
	}()
}

func (h *Handler) failLocked(msg string) {
	h.failed = true
	h.reply(map[string]any{"ok": false, "err": msg})
}

func (h *Handler) reply(v map[string]any) {
	if h.send == nil {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	_ = h.send(append(b, '\n'))
}
