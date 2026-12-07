// language: Go, file: agent/internal/capture/capture.go
// Captura de tela -> frames JPEG/MJPEG. O backend é específico do SO/sessão
// (Wayland via grim, X11 via ffmpeg x11grab). Não existe canal de input: o
// agente só lê frames, nunca injeta mouse/teclado.
package capture

import (
	"bytes"
	"io"
	"sync"
)

type Handler struct {
	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}
	doneOnce sync.Once
}

func New() *Handler {
	return &Handler{stop: make(chan struct{}), done: make(chan struct{})}
}

func (h *Handler) Done() <-chan struct{} { return h.done }

func (h *Handler) Start(send func([]byte) error) error {
	// probe é síncrono: se não houver backend utilizável, a sessão é recusada
	// com o motivo real em vez de aceitar e ficar muda.
	if err := probe(); err != nil {
		return err
	}
	go func() {
		defer h.doneOnce.Do(func() { close(h.done) })
		captureLoop(h.stop, send)
	}()
	return nil
}

// OnData é ignorado: a sessão de tela é estritamente view-only.
func (h *Handler) OnData([]byte) {}

func (h *Handler) Close() {
	h.stopOnce.Do(func() { close(h.stop) })
}

var soi = []byte{0xFF, 0xD8}
var eoi = []byte{0xFF, 0xD9}

// splitJPEG separa um stream MJPEG contínuo em frames JPEG completos.
func splitJPEG(r io.Reader, send func([]byte) error) {
	buf := make([]byte, 64*1024)
	var acc []byte
	for {
		n, err := r.Read(buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			for {
				i := bytes.Index(acc, soi)
				if i < 0 {
					if len(acc) > 1 {
						acc = acc[len(acc)-1:]
					}
					break
				}
				j := bytes.Index(acc[i+2:], eoi)
				if j < 0 {
					if i > 0 {
						acc = acc[i:]
					}
					break
				}
				end := i + 2 + j + 2
				frame := make([]byte, end-i)
				copy(frame, acc[i:end])
				if send(frame) != nil {
					return
				}
				acc = acc[end:]
			}
		}
		if err != nil {
			return
		}
	}
}
