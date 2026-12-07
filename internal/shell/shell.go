// language: Go, file: agent/internal/shell/shell.go
// PTY root próprio (Unix PTY / Windows ConPTY), sem DISPLAY/WAYLAND_DISPLAY.
package shell

import (
	"os"
	"strings"
	"sync"

	"github.com/aymanbagabas/go-pty"
)

type Handler struct {
	shell    string
	mu       sync.Mutex
	p        pty.Pty
	cmd      *pty.Cmd
	closed   bool
	done     chan struct{}
	doneOnce sync.Once
}

func New(shellPath string) *Handler {
	if shellPath == "" {
		shellPath = defaultShell()
	}
	return &Handler{shell: shellPath, done: make(chan struct{})}
}

func cleanEnv() []string {
	out := make([]string, 0, len(os.Environ()))
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "DISPLAY=") || strings.HasPrefix(e, "WAYLAND_DISPLAY=") {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (h *Handler) Start(send func([]byte) error) error {
	p, err := pty.New()
	if err != nil {
		return err
	}
	cmd := p.Command(h.shell, shellArgs()...)
	cmd.Env = cleanEnv()
	if err := cmd.Start(); err != nil {
		_ = p.Close()
		return err
	}
	h.mu.Lock()
	h.p = p
	h.cmd = cmd
	h.mu.Unlock()

	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := p.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				if send(chunk) != nil {
					h.doneOnce.Do(func() { close(h.done) })
					return
				}
			}
			if err != nil {
				h.doneOnce.Do(func() { close(h.done) })
				return
			}
		}
	}()
	return nil
}

// Done fecha quando o PTY termina (ex.: usuário digitou exit).
func (h *Handler) Done() <-chan struct{} { return h.done }

func (h *Handler) OnData(b []byte) {
	h.mu.Lock()
	p := h.p
	h.mu.Unlock()
	if p != nil {
		_, _ = p.Write(b)
	}
}

func (h *Handler) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	p, cmd := h.p, h.cmd
	h.mu.Unlock()

	if p != nil {
		_ = p.Close()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}
