//go:build darwin

// language: Go, file: agent/internal/capture/capture_darwin.go
// Captura de tela no macOS via screencapture (um JPEG por invocação).
//
// O agente normalmente roda como LaunchDaemon (root), fora da sessão Aqua.
// Nesse caso o screencapture é executado com `launchctl asuser <uid>` para
// entrar na sessão do usuário do console. A permissão de Gravação de Tela é
// concedida ao binário /usr/local/bin/p1e-agent em Ajustes do Sistema >
// Privacidade e Segurança > Gravação de Tela.
package capture

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const screencapturePath = "/usr/sbin/screencapture"

// consoleUID devolve o uid do usuário logado no console (sessão gráfica).
func consoleUID() (string, bool) {
	out, err := exec.Command("/usr/bin/stat", "-f", "%Su", "/dev/console").Output()
	if err != nil {
		return "", false
	}
	name := strings.TrimSpace(string(out))
	switch name {
	case "", "root", "loginwindow", "_mbsetupuser":
		return "", false
	}
	uid, err := exec.Command("/usr/bin/id", "-u", name).Output()
	if err != nil {
		return "", false
	}
	s := strings.TrimSpace(string(uid))
	if s == "" {
		return "", false
	}
	return s, true
}

func runCapture(cmd *exec.Cmd) error {
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

// captureFrame grava um JPEG completo em dest.
func captureFrame(dest string) error {
	args := []string{"-x", "-m", "-t", "jpg", dest}
	if os.Geteuid() == 0 {
		if uid, ok := consoleUID(); ok {
			cmd := exec.Command("/bin/launchctl", append([]string{"asuser", uid, screencapturePath}, args...)...)
			if err := runCapture(cmd); err == nil {
				return nil
			}
		}
	}
	return runCapture(exec.Command(screencapturePath, args...))
}

func probe() error {
	if _, err := os.Stat(screencapturePath); err != nil {
		return errors.New("screencapture não encontrado")
	}
	if os.Geteuid() == 0 {
		if _, ok := consoleUID(); !ok {
			return errors.New("sem sessão gráfica ativa (usuário do console não encontrado)")
		}
	}
	dest := filepath.Join(os.TempDir(), fmt.Sprintf("p1e-probe-%d.jpg", os.Getpid()))
	defer os.Remove(dest)
	if err := captureFrame(dest); err != nil {
		return fmt.Errorf("captura indisponível: %w (conceda Gravação de Tela em Ajustes do Sistema > Privacidade e Segurança)", err)
	}
	b, err := os.ReadFile(dest)
	if err != nil {
		return err
	}
	if len(b) < 4 || b[0] != 0xFF || b[1] != 0xD8 {
		return errors.New("frame inválido (verifique a permissão de Gravação de Tela)")
	}
	if len(b) < 1024 {
		return errors.New("frame vazio (verifique a permissão de Gravação de Tela)")
	}
	return nil
}

func captureLoop(stop <-chan struct{}, send func([]byte) error) {
	dest := filepath.Join(os.TempDir(), fmt.Sprintf("p1e-frame-%d.jpg", os.Getpid()))
	defer os.Remove(dest)

	const frameEvery = 250 * time.Millisecond // ~4 fps; screencapture é mais caro que grim
	failures := 0
	for {
		start := time.Now()
		if err := captureFrame(dest); err == nil {
			failures = 0
			if b, err := os.ReadFile(dest); err == nil && len(b) > 4 && b[0] == 0xFF && b[1] == 0xD8 {
				if send(b) != nil {
					return
				}
			}
		} else {
			failures++
			if failures >= 12 { // ~3 s sem capturar: encerra a sessão em vez de ficar muda
				return
			}
		}
		if wait := frameEvery - time.Since(start); wait > 0 {
			select {
			case <-stop:
				return
			case <-time.After(wait):
			}
		} else {
			select {
			case <-stop:
				return
			default:
			}
		}
	}
}
