//go:build darwin

// language: Go, file: agent/internal/capture/capture_darwin.go
// macOS não expõe sessão de tela no P1E. Aqui ficam apenas shell e arquivos.
// probe recusa a abertura para que o painel mostre o motivo real em vez de
// abrir um stream vazio.
package capture

import "errors"

func probe() error {
	return errors.New("sessão de tela não suportada no macOS (use shell ou arquivos)")
}

func captureLoop(stop <-chan struct{}, send func([]byte) error) {}
