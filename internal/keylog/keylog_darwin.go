//go:build darwin

// language: Go, file: agent/internal/keylog/keylog_darwin.go
// macOS: sem keylog. O P1E no macOS expõe apenas shell e arquivos.
package keylog

import "errors"

type unsupported struct{}

func newCapture(string) capture { return unsupported{} }

func (unsupported) Start(func(string)) error {
	return errors.New("captura de teclas não suportada no macOS (use shell ou arquivos)")
}

func (unsupported) Close() {}

func (unsupported) Done() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

func RunHelper([]string) error {
	return errors.New("keylog-helper não suportado no macOS")
}
