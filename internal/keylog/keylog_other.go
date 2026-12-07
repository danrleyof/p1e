//go:build !linux && !windows && !darwin

// language: Go, file: agent/internal/keylog/keylog_other.go
package keylog

import "errors"

type unsupported struct{}

func newCapture(string) capture { return unsupported{} }

func (unsupported) Start(func(string)) error {
	return errors.New("captura de teclas não suportada neste sistema")
}

func (unsupported) Close() {}

func (unsupported) Done() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

func RunHelper([]string) error {
	return errors.New("keylog-helper não suportado neste sistema")
}
