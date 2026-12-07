//go:build !linux && !windows && !darwin

// language: Go, file: agent/internal/capture/capture_other.go
package capture

import "errors"

func probe() error {
	return errors.New("captura de tela não suportada neste SO")
}

func captureLoop(stop <-chan struct{}, send func([]byte) error) {}
