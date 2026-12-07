//go:build windows

// language: Go, file: agent/internal/capture/capture_windows.go
package capture

import (
	"errors"
	"os/exec"
)

func probe() error {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		return errors.New("ffmpeg não encontrado (captura gdigrab)")
	}
	return nil
}

func captureLoop(stop <-chan struct{}, send func([]byte) error) {
	cmd := exec.Command("ffmpeg",
		"-hide_banner", "-loglevel", "error",
		"-f", "gdigrab", "-framerate", "8", "-i", "desktop",
		"-f", "mjpeg", "-q:v", "5", "-",
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		return
	}
	go func() {
		<-stop
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()
	splitJPEG(stdout, send)
	_ = cmd.Wait()
}
