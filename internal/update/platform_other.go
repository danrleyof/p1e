//go:build !linux && !darwin && !windows

// language: Go, file: agent/internal/update/platform_other.go
package update

import (
	"os"
	"path/filepath"
)

func applyExecutable(self string, bin []byte) error {
	tmp := filepath.Join(filepath.Dir(self), ".p1e-agent.new")
	if err := os.WriteFile(tmp, bin, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmp, self); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func restartSelf(string) error {
	os.Exit(0)
	return nil
}
