//go:build windows

// language: Go, file: agent/internal/update/platform_windows.go
// O Windows trava o executável em execução para escrita, mas permite
// renomeá-lo. Renomeia o atual para .old, coloca o novo no lugar e sobe uma
// nova instância destacada; o processo antigo sai em seguida.
package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

const (
	createNewProcessGroup = 0x00000200
	detachedProcess       = 0x00000008
)

func applyExecutable(self string, bin []byte) error {
	tmp := filepath.Join(filepath.Dir(self), ".p1e-agent.new")
	old := self + ".old"
	if err := os.WriteFile(tmp, bin, 0o755); err != nil {
		return err
	}
	_ = os.Remove(old)
	if err := os.Rename(self, old); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, self); err != nil {
		_ = os.Rename(old, self)
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func restartSelf(self string) error {
	_ = os.Remove(self + ".old")
	cmd := exec.Command(self, os.Args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: detachedProcess | createNewProcessGroup,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}
