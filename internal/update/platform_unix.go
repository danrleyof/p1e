//go:build linux || darwin

// language: Go, file: agent/internal/update/platform_unix.go
// No Linux/macOS o binário em execução pode ser substituído por rename (o
// inode antigo segue aberto) e o processo pode trocar de imagem com execve,
// mantendo o mesmo PID — o systemd/launchd nem percebe.
package update

import (
	"os"
	"path/filepath"
	"syscall"
)

func applyExecutable(self string, bin []byte) error {
	tmp := filepath.Join(filepath.Dir(self), ".p1e-agent.new")
	if err := os.WriteFile(tmp, bin, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, self); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func restartSelf(self string) error {
	args := append([]string{self}, os.Args[1:]...)
	return syscall.Exec(self, args, os.Environ())
}
