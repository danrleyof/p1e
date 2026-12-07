// language: Go, file: agent/internal/shell/platform.go
package shell

import (
	"os"
	"runtime"
)

func defaultShell() string {
	if runtime.GOOS == "windows" {
		return "cmd.exe"
	}
	if runtime.GOOS == "darwin" {
		if _, err := os.Stat("/bin/zsh"); err == nil {
			return "/bin/zsh"
		}
	}
	return "/bin/bash"
}

func shellArgs() []string {
	if runtime.GOOS == "windows" {
		return nil
	}
	return []string{"-l"}
}
