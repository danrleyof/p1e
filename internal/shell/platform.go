// language: Go, file: agent/internal/shell/platform.go
package shell

import "runtime"

func defaultShell() string {
	if runtime.GOOS == "windows" {
		return "cmd.exe"
	}
	return "/bin/bash"
}

func shellArgs() []string {
	if runtime.GOOS == "windows" {
		return nil
	}
	return []string{"-l"}
}
