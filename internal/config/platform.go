// language: Go, file: agent/internal/config/platform.go
package config

import "runtime"

func defaultShell() string {
	if runtime.GOOS == "windows" {
		return "cmd.exe"
	}
	return "/bin/bash"
}
