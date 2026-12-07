// language: Go, file: agent/internal/enroll/platform.go
package enroll

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// osName prefere o nome amigável do SO: macOS via sw_vers, Linux via
// PRETTY_NAME do /etc/os-release, com fallback para o GOOS.
func osName() string {
	if runtime.GOOS == "darwin" {
		out, err := exec.Command("/usr/bin/sw_vers", "-productVersion").Output()
		if err == nil {
			if v := strings.TrimSpace(string(out)); v != "" {
				return "macOS " + v
			}
		}
		return "macOS"
	}
	b, err := os.ReadFile("/etc/os-release")
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				v := strings.TrimPrefix(line, "PRETTY_NAME=")
				return strings.Trim(v, `"`)
			}
		}
	}
	return runtime.GOOS
}

func archName() string {
	return runtime.GOARCH
}
