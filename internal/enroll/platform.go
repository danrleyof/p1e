// language: Go, file: agent/internal/enroll/platform.go
package enroll

import (
	"os"
	"runtime"
	"strings"
)

// osName prefere PRETTY_NAME do /etc/os-release ("Ubuntu 24.04.1 LTS"),
// com fallback para o GOOS.
func osName() string {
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
