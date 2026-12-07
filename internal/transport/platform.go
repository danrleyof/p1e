// language: Go, file: agent/internal/transport/platform.go
package transport

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func runtimeOS() string   { return runtime.GOOS }
func runtimeArch() string { return runtime.GOARCH }

// loadavg devolve o load average de 1 minuto. macOS não tem /proc; usa
// sysctl vm.loadavg ("{ 1.23 1.45 1.67 }").
func loadavg() string {
	if runtime.GOOS == "darwin" {
		out, err := exec.Command("/usr/sbin/sysctl", "-n", "vm.loadavg").Output()
		if err != nil {
			return ""
		}
		f := strings.Fields(strings.Trim(strings.TrimSpace(string(out)), "{} "))
		if len(f) > 0 {
			return f[0]
		}
		return ""
	}
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return ""
	}
	return strings.SplitN(string(b), " ", 2)[0]
}
