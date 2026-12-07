//go:build !linux && !windows && !darwin

// language: Go, file: agent/internal/cookie/scan_other.go
package cookie

func scan(stop <-chan struct{}, logf func(string, string, ...any), emit func(Cookie)) (int, int, int, error) {
	logf = safeLogf(logf)
	logf("aviso", "varredura de cookies não suportada neste sistema")
	return 0, 0, 0, nil
}
