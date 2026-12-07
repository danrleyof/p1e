// language: Go, file: agent/internal/transport/platform.go
package transport

import "runtime"

func runtimeOS() string   { return runtime.GOOS }
func runtimeArch() string { return runtime.GOARCH }
