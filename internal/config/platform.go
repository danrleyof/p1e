// language: Go, file: agent/internal/config/platform.go
package config

import (
	"os"
	"path/filepath"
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

func defaultConfigDir() string {
	switch runtime.GOOS {
	case "darwin":
		return "/usr/local/etc/p1e"
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "p1e")
	default:
		return "/etc/p1e"
	}
}

// DefaultConfigPath devolve o agent.json padrão do SO.
func DefaultConfigPath() string {
	return filepath.Join(defaultConfigDir(), "agent.json")
}

func defaultStateDir() string {
	switch runtime.GOOS {
	case "darwin":
		return "/usr/local/var/lib/p1e"
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "p1e", "state")
	default:
		return "/var/lib/p1e"
	}
}

func defaultAuditLog() string {
	switch runtime.GOOS {
	case "darwin":
		return "/usr/local/var/log/p1e/audit.log"
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "p1e", "state", "audit.log")
	default:
		return "/var/log/p1e/audit.log"
	}
}

func defaultRelayCA() string {
	return filepath.Join(defaultConfigDir(), "ca.pem")
}

// Default monta a configuração mínima usada antes de existir um agent.json.
func Default() *Config {
	sd := defaultStateDir()
	return &Config{
		RelayCA:   defaultRelayCA(),
		OrgCA:     defaultRelayCA(),
		StateDir:  sd,
		Cert:      filepath.Join(sd, "agent.crt"),
		Key:       filepath.Join(sd, "agent.key"),
		AuditLog:  defaultAuditLog(),
		Shell:     defaultShell(),
		UpdatePub: filepath.Join(defaultConfigDir(), "update.pub"),
	}
}
