// language: Go, file: agent/internal/state/state.go
// Arquivos pequenos do agente: agent_id e versão instalada (anti-downgrade).
package state

import (
	"os"
	"path/filepath"
	"strings"
)

func agentIDPath(dir string) string { return filepath.Join(dir, "agent_id") }
func versionPath(dir string) string { return filepath.Join(dir, "version") }

func SaveAgentID(dir, id string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(agentIDPath(dir), []byte(id+"\n"), 0o600)
}

func LoadAgentID(dir string) (string, error) {
	b, err := os.ReadFile(agentIDPath(dir))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func SaveVersion(dir, v string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(versionPath(dir), []byte(v+"\n"), 0o600)
}

func LoadVersion(dir string) string {
	b, err := os.ReadFile(versionPath(dir))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
