// language: Go, file: agent/internal/config/config.go
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

type Config struct {
	RelayAddr    string `json:"relay_addr"`
	RelayCA      string `json:"relay_ca"`
	ServerName   string `json:"server_name,omitempty"`
	OrgCA        string `json:"org_ca"`
	StateDir     string `json:"state_dir"`
	Cert         string `json:"cert"`
	Key          string `json:"key"`
	AuditLog     string `json:"audit_log"`
	Shell        string `json:"shell"`
	UpdatePub    string `json:"update_pub"`
	KeylogLayout string `json:"keylog_layout,omitempty"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.StateDir == "" {
		c.StateDir = defaultStateDir()
	}
	if c.Cert == "" {
		c.Cert = filepath.Join(c.StateDir, "agent.crt")
	}
	if c.Key == "" {
		c.Key = filepath.Join(c.StateDir, "agent.key")
	}
	if c.AuditLog == "" {
		c.AuditLog = defaultAuditLog()
	}
	if c.Shell == "" {
		c.Shell = defaultShell()
	}
	if c.RelayCA == "" {
		c.RelayCA = defaultRelayCA()
	}
	if c.OrgCA == "" {
		c.OrgCA = defaultRelayCA()
	}
	if c.UpdatePub == "" {
		c.UpdatePub = filepath.Join(defaultConfigDir(), "update.pub")
	}
	return &c, nil
}
