// language: Go, file: agent/internal/config/config.go
package config

import (
	"encoding/json"
	"os"
)

type Config struct {
	RelayAddr  string `json:"relay_addr"`
	RelayCA    string `json:"relay_ca"`
	ServerName string `json:"server_name,omitempty"`
	OrgCA      string `json:"org_ca"`
	StateDir   string `json:"state_dir"`
	Cert       string `json:"cert"`
	Key        string `json:"key"`
	AuditLog   string `json:"audit_log"`
	Shell      string `json:"shell"`
	UpdatePub  string `json:"update_pub"`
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
		c.StateDir = "/var/lib/p1e"
	}
	if c.Cert == "" {
		c.Cert = c.StateDir + "/agent.crt"
	}
	if c.Key == "" {
		c.Key = c.StateDir + "/agent.key"
	}
	if c.AuditLog == "" {
		c.AuditLog = "/var/log/p1e/audit.log"
	}
	if c.Shell == "" {
		c.Shell = defaultShell()
	}
	if c.RelayCA == "" {
		c.RelayCA = "/etc/p1e/relay-ca.crt"
	}
	if c.OrgCA == "" {
		c.OrgCA = "/etc/p1e/org-ca.crt"
	}
	return &c, nil
}
