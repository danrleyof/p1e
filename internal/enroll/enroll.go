// language: Go, file: agent/internal/enroll/enroll.go
// Enrollment do agente: gera par Ed25519, CSR com CN aleatório, conecta ao
// relay (server-auth), envia token e recebe o certificado assinado pela agent-ca.
package enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/danrleyof/p1e/internal/buildinfo"
	"github.com/danrleyof/p1e/internal/config"
	"github.com/danrleyof/p1e/internal/state"
	"github.com/danrleyof/p1e/internal/wire"
)

func hostOf(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func fetchCA(url, dest string) error {
	if url == "" {
		return nil
	}
	cl := &http.Client{Timeout: 30 * time.Second}
	resp, err := cl.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ca-url: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dest, b, 0o644)
}

func Run(cfg *config.Config, token, relayAddr, caURL string) error {
	if token == "" {
		return errors.New("--token obrigatório")
	}
	if relayAddr != "" {
		cfg.RelayAddr = relayAddr
	}
	if cfg.RelayAddr == "" {
		return errors.New("relay não definido")
	}
	if err := fetchCA(caURL, cfg.RelayCA); err != nil {
		return fmt.Errorf("baixar ca: %w", err)
	}

	rawID := make([]byte, 16)
	if _, err := rand.Read(rawID); err != nil {
		return err
	}
	agentID := hex.EncodeToString(rawID)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: agentID}}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		return err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	caPEM, err := os.ReadFile(cfg.RelayCA)
	if err != nil {
		return fmt.Errorf("relay-ca (%s): %w", cfg.RelayCA, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("relay-ca inválida")
	}
	serverName := cfg.ServerName
	if serverName == "" {
		serverName = hostOf(cfg.RelayAddr)
	}

	d := &net.Dialer{Timeout: 15 * time.Second}
	raw, err := d.Dial("tcp", cfg.RelayAddr)
	if err != nil {
		return fmt.Errorf("conectar %s: %w", cfg.RelayAddr, err)
	}
	defer raw.Close()
	conn := tls.Client(raw, &tls.Config{
		ServerName: serverName,
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
	})
	if err := conn.Handshake(); err != nil {
		return fmt.Errorf("TLS: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	host, _ := os.Hostname()
	if err := wire.Write(conn, &wire.Msg{
		Type:     "enroll",
		Token:    token,
		CSR:      csrPEM,
		Hostname: host,
		OS:       osName(),
		Arch:     archName(),
		Version:  buildinfo.Version,
	}); err != nil {
		return err
	}

	m, err := wire.Read(conn)
	if err != nil {
		return err
	}
	if m.Type != "enrolled" || len(m.Cert) == 0 {
		return fmt.Errorf("enrollment recusado: %s", m.Err)
	}

	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := os.WriteFile(cfg.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(cfg.Cert, m.Cert, 0o644); err != nil {
		return err
	}
	if err := state.SaveAgentID(cfg.StateDir, m.AgentID); err != nil {
		return err
	}
	fmt.Printf("enrolled: agent_id=%s\n", m.AgentID)
	return nil
}
