// language: Go, file: agent/internal/update/update.go
// Auto-update assinado (Ed25519) com anti-downgrade e substituição atômica.
package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/danrleyof/p1e/internal/config"
	"github.com/danrleyof/p1e/internal/state"
)

func loadPub(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("update.pub: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("update.pub: tamanho inválido")
	}
	return ed25519.PublicKey(raw), nil
}

func loadSig(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b))); err == nil && len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	if len(b) == ed25519.SignatureSize {
		return b, nil
	}
	return nil, errors.New("assinatura inválida")
}

func versionLess(a, b string) bool {
	pa, pb := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// Apply verifica a assinatura, recusa downgrade e substitui o binário atual.
func Apply(cfg *config.Config, binPath, sigPath, newVersion string) error {
	bin, err := os.ReadFile(binPath)
	if err != nil {
		return err
	}
	sig, err := loadSig(sigPath)
	if err != nil {
		return err
	}
	_, err = applyVerified(cfg, bin, sig, newVersion)
	return err
}

// ApplyBytes instala um binário recebido pela sessão `update`. Verifica o
// SHA-256 declarado (se houver), a assinatura Ed25519 e o anti-downgrade.
// Devolve o caminho do executável instalado, para o restart.
func ApplyBytes(cfg *config.Config, bin, sig []byte, newVersion, wantSHA string) (string, error) {
	if wantSHA != "" {
		sum := sha256.Sum256(bin)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(wantSHA)) {
			return "", errors.New("sha256 do update não confere")
		}
	}
	return applyVerified(cfg, bin, sig, newVersion)
}

func applyVerified(cfg *config.Config, bin, sig []byte, newVersion string) (string, error) {
	if newVersion == "" {
		return "", errors.New("versão nova obrigatória")
	}
	pub, err := loadPub(cfg.UpdatePub)
	if err != nil {
		return "", err
	}
	if !ed25519.Verify(pub, bin, sig) {
		return "", errors.New("assinatura do update inválida")
	}
	cur := state.LoadVersion(cfg.StateDir)
	if cur != "" && !versionLess(cur, newVersion) {
		return "", fmt.Errorf("downgrade recusado: atual=%s novo=%s", cur, newVersion)
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if err := applyExecutable(self, bin); err != nil {
		return "", err
	}
	if err := state.SaveVersion(cfg.StateDir, newVersion); err != nil {
		return self, err
	}
	return self, nil
}
