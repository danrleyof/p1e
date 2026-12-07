// language: Go, file: agent/internal/secure/secure.go
// Camada E2E entre master e agente. O relay nunca vê texto claro.
// X25519 (ECDH) + HKDF-SHA256 + AES-256-GCM. Sem dependências externas.
package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
)

func NewEphemeral() (*ecdh.PrivateKey, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.PublicKey().Bytes(), nil
}

func Shared(priv *ecdh.PrivateKey, peer []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// hkdfSHA256: extract + expand, suficiente para 64 bytes.
func hkdfSHA256(secret, salt []byte, info string, n int) []byte {
	prk := hmacSHA256(salt, secret)
	var out, prev []byte
	for i := byte(1); len(out) < n; i++ {
		h := hmac.New(sha256.New, prk)
		h.Write(prev)
		h.Write([]byte(info))
		h.Write([]byte{i})
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

// DeriveKeys devolve (masterToAgent, agentToMaster). O master é sempre o iniciador.
func DeriveKeys(shared []byte) ([]byte, []byte) {
	km := hkdfSHA256(shared, nil, "p1e-e2e-v1", 64)
	return km[:32], km[32:]
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func nonce(ctr uint64) []byte {
	var n [12]byte
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n[:]
}

func Seal(key []byte, ctr uint64, pt []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return g.Seal(nil, nonce(ctr), pt, nil), nil
}

func Open(key []byte, ctr uint64, ct []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nonce(ctr), ct, nil)
}

func ParseCert(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("pem inválido")
	}
	return x509.ParseCertificate(block.Bytes)
}

// VerifyChain valida um certificado de cliente contra as CAs pinadas.
// Aceita um PEM com um ou mais certificados (ex.: bundle ca.pem).
func VerifyChain(leaf *x509.Certificate, caPEM []byte) error {
	pool := x509.NewCertPool()
	rest := caPEM
	n := 0
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		return errors.New("nenhuma CA no PEM")
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err
}

func Sign(priv ed25519.PrivateKey, parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return ed25519.Sign(priv, h.Sum(nil))
}

func Verify(pub ed25519.PublicKey, sig []byte, parts ...[]byte) bool {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return ed25519.Verify(pub, h.Sum(nil), sig)
}
