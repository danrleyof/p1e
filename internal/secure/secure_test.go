// language: Go, file: agent/internal/secure/secure_test.go
package secure

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestECDHKeyAgreement(t *testing.T) {
	ma, mpub, err := NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	aa, apub, err := NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	sm, err := Shared(ma, apub)
	if err != nil {
		t.Fatal(err)
	}
	sa, err := Shared(aa, mpub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sm, sa) {
		t.Fatal("shared secrets divergem")
	}
	m2a, a2m := DeriveKeys(sm)
	m2a2, a2m2 := DeriveKeys(sa)
	if !bytes.Equal(m2a, m2a2) || !bytes.Equal(a2m, a2m2) {
		t.Fatal("chaves derivadas divergem")
	}
	if bytes.Equal(m2a, a2m) {
		t.Fatal("direções usam a mesma chave")
	}
}

func TestSealOpen(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	pt := []byte("shell root")
	ct, err := Seal(key, 0, pt)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(key, 0, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatal("plaintext alterado")
	}
	if _, err := Open(key, 1, ct); err == nil {
		t.Fatal("nonce errado deveria falhar")
	}
	ct[len(ct)-1] ^= 0xff
	if _, err := Open(key, 0, ct); err == nil {
		t.Fatal("ciphertext adulterado deveria falhar")
	}
}

func TestSignVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sid := []byte("sessao")
	meph := bytes.Repeat([]byte{1}, 32)
	agent := []byte("agent-id")
	sig := Sign(priv, sid, meph, agent)
	if !Verify(pub, sig, sid, meph, agent) {
		t.Fatal("assinatura válida recusada")
	}
	if Verify(pub, sig, sid, meph, []byte("outro")) {
		t.Fatal("assinatura aceita com transcript errado")
	}
}
