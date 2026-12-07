// language: Go, file: agent/internal/cookie/crypt.go
// Primitivas usadas na decifra dos cookies do Chromium. Linux e macOS usam
// AES-128-CBC com IV de 16 espaços; Windows usa AES-256-GCM com a chave
// protegida por DPAPI no Local State.
package cookie

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"errors"

	"golang.org/x/crypto/pbkdf2"
)

var spacesIV = []byte("                ") // 16 * 0x20

func deriveKey(password, salt string, iter, n int) []byte {
	return pbkdf2.Key([]byte(password), []byte(salt), iter, n, sha1.New)
}

func aesCBCDecrypt(key, ct, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("cifra CBC com tamanho inválido")
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	return unpadPKCS7(out)
}

func aesGCMDecrypt(key, nonce, ct, tag []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 0, len(ct)+len(tag))
	buf = append(buf, ct...)
	buf = append(buf, tag...)
	return gcm.Open(nil, nonce, buf, nil)
}

func unpadPKCS7(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("texto vazio")
	}
	n := int(b[len(b)-1])
	if n == 0 || n > aes.BlockSize || n > len(b) {
		return nil, errors.New("padding inválido")
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, errors.New("padding inválido")
		}
	}
	return b[:len(b)-n], nil
}

// chromeCBC decifra um blob "v10"/"v11" (AES-CBC) com a chave dada.
func chromeCBC(blob, key []byte) (string, error) {
	if len(key) == 0 {
		return "", errors.New("chave indisponível")
	}
	pt, err := aesCBCDecrypt(key, blob[3:], spacesIV)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

func hasPrefix(b []byte, p string) bool { return len(b) >= len(p) && string(b[:len(p)]) == p }
