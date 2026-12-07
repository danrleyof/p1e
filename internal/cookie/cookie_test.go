// language: Go, file: agent/internal/cookie/cookie_test.go
package cookie

import (
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func encryptCBC(t *testing.T, key, pt []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(pt)%aes.BlockSize
	buf := append([]byte(nil), pt...)
	for i := 0; i < pad; i++ {
		buf = append(buf, byte(pad))
	}
	out := make([]byte, len(buf))
	cipher.NewCBCEncrypter(block, spacesIV).CryptBlocks(out, buf)
	return append([]byte("v10"), out...)
}

func TestChromeReadAndDecrypt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Cookies")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE cookies(
		host_key TEXT, name TEXT, path TEXT, value TEXT, encrypted_value BLOB,
		expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER)`); err != nil {
		t.Fatal(err)
	}
	key := deriveKey("peanuts", "saltysalt", 1, 16)
	enc := encryptCBC(t, key, []byte("sessao-secreta"))
	if _, err := db.Exec(`INSERT INTO cookies VALUES
		('.example.com','sid','/','',?,0,1,1),
		('plain.test','lit','/x','valor-puro',NULL,0,0,0)`, enc); err != nil {
		t.Fatal(err)
	}
	db.Close()

	var got []Cookie
	dec := func(blob []byte) (string, error) { return chromeCBC(blob, key) }
	n, err := readChrome(path, "Chrome", "Default", dec, func(c Cookie) { got = append(got, c) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || len(got) != 2 {
		t.Fatalf("esperava 2 cookies, veio n=%d len=%d", n, len(got))
	}
	byName := map[string]Cookie{}
	for _, c := range got {
		byName[c.Name] = c
	}
	if byName["sid"].Value != "sessao-secreta" || !byName["sid"].HTTPOnly || !byName["sid"].Secure {
		t.Fatalf("cookie cifrado errado: %+v", byName["sid"])
	}
	if byName["lit"].Value != "valor-puro" {
		t.Fatalf("cookie puro errado: %+v", byName["lit"])
	}
}

func TestFirefoxRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cookies.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE moz_cookies(
		host TEXT, name TEXT, path TEXT, value TEXT, expiry INTEGER,
		isSecure INTEGER, isHttpOnly INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO moz_cookies VALUES
		('.site.test','auth','/','abc123',4102444800,1,0)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	var got []Cookie
	n, err := readFirefox(path, "Firefox", "default-release", func(c Cookie) { got = append(got, c) })
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if got[0].Value != "abc123" || got[0].Expires != 4102444800 {
		t.Fatalf("cookie firefox errado: %+v", got[0])
	}
}

func TestChromeExpiry(t *testing.T) {
	// 2024-01-01T00:00:00Z em microssegundos desde 1601-01-01.
	const unix = int64(1704067200)
	webkit := (unix + 11644473600) * 1_000_000
	if got := chromeExpiry(webkit); got != unix {
		t.Fatalf("expiry: got %d want %d", got, unix)
	}
	if got := chromeExpiry(0); got != 0 {
		t.Fatalf("sessão deveria ser 0, veio %d", got)
	}
}
