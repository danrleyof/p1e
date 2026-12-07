//go:build linux

// language: Go, file: agent/internal/cookie/scan_linux_test.go
package cookie

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestHandlerScanFindsChromeAndFirefox(t *testing.T) {
	home := t.TempDir()

	// Chrome: .config/google-chrome/Default/Network/Cookies
	chromeDir := filepath.Join(home, ".config/google-chrome/Default/Network")
	if err := os.MkdirAll(chromeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := deriveKey("peanuts", "saltysalt", 1, 16)
	enc := encryptCBC(t, key, []byte("token-abc"))
	db, err := sql.Open("sqlite", filepath.Join(chromeDir, "Cookies"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE cookies(
		host_key TEXT, name TEXT, path TEXT, value TEXT, encrypted_value BLOB,
		expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cookies VALUES
		('.example.test','sid','/','',?,0,1,1)`, enc); err != nil {
		t.Fatal(err)
	}
	db.Close()

	// Firefox: .mozilla/firefox/abc.default/cookies.sqlite
	ffDir := filepath.Join(home, ".mozilla/firefox/abc.default")
	if err := os.MkdirAll(ffDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ff, err := sql.Open("sqlite", filepath.Join(ffDir, "cookies.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ff.Exec(`CREATE TABLE moz_cookies(
		host TEXT, name TEXT, path TEXT, value TEXT, expiry INTEGER,
		isSecure INTEGER, isHttpOnly INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := ff.Exec(`INSERT INTO moz_cookies VALUES
		('.ff.test','auth','/','ff-value',0,0,1)`); err != nil {
		t.Fatal(err)
	}
	ff.Close()

	t.Setenv("P1E_COOKIE_HOME", home)

	h := New()
	var mu sync.Mutex
	var msgs []Msg
	if err := h.Start(func(b []byte) error {
		var m Msg
		if json.Unmarshal(b, &m) == nil {
			mu.Lock()
			msgs = append(msgs, m)
			mu.Unlock()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.Done():
	case <-time.After(15 * time.Second):
		t.Fatal("timeout na varredura")
	}

	mu.Lock()
	defer mu.Unlock()
	values := map[string]string{}
	done := false
	for _, m := range msgs {
		switch m.Type {
		case "cookie":
			if m.Cookie != nil {
				values[m.Cookie.Name] = m.Cookie.Value
			}
		case "done":
			done = true
			if m.Total != 2 {
				t.Fatalf("total=%d, esperava 2", m.Total)
			}
		}
	}
	if !done {
		t.Fatal("não recebeu a mensagem done")
	}
	if values["sid"] != "token-abc" {
		t.Fatalf("chrome: %v", values)
	}
	if values["auth"] != "ff-value" {
		t.Fatalf("firefox: %v", values)
	}
}
