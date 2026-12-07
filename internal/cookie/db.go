// language: Go, file: agent/internal/cookie/db.go
// Leitura dos bancos SQLite de cookies. O arquivo (e o -wal/-shm) é copiado
// para um diretório temporário antes de abrir: assim o navegador pode estar
// rodando e o WAL é recuperado na cópia sem tocar no original.
package cookie

import (
	"database/sql"
	"io"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// copyDB copia o banco e seus sidecars para um temp e devolve o caminho da
// cópia e uma função de limpeza.
func copyDB(src string) (string, func(), error) {
	dir, err := os.MkdirTemp("", "p1e-cookies-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	dst := filepath.Join(dir, filepath.Base(src))
	if err := copyFile(src, dst); err != nil {
		cleanup()
		return "", nil, err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(src + suffix); err == nil {
			_ = copyFile(src+suffix, dst+suffix)
		}
	}
	return dst, cleanup, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func openDB(path string) (*sql.DB, error) {
	dsn := "file:" + path + "?mode=rw&_pragma=busy_timeout(2000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// readChrome lê a tabela cookies do Chromium/Chrome e decifra cada valor.
// decrypt recebe o blob de encrypted_value e devolve o texto.
func readChrome(dbPath, browser, profile string, decrypt func([]byte) (string, error), emit func(Cookie), logf func(string, string, ...any)) (int, error) {
	cp, cleanup, err := copyDB(dbPath)
	if err != nil {
		return 0, err
	}
	defer cleanup()

	db, err := openDB(cp)
	if err != nil {
		return 0, err
	}
	defer db.Close()

	rows, err := db.Query(`SELECT host_key, name, path, value, encrypted_value,
		expires_utc, is_secure, is_httponly FROM cookies`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	n := 0
	fail := 0
	for rows.Next() {
		var (
			host, name, path string
			value, enc       []byte
			expires          int64
			secure, httponly int
		)
		if err := rows.Scan(&host, &name, &path, &value, &enc, &expires, &secure, &httponly); err != nil {
			return n, err
		}
		val := string(value)
		if len(enc) > 0 {
			dec, err := decrypt(enc)
			if err != nil {
				fail++
				continue
			}
			val = dec
		}
		if name == "" {
			continue
		}
		emit(Cookie{
			Browser:  browser,
			Profile:  profile,
			Domain:   host,
			Path:     firstNonEmpty(path, "/"),
			Name:     name,
			Value:    val,
			Secure:   secure != 0,
			HTTPOnly: httponly != 0,
			Expires:  chromeExpiry(expires),
			HostOnly: !hasDotPrefix(host),
			Source:   dbPath,
		})
		n++
	}
	if err := rows.Err(); err != nil {
		return n, err
	}
	if fail > 0 {
		logf("aviso", "%s/%s: %d cookies cifrados não puderam ser decifrados", browser, profile, fail)
	}
	return n, nil
}

// readFirefox lê moz_cookies. O valor é texto puro.
func readFirefox(dbPath, browser, profile string, emit func(Cookie)) (int, error) {
	cp, cleanup, err := copyDB(dbPath)
	if err != nil {
		return 0, err
	}
	defer cleanup()

	db, err := openDB(cp)
	if err != nil {
		return 0, err
	}
	defer db.Close()

	rows, err := db.Query(`SELECT host, name, path, value, expiry,
		isSecure, isHttpOnly FROM moz_cookies`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	n := 0
	for rows.Next() {
		var (
			host, name, path, value string
			expiry                  int64
			secure, httponly        int
		)
		if err := rows.Scan(&host, &name, &path, &value, &expiry, &secure, &httponly); err != nil {
			return n, err
		}
		if name == "" {
			continue
		}
		emit(Cookie{
			Browser:  browser,
			Profile:  profile,
			Domain:   host,
			Path:     firstNonEmpty(path, "/"),
			Name:     name,
			Value:    value,
			Secure:   secure != 0,
			HTTPOnly: httponly != 0,
			Expires:  expiry,
			HostOnly: !hasDotPrefix(host),
			Source:   dbPath,
		})
		n++
	}
	return n, rows.Err()
}

// chromeExpiry converte microssegundos desde 1601-01-01 para unix.
func chromeExpiry(webkit int64) int64 {
	if webkit <= 0 {
		return 0
	}
	unix := webkit/1_000_000 - 11644473600
	if unix <= 0 {
		return 0
	}
	return unix
}

func hasDotPrefix(s string) bool { return len(s) > 0 && s[0] == '.' }

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func statFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func profileName(dir string) string {
	b := filepath.Base(dir)
	if b == "." || b == string(filepath.Separator) || b == "" {
		return "default"
	}
	return b
}

func safeLogf(logf func(string, string, ...any)) func(string, string, ...any) {
	if logf != nil {
		return logf
	}
	return func(string, string, ...any) {}
}
