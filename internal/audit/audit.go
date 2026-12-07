// language: Go, file: agent/internal/audit/audit.go
// Log de auditoria append-only com encadeamento de hash.
// Cada linha: {"ts":..,"event":"..","fields":{..},"prev":"..","hash":".."}
// hash = SHA256(prev || linha_sem_hash). O próximo prev = hash.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Logger struct {
	mu   sync.Mutex
	path string
	prev string
}

type entry struct {
	TS     int64             `json:"ts"`
	Event  string            `json:"event"`
	Fields map[string]string `json:"fields,omitempty"`
	Prev   string            `json:"prev,omitempty"`
	Hash   string            `json:"hash"`
}

func Open(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	l := &Logger{path: path}
	l.prev = lastHash(path)
	return l, nil
}

func lastHash(path string) string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return ""
	}
	lines := splitLines(b)
	if len(lines) == 0 {
		return ""
	}
	var e entry
	if json.Unmarshal(lines[len(lines)-1], &e) != nil {
		return ""
	}
	return e.Hash
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			if i > start {
				out = append(out, b[start:i])
			}
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

func (l *Logger) Log(event string, fields map[string]string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	e := entry{TS: time.Now().Unix(), Event: event, Fields: fields, Prev: l.prev}
	// serializa sem hash para calcular o digest
	body, _ := json.Marshal(e)
	sum := sha256.Sum256(append([]byte(l.prev), body...))
	e.Hash = hex.EncodeToString(sum[:])

	line, _ := json.Marshal(e)
	line = append(line, '\n')
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(line)
	_ = f.Close()
	l.prev = e.Hash
}
