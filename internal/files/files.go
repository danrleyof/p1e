// language: Go, file: agent/internal/files/files.go
// RPC de arquivos sobre o canal E2E. Cada mensagem `data` carrega um frame JSON
// de requisição/ resposta. Roda como root — a ACL é a própria sessão autenticada.
package files

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

type Request struct {
	Op   string `json:"op"`
	Path string `json:"path,omitempty"`
	Old  string `json:"old,omitempty"`
	New  string `json:"new,omitempty"`
	Data []byte `json:"data,omitempty"`
	Mode uint32 `json:"mode,omitempty"`
}

type Entry struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"`
	IsDir   bool   `json:"is_dir"`
	ModTime int64  `json:"mod_time"`
}

type Response struct {
	OK      bool    `json:"ok"`
	Err     string  `json:"err,omitempty"`
	Data    []byte  `json:"data,omitempty"`
	Entries []Entry `json:"entries,omitempty"`
	Entry   *Entry  `json:"entry,omitempty"`
}

type Handler struct {
	send func([]byte) error
}

func New() *Handler { return &Handler{} }

func (h *Handler) Start(send func([]byte) error) error {
	h.send = send
	return nil
}

func (h *Handler) Close() {}

func (h *Handler) OnData(b []byte) {
	resp := Handle(b)
	if h.send != nil {
		_ = h.send(resp)
	}
}

// Handle processa uma requisição e devolve a resposta.
func Handle(reqBytes []byte) []byte {
	var req Request
	if err := json.Unmarshal(reqBytes, &req); err != nil {
		return mustJSON(Response{Err: "json: " + err.Error()})
	}
	resp := exec(req)
	return mustJSON(resp)
}

// norm aceita o mesmo caminho com "/" ou "\". O painel manda "/" sempre;
// no Windows filepath.FromSlash converte para "\" e os.Stat/os.ReadDir
// aceitam as duas formas. Devolvemos filepath.ToSlash para o painel manter
// um único formato (C:/Users/...), inclusive para o botão Baixar.
func norm(p string) string {
	if p == "" {
		return p
	}
	return filepath.FromSlash(p)
}

func exec(req Request) Response {
	switch req.Op {
	case "list":
		dir := norm(req.Path)
		entries, err := os.ReadDir(dir)
		if err != nil {
			return Response{Err: err.Error()}
		}
		out := make([]Entry, 0, len(entries))
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				continue
			}
			out = append(out, toEntry(dir, info))
		}
		return Response{OK: true, Entries: out}

	case "stat":
		p := norm(req.Path)
		info, err := os.Lstat(p)
		if err != nil {
			return Response{Err: err.Error()}
		}
		e := toEntry(filepath.Dir(p), info)
		return Response{OK: true, Entry: &e}

	case "get":
		b, err := os.ReadFile(norm(req.Path))
		if err != nil {
			return Response{Err: err.Error()}
		}
		return Response{OK: true, Data: b}

	case "put":
		mode := fs.FileMode(req.Mode)
		if mode == 0 {
			mode = 0o644
		}
		if err := os.WriteFile(norm(req.Path), req.Data, mode); err != nil {
			return Response{Err: err.Error()}
		}
		return Response{OK: true}

	case "rm":
		p := norm(req.Path)
		info, err := os.Lstat(p)
		if err != nil {
			return Response{Err: err.Error()}
		}
		if info.IsDir() {
			err = os.RemoveAll(p)
		} else {
			err = os.Remove(p)
		}
		if err != nil {
			return Response{Err: err.Error()}
		}
		return Response{OK: true}

	case "mkdir":
		mode := fs.FileMode(req.Mode)
		if mode == 0 {
			mode = 0o755
		}
		if err := os.MkdirAll(norm(req.Path), mode); err != nil {
			return Response{Err: err.Error()}
		}
		return Response{OK: true}

	case "rename":
		if req.Old == "" || req.New == "" {
			return Response{Err: "rename: old/new obrigatórios"}
		}
		if err := os.Rename(norm(req.Old), norm(req.New)); err != nil {
			return Response{Err: err.Error()}
		}
		return Response{OK: true}

	case "chmod":
		mode := fs.FileMode(req.Mode)
		if err := os.Chmod(norm(req.Path), mode); err != nil {
			return Response{Err: err.Error()}
		}
		return Response{OK: true}

	default:
		return Response{Err: "op desconhecida: " + req.Op}
	}
}

func toEntry(dir string, info fs.FileInfo) Entry {
	name := info.Name()
	if dir != "" {
		name = filepath.Join(dir, info.Name())
	}
	return Entry{
		Name:    filepath.ToSlash(name),
		Size:    info.Size(),
		Mode:    uint32(info.Mode().Perm()),
		IsDir:   info.IsDir(),
		ModTime: info.ModTime().Unix(),
	}
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"ok":false,"err":"marshal"}`)
	}
	return b
}

var ErrClosed = errors.New("sessão de arquivos encerrada")
