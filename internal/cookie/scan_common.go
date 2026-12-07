// language: Go, file: agent/internal/cookie/scan_common.go
// Helpers de descoberta compartilhados entre os sistemas.
package cookie

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func stopped(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

// chromiumProfiles lista os perfis dentro da raiz do navegador. Se não houver
// subpasta de perfil (Opera, por exemplo), a própria raiz é o perfil.
func chromiumProfiles(root string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if name == "Default" || name == "Guest Profile" || name == "System Profile" ||
			strings.HasPrefix(name, "Profile ") || strings.HasPrefix(name, "Person ") {
			out = append(out, filepath.Join(root, name))
		}
	}
	if len(out) == 0 {
		out = append(out, root)
	}
	sort.Strings(out)
	return out
}

// chromiumCookieFiles devolve os bancos de cookies existentes no perfil.
// Chromium >= 96 usa Network/Cookies; versões antigas usam Cookies.
func chromiumCookieFiles(profile string) []string {
	var out []string
	for _, rel := range []string{
		filepath.Join("Network", "Cookies"),
		"Cookies",
	} {
		p := filepath.Join(profile, rel)
		if statFile(p) {
			out = append(out, p)
		}
	}
	return out
}

// uniqueAppend evita varrer o mesmo banco duas vezes (snap + .config).
type seenSet map[string]bool

func (s seenSet) first(p string) bool {
	if s[p] {
		return false
	}
	s[p] = true
	return true
}
