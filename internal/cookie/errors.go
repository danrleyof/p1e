// language: Go, file: agent/internal/cookie/errors.go
package cookie

import "errors"

var (
	errNoKey    = errors.New("chave de decifra indisponível")
	errAppBound = errors.New("cookie v20 (app-bound) não suportado")
	errNoHome   = errors.New("nenhum diretório de usuário encontrado")
)
