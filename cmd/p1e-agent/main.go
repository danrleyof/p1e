// language: Go, file: agent/cmd/p1e-agent/main.go
// Uso:
//
//	p1e-agent enroll --token=... --relay=host:7443 --ca-url=https://host/ca.pem
//	p1e-agent run
//	p1e-agent update --file=novo --sig=novo.sig --version=1.2.3
//	p1e-agent version
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/danrleyof/p1e/internal/buildinfo"
	"github.com/danrleyof/p1e/internal/config"
	"github.com/danrleyof/p1e/internal/enroll"
	"github.com/danrleyof/p1e/internal/state"
	"github.com/danrleyof/p1e/internal/transport"
	"github.com/danrleyof/p1e/internal/update"
)

const defConfig = "/etc/p1e/agent.json"

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) < 2 {
		run(os.Args[1:])
		return
	}
	switch os.Args[1] {
	case "enroll":
		doEnroll(os.Args[2:])
	case "run":
		run(os.Args[2:])
	case "update":
		doUpdate(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println(buildinfo.Version)
	default:
		run(os.Args[1:])
	}
}

func load(path string) *config.Config {
	cfg, err := config.Load(path)
	if err == nil {
		return cfg
	}
	// fallback mínimo para enroll antes do agent.json existir
	return &config.Config{
		RelayCA:   "/etc/p1e/relay-ca.crt",
		OrgCA:     "/etc/p1e/org-ca.crt",
		StateDir:  "/var/lib/p1e",
		Cert:      "/var/lib/p1e/agent.crt",
		Key:       "/var/lib/p1e/agent.key",
		AuditLog:  "/var/log/p1e/audit.log",
		UpdatePub: "/etc/p1e/update.pub",
	}
}

func doEnroll(args []string) {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	cfgPath := fs.String("config", defConfig, "agent.json")
	token := fs.String("token", "", "token single-use")
	relayAddr := fs.String("relay", "", "host:porta do relay")
	caURL := fs.String("ca-url", "", "URL do relay-ca.pem")
	_ = fs.Parse(args)

	cfg := load(*cfgPath)
	if err := enroll.Run(cfg, *token, *relayAddr, *caURL); err != nil {
		log.Fatalf("enroll: %v", err)
	}
}

func run(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", defConfig, "agent.json")
	_ = fs.Parse(args)

	cfg := load(*cfgPath)
	if err := transport.Run(cfg); err != nil {
		log.Fatalf("run: %v", err)
	}
}

func doUpdate(args []string) {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	cfgPath := fs.String("config", defConfig, "agent.json")
	file := fs.String("file", "", "binário novo")
	sig := fs.String("sig", "", "assinatura detached")
	ver := fs.String("version", "", "versão nova")
	_ = fs.Parse(args)
	cfg := load(*cfgPath)
	if err := update.Apply(cfg, *file, *sig, *ver); err != nil {
		log.Fatalf("update: %v", err)
	}
	_ = state.SaveVersion(cfg.StateDir, *ver)
	fmt.Printf("update aplicado: %s (reinicie o serviço)\n", *ver)
}
