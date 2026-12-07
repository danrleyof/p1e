# P1E agent — builds reprodutíveis. Uso:
#   make build VERSION=1.0.0
#   make linux windows
VERSION ?= dev
BIN     := bin
GOFLAGS := -trimpath
LDFLAGS := -s -w -X github.com/danrleyof/p1e/internal/buildinfo.Version=$(VERSION)

.PHONY: all build linux windows clean

all: build

build: linux windows

linux:
	@mkdir -p $(BIN)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BIN)/p1e-agent-linux-amd64 ./cmd/p1e-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BIN)/p1e-agent-linux-arm64 ./cmd/p1e-agent

windows:
	@mkdir -p $(BIN)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BIN)/p1e-agent-windows-amd64.exe ./cmd/p1e-agent

clean:
	rm -rf $(BIN)
