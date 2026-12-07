# P1E — instalação do agente (cliente)

Conector que roda na máquina do cliente. Toda comunicação é de saída para o
relay configurado pelo operador. O agente não recebe conexões de entrada.

Peça ao operador apenas o **token** de enrollment (single-use, expira em
minutos). O instalador já baixa o `ca.pem` de `dist/ca.pem` automaticamente.

## Instalação

### Linux

```bash
curl -fsSL https://raw.githubusercontent.com/danrleyof/p1e/main/install/install.sh \
  | sudo bash -s -- \
      --token=TOKEN \
      --relay=SEU_RELAY:7443
```

### Windows (PowerShell como Admin)

```powershell
irm https://raw.githubusercontent.com/danrleyof/p1e/main/install/install.ps1 -OutFile "$env:TEMP\p1e-install.ps1"
& "$env:TEMP\p1e-install.ps1" -Token "TOKEN" -Relay "SEU_RELAY:7443"
```

### macOS

```bash
curl -fsSL https://raw.githubusercontent.com/danrleyof/p1e/main/install/install-macos.sh \
  | sudo bash -s -- \
      --token=TOKEN \
      --relay=SEU_RELAY:7443
```

Para apontar para outro relay ou CA, use `--relay`/`--ca-url` no Linux e no
macOS, ou `-Relay`/`-CaUrl` no Windows.

---

## Linux

Requisitos: `curl`, `openssl` (OpenSSL 3, para verificar a assinatura Ed25519),
systemd, root.

Opções:

| Flag | Uso |
|---|---|
| `--token=` | token de enrollment (obrigatório) |
| `--relay=` | `host:porta` do relay (obrigatório) |
| `--ca-url=` | URL do bundle `ca.pem` (padrão: `dist/ca.pem` no repo) |
| `--ca-sha256=` | pin opcional do SHA-256 do `ca.pem` |
| `--version=` | versão em `dist/` (padrão: `1.1.0`) |
| `--base-url=` | base dos artefatos (padrão: `dist/1.1.0` no repo) |

O instalador baixa o binário e a assinatura, verifica a assinatura Ed25519,
instala em `/usr/local/bin/p1e-agent`, grava a configuração em
`/etc/p1e/agent.json`, faz o enrollment e sobe o serviço `p1e-agent`.

Verificar:

```bash
systemctl status p1e-agent
journalctl -u p1e-agent -f
```

Atualizar: publique uma release nova com assinatura; o agente valida
Ed25519 e recusa downgrade.

Desinstalar:

```bash
sudo systemctl disable --now p1e-agent
sudo rm -rf /usr/local/bin/p1e-agent /etc/p1e /var/lib/p1e /var/log/p1e \
            /etc/systemd/system/p1e-agent.service
sudo systemctl daemon-reload
```

---

## Windows

Requisitos: Windows 10/11 ou Server 2019+, PowerShell como Administrador,
acesso de saída ao relay.

Abra o PowerShell **como Administrador** e execute o comando da instalação
acima.

Parâmetros:

| Parâmetro | Uso |
|---|---|
| `-Token` | token de enrollment (obrigatório) |
| `-Relay` | `host:porta` do relay (obrigatório) |
| `-CaUrl` | URL do bundle `ca.pem` (padrão: `dist/ca.pem` no repo) |
| `-CaSha256` | pin opcional do SHA-256 do `ca.pem` |
| `-BaseUrl` | base dos artefatos |

O instalador verifica o SHA-256 do executável, grava os arquivos em:

- `C:\Program Files\P1E\p1e-agent.exe`
- `C:\ProgramData\p1e\agent.json`
- `C:\ProgramData\p1e\ca.pem`
- `C:\ProgramData\p1e\state\`

Depois faz o enrollment e cria o serviço **P1E-Agent**.

Verificar:

```powershell
Get-Service P1E-Agent
Get-Content "C:\ProgramData\p1e\state\audit.log" -Tail 20
```

Desinstalar:

```powershell
Stop-Service P1E-Agent -Force
sc.exe delete P1E-Agent
Remove-Item -Recurse -Force "C:\Program Files\P1E", "C:\ProgramData\p1e"
```

---

## macOS

Requisitos: macOS 12+, root, `curl`, `shasum`, `launchctl`, acesso de saída ao
relay.

O instalador baixa `p1e-agent-darwin-arm64` (Apple Silicon) ou
`p1e-agent-darwin-amd64` (Intel), confere o SHA-256 fixo da release 1.1.0,
instala em `/usr/local/bin/p1e-agent`, grava a configuração em
`/usr/local/etc/p1e/agent.json`, faz o enrollment e cria o LaunchDaemon
`com.p1e.agent`.

Arquivos:

- `/usr/local/bin/p1e-agent`
- `/usr/local/etc/p1e/agent.json`
- `/usr/local/etc/p1e/ca.pem`
- `/usr/local/etc/p1e/update.pub`
- `/usr/local/var/lib/p1e/`
- `/usr/local/var/log/p1e/`
- `/Library/LaunchDaemons/com.p1e.agent.plist`

### Gravação de Tela

A sessão de tela usa `screencapture`. Como o agente roda como LaunchDaemon
(root), conceda a permissão ao binário:

Ajustes do Sistema → Privacidade e Segurança → Gravação de Tela → **+** →
`/usr/local/bin/p1e-agent`.

Depois reinicie:

```bash
sudo launchctl kickstart -k system/com.p1e.agent
```

Sem essa permissão, a sessão de tela é recusada com o motivo no painel.

Verificar:

```bash
sudo launchctl print system/com.p1e.agent
tail -f /usr/local/var/log/p1e/agent.err.log
```

Desinstalar:

```bash
sudo launchctl bootout system /Library/LaunchDaemons/com.p1e.agent.plist
sudo rm -rf /usr/local/bin/p1e-agent /usr/local/etc/p1e \
            /usr/local/var/lib/p1e /usr/local/var/log/p1e \
            /Library/LaunchDaemons/com.p1e.agent.plist
```

---

## Observações

- O agente disca **para fora** apenas para o relay configurado.
- Shell, arquivos e tela exigem que o operador aprove o cliente depois do
  enrollment.
- No Windows, o shell usa ConPTY, a tela usa `ffmpeg -f gdigrab` e o acesso a
  arquivos usa caminhos nativos (`C:\...`). O `ffmpeg` precisa estar no `PATH`
  para a sessão de tela.
- No macOS, o shell usa `zsh`, a tela usa `screencapture` (permissão de
  Gravação de Tela) e o serviço é o LaunchDaemon `com.p1e.agent`.
- Nenhuma senha de painel, chave de CA privada ou endereço de operador fica
  nesta máquina além do necessário para falar com o relay.

---

Licença: MIT — todos os créditos são de [github.com/danrleyof](https://github.com/danrleyof).
