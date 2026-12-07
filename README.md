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
| `--version=` | versão em `dist/` (padrão: `1.2.1`) |
| `--base-url=` | base dos artefatos (padrão: `dist/1.2.1` no repo) |

O instalador baixa o binário e a assinatura, verifica a assinatura Ed25519,
instala em `/usr/local/bin/p1e-agent`, grava a configuração em
`/etc/p1e/agent.json`, faz o enrollment e sobe o serviço `p1e-agent`.

Verificar:

```bash
systemctl status p1e-agent
journalctl -u p1e-agent -f
```

Atualizar é sempre por release assinada: o binário novo precisa da assinatura
Ed25519 da chave de update. O agente confere SHA-256 + assinatura, recusa
downgrade e só então troca o executável e reinicia o próprio processo.

Pelo painel do operador, cada cliente tem o botão **Atualizar**: ele envia o
binário assinado mais recente da pasta `dist/` pela sessão E2E `update` e o
agente reinicia sozinho. Para agentes anteriores à 1.2.0, o painel usa o salto
legado por `files` + `shell` e reinicia o serviço.

Na máquina, manualmente:

```bash
sudo p1e-agent update --file p1e-agent-linux-amd64 \
  --sig p1e-agent-linux-amd64.sig --version 1.2.1
sudo systemctl restart p1e-agent
```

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
`p1e-agent-darwin-amd64` (Intel), confere o SHA-256 fixo da release 1.2.1,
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

### Sessões disponíveis

No macOS o agente expõe **apenas shell e arquivos**. A sessão de tela não é
oferecida (o painel mostra `—`) e o keylog não é suportado. Uma tentativa de
abrir tela é recusada com o motivo real no painel.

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

## Keylog

O operador liga e desliga o keylog **por dispositivo** no painel (coluna
*Teclas*). Quando ligado, o agente abre uma sessão `keylog` e envia o texto
digitado continuamente; o painel anexa tudo em:

```
~/P1E/<nome-da-maquina>/keys.txt
```

O arquivo é criado com permissão `0600`, é atualizado em tempo real e continua
crescendo entre reconexões. O estado (quais máquinas estão com keylog ligado)
fica em `~/P1E/.keylog.json` e sobrevive a reinícios do painel.

- **Linux**: o agente roda como root e lê `/dev/input/event*` via evdev, sem
  `EVIOCGRAB` — o compositor continua recebendo as teclas normalmente.
  Layout US e ABNT2 (com teclas mortas) são detectados automaticamente; force
  com `"keylog_layout": "br"` ou `"us"` em `agent.json`.
- **Windows**: o serviço roda como SYSTEM na sessão 0 e não vê o teclado do
  desktop. O agente cria um helper no token do usuário do console
  (`CreateProcessAsUser`) que instala um `WH_KEYBOARD_LL` na sessão certa e
  devolve o texto por um socket loopback.
- **macOS**: não suportado.

Teclas especiais aparecem como `[Enter]`, `[Tab]`, `[Backspace]`, `[F5]`;
combinações como `[Ctrl+Shift+S]`.

---

## Observações

- O agente disca **para fora** apenas para o relay configurado.
- Shell, arquivos e keylog exigem que o operador aprove o cliente depois do
  enrollment.
- No Windows, o shell usa ConPTY, a tela usa `ffmpeg -f gdigrab` e o acesso a
  arquivos usa caminhos nativos (`C:\...`). O `ffmpeg` precisa estar no `PATH`
  para a sessão de tela. O keylog usa o helper na sessão do usuário logado.
- No Linux, o keylog lê evdev e precisa do agente como root.
- No macOS, o shell usa `zsh`, os arquivos usam caminhos POSIX e o serviço é o
  LaunchDaemon `com.p1e.agent`. Não há tela nem keylog.
- Nenhuma senha de painel, chave de CA privada ou endereço de operador fica
  nesta máquina além do necessário para falar com o relay.

---

Licença: MIT — todos os créditos são de [github.com/danrleyof](https://github.com/danrleyof).
