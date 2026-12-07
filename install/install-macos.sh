#!/usr/bin/env bash
# P1E — instalador do agente (macOS).
# Uso:
#   curl -fsSL https://raw.githubusercontent.com/danrleyof/p1e/main/install/install-macos.sh \
#     | sudo bash -s -- --token=XXXX --relay=host:7443
set -euo pipefail

BASE_URL="${P1E_BASE_URL:-https://raw.githubusercontent.com/danrleyof/p1e/main/dist/1.3.0}"
TOKEN=""
RELAY=""
CA_URL="${P1E_CA_URL:-https://raw.githubusercontent.com/danrleyof/p1e/main/dist/ca.pem}"
# O ca.pem é fixado por SHA-256 no próprio instalador; --ca-sha256 sobrescreve.
CA_SHA="${P1E_CA_SHA256:-961fc7f9eb6280b4d14b0002f4bf620d929ddff244318fd1edb269de15c31b90}"
# Chave pública Ed25519 embutida (o agente espera base64 texto em update.pub).
UPDATE_PUB_B64="HfPJ5irwoCYOrXFbtWLmVkGHpHCKwY6nkAS+tkV0VV4="
# SHA-256 dos binários 1.3.0. O macOS não traz OpenSSL 3 com `pkeyutl -rawin`,
# então o instalador usa hash fixo em vez de verificar a assinatura Ed25519.
SHA_ARM64="c0adca74a57e3a2f1ea0abfce4e9dd82b027cc98807c9416f5998387623d96e3"
SHA_AMD64="375a11c402d13f306ef65003a51c4d6cadf0aa02278c30732f5c824c9c507870"
BIN_SHA=""

die() { echo "erro: $*" >&2; exit 1; }
say() { echo "[p1e] $*"; }

usage() {
  cat <<'EOF'
--token=TOKEN        token de enrollment (obrigatório)
--relay=host:porta   endereço do relay (obrigatório)
--ca-url=URL         URL do bundle ca.pem (padrão: dist/ca.pem no repo)
--ca-sha256=HEX      SHA-256 esperado do ca.pem (padrão: fixo no instalador)
--base-url=URL       base dos artefatos (padrão: dist/1.3.0 no repo)
--sha256=HEX         SHA-256 do binário (sobrescreve o pin; use com --base-url)
EOF
}

for arg in "$@"; do
  case "$arg" in
    --token=*)     TOKEN="${arg#*=}" ;;
    --relay=*)     RELAY="${arg#*=}" ;;
    --ca-url=*)    CA_URL="${arg#*=}" ;;
    --ca-sha256=*) CA_SHA="${arg#*=}" ;;
    --base-url=*)  BASE_URL="${arg#*=}" ;;
    --sha256=*)    BIN_SHA="${arg#*=}" ;;
    -h|--help)     usage; exit 0 ;;
    *)             die "argumento desconhecido: $arg" ;;
  esac
done

TOKEN="$(printf '%s' "$TOKEN" | tr -d '[:space:]')"

[ "$(uname -s)" = "Darwin" ] || die "este instalador é para macOS"
[ "$(id -u)" -eq 0 ] || die "execute como root"
[ -n "$TOKEN" ] || die "--token obrigatório"
[ -n "$RELAY" ] || die "--relay obrigatório"
command -v curl >/dev/null || die "curl não encontrado"
command -v shasum >/dev/null || die "shasum não encontrado"
command -v launchctl >/dev/null || die "launchctl não encontrado"

case "$(uname -m)" in
  arm64)  ARCH=arm64; WANT_SHA="$SHA_ARM64" ;;
  x86_64) ARCH=amd64; WANT_SHA="$SHA_AMD64" ;;
  *)      die "arquitetura não suportada: $(uname -m)" ;;
esac
if [ -n "$BIN_SHA" ]; then WANT_SHA="$BIN_SHA"; fi
ASSET="p1e-agent-darwin-${ARCH}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

say "baixando $ASSET"
curl -fsSL "$BASE_URL/$ASSET" -o "$TMP/agent"
got="$(shasum -a 256 "$TMP/agent" | awk '{print $1}')"
[ "$got" = "$WANT_SHA" ] || die "SHA-256 do binário não confere"

say "baixando ca.pem"
curl -fsSL "$CA_URL" -o "$TMP/ca.pem"
if [ -n "$CA_SHA" ]; then
  printf '%s  %s\n' "$CA_SHA" "$TMP/ca.pem" > "$TMP/ca.sha"
  shasum -a 256 -c "$TMP/ca.sha" >/dev/null \
    || die "SHA-256 do ca.pem não confere"
fi

say "instalando arquivos"
install -d -m 0755 /usr/local/bin
install -d -m 0700 /usr/local/etc/p1e /usr/local/var/lib/p1e /usr/local/var/log/p1e
install -m 0755 "$TMP/agent" /usr/local/bin/p1e-agent
install -m 0644 "$TMP/ca.pem" /usr/local/etc/p1e/ca.pem
printf '%s\n' "$UPDATE_PUB_B64" > /usr/local/etc/p1e/update.pub
chmod 0644 /usr/local/etc/p1e/update.pub

cat > /usr/local/etc/p1e/agent.json <<EOF
{
  "relay_addr": "${RELAY}",
  "relay_ca": "/usr/local/etc/p1e/ca.pem",
  "org_ca": "/usr/local/etc/p1e/ca.pem",
  "state_dir": "/usr/local/var/lib/p1e",
  "cert": "/usr/local/var/lib/p1e/agent.crt",
  "key": "/usr/local/var/lib/p1e/agent.key",
  "audit_log": "/usr/local/var/log/p1e/audit.log",
  "shell": "/bin/zsh",
  "update_pub": "/usr/local/etc/p1e/update.pub"
}
EOF
chmod 0600 /usr/local/etc/p1e/agent.json

say "enrollment"
/usr/local/bin/p1e-agent enroll --config /usr/local/etc/p1e/agent.json --token "$TOKEN"

say "instalando LaunchDaemon"
PLIST=/Library/LaunchDaemons/com.p1e.agent.plist
cat > "$PLIST" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.p1e.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/p1e-agent</string>
    <string>run</string>
    <string>--config</string>
    <string>/usr/local/etc/p1e/agent.json</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>/usr/local/var/log/p1e/agent.out.log</string>
  <key>StandardErrorPath</key><string>/usr/local/var/log/p1e/agent.err.log</string>
</dict>
</plist>
EOF
chown root:wheel "$PLIST"
chmod 0644 "$PLIST"
plutil -lint "$PLIST" >/dev/null || die "plist inválido"

launchctl bootout system "$PLIST" >/dev/null 2>&1 || true
launchctl bootstrap system "$PLIST" 2>/dev/null || launchctl load -w "$PLIST"
launchctl enable system/com.p1e.agent >/dev/null 2>&1 || true
launchctl kickstart -k system/com.p1e.agent >/dev/null 2>&1 || true

say "pronto"
launchctl print system/com.p1e.agent 2>/dev/null | sed -n '1,25p' || true

cat <<'EOF'
[p1e] para a sessão de tela, conceda Gravação de Tela ao /usr/local/bin/p1e-agent:
[p1e] Ajustes do Sistema > Privacidade e Segurança > Gravação de Tela > +.
[p1e] Depois reinicie o serviço:
[p1e]   sudo launchctl kickstart -k system/com.p1e.agent
EOF
