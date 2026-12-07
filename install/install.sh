#!/usr/bin/env bash
# P1E — instalador do agente (Linux).
# Uso:
#   curl -fsSL https://raw.githubusercontent.com/danrleyof/p1e/main/install/install.sh \
#     | sudo bash -s -- --token=XXXX --relay=host:7443
set -euo pipefail

BASE_URL="${P1E_BASE_URL:-https://raw.githubusercontent.com/danrleyof/p1e/main/dist/1.1.0}"
VERSION=""
TOKEN=""
RELAY=""
CA_URL="${P1E_CA_URL:-https://raw.githubusercontent.com/danrleyof/p1e/main/dist/ca.pem}"
# O ca.pem é fixado por SHA-256 no próprio instalador; --ca-sha256 sobrescreve.
CA_SHA="${P1E_CA_SHA256:-961fc7f9eb6280b4d14b0002f4bf620d929ddff244318fd1edb269de15c31b90}"
# Chave pública Ed25519 embutida. Não é baixada do repositório: sem isso, quem
# trocasse binário + update.pub juntos passaria na verificação de assinatura.
UPDATE_PUB_B64="HfPJ5irwoCYOrXFbtWLmVkGHpHCKwY6nkAS+tkV0VV4="

die() { echo "erro: $*" >&2; exit 1; }
say() { echo "[p1e] $*"; }

[ "$(uname -s)" = "Linux" ] || die "este instalador é para Linux; no macOS use install-macos.sh"

usage() {
  cat <<'EOF'
--token=TOKEN        token de enrollment (obrigatório)
--relay=host:porta   endereço do relay (obrigatório)
--ca-url=URL         URL do bundle ca.pem (padrão: dist/ca.pem no repo)
--ca-sha256=HEX      SHA-256 esperado do ca.pem (padrão: fixo no instalador)
--version=TAG        versão hospedada em dist/ (padrão: 1.1.0)
--base-url=URL       base dos artefatos
EOF
}

for arg in "$@"; do
  case "$arg" in
    --token=*)     TOKEN="${arg#*=}" ;;
    --relay=*)     RELAY="${arg#*=}" ;;
    --ca-url=*)    CA_URL="${arg#*=}" ;;
    --ca-sha256=*) CA_SHA="${arg#*=}" ;;
    --version=*)   VERSION="${arg#*=}" ;;
    --base-url=*)  BASE_URL="${arg#*=}" ;;
    -h|--help)     usage; exit 0 ;;
    *)             die "argumento desconhecido: $arg" ;;
  esac
done

TOKEN="$(printf '%s' "$TOKEN" | tr -d '[:space:]')"

[ "$(id -u)" -eq 0 ] || die "execute como root"
[ -n "$TOKEN" ] || die "--token obrigatório"
[ -n "$RELAY" ] || die "--relay obrigatório"
command -v curl >/dev/null || die "curl não encontrado"
command -v openssl >/dev/null || die "openssl não encontrado"
command -v systemctl >/dev/null || die "systemd não encontrado"

if [ -n "$VERSION" ]; then
  BASE_URL="https://raw.githubusercontent.com/danrleyof/p1e/main/dist/${VERSION}"
fi

case "$(uname -m)" in
  x86_64|amd64)  ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "arquitetura não suportada: $(uname -m)" ;;
esac
ASSET="p1e-agent-linux-${ARCH}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

say "baixando $ASSET"
curl -fsSL "$BASE_URL/$ASSET"       -o "$TMP/agent"
curl -fsSL "$BASE_URL/$ASSET.sig"   -o "$TMP/agent.sig"
printf '%s\n' "$UPDATE_PUB_B64" > "$TMP/update.pub" \
  || die "update.pub embutido inválido"

say "verificando assinatura Ed25519"
# update.pub contém 32 bytes Ed25519 em base64; monta a SPKI DER para o openssl.
base64 -d "$TMP/update.pub" > "$TMP/pub.raw" 2>/dev/null || die "update.pub inválido"
[ "$(wc -c < "$TMP/pub.raw")" -eq 32 ] || die "update.pub com tamanho inválido"
printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00' > "$TMP/pub.der"
cat "$TMP/pub.raw" >> "$TMP/pub.der"
{ echo "-----BEGIN PUBLIC KEY-----"; base64 -w0 "$TMP/pub.der"; echo; echo "-----END PUBLIC KEY-----"; } > "$TMP/pub.pem"

if [ "$(wc -c < "$TMP/agent.sig")" -eq 64 ]; then
  cp "$TMP/agent.sig" "$TMP/sig.raw"
else
  base64 -d "$TMP/agent.sig" > "$TMP/sig.raw" 2>/dev/null || die "assinatura inválida"
fi
openssl pkeyutl -verify -pubin -inkey "$TMP/pub.pem" -rawin \
  -in "$TMP/agent" -sigfile "$TMP/sig.raw" >/dev/null 2>&1 \
  || die "assinatura do binário inválida"

say "baixando ca.pem"
curl -fsSL "$CA_URL" -o "$TMP/ca.pem"
if [ -n "$CA_SHA" ]; then
  echo "${CA_SHA}  $TMP/ca.pem" | sha256sum -c - >/dev/null \
    || die "SHA-256 do ca.pem não confere"
fi

say "instalando arquivos"
install -d -m0755 /usr/local/bin
install -d -m0700 /etc/p1e /var/lib/p1e /var/log/p1e
install -m0755 "$TMP/agent" /usr/local/bin/p1e-agent
install -m0644 "$TMP/update.pub" /etc/p1e/update.pub
install -m0644 "$TMP/ca.pem" /etc/p1e/ca.pem

cat > /etc/p1e/agent.json <<EOF
{
  "relay_addr": "${RELAY}",
  "relay_ca": "/etc/p1e/ca.pem",
  "org_ca": "/etc/p1e/ca.pem",
  "state_dir": "/var/lib/p1e",
  "cert": "/var/lib/p1e/agent.crt",
  "key": "/var/lib/p1e/agent.key",
  "audit_log": "/var/log/p1e/audit.log",
  "update_pub": "/etc/p1e/update.pub"
}
EOF
chmod 0600 /etc/p1e/agent.json

say "enrollment"
/usr/local/bin/p1e-agent enroll --config /etc/p1e/agent.json --token "$TOKEN"

say "instalando serviço"
cat > /etc/systemd/system/p1e-agent.service <<'EOF'
[Unit]
Description=P1E agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/p1e-agent run --config /etc/p1e/agent.json
Restart=always
RestartSec=5
User=root
Group=root
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now p1e-agent

say "pronto"
systemctl --no-pager --full status p1e-agent || true
