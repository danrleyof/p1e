# P1E — instalador do agente (Windows / PowerShell, Administrador).
# Uso:
#   irm https://raw.githubusercontent.com/danrleyof/p1e/main/install/install.ps1 -OutFile "$env:TEMP\p1e-install.ps1"
#   & "$env:TEMP\p1e-install.ps1" -Token "XXXX" -Relay "host:7443"
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Token,
    [Parameter(Mandatory = $true)][string]$Relay,
    [string]$CaUrl = "https://raw.githubusercontent.com/danrleyof/p1e/main/dist/ca.pem",
    [string]$CaSha256 = "961fc7f9eb6280b4d14b0002f4bf620d929ddff244318fd1edb269de15c31b90",
    [string]$BaseUrl = "https://raw.githubusercontent.com/danrleyof/p1e/main/dist/1.0.0"
)

# Âncoras de confiança embutidas no instalador (não baixadas do repositório):
# chave pública Ed25519 e SHA-256 do executável desta release.
$UpdatePubB64 = "HfPJ5irwoCYOrXFbtWLmVkGHpHCKwY6nkAS+tkV0VV4="
$AgentSha256  = "ef4f5419b3049038242231dbca91f320830890460bde733078214442743207d9"

$ErrorActionPreference = "Stop"
$Token = $Token.Trim()
$Relay = $Relay.Trim()

function Fail($msg) { Write-Error "[p1e] $msg"; exit 1 }
function Say($msg)  { Write-Host "[p1e] $msg" }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail "execute o PowerShell como Administrador"
}

$ProgramDir = Join-Path $env:ProgramFiles "P1E"
$DataDir    = Join-Path $env:ProgramData "p1e"
$StateDir   = Join-Path $DataDir "state"
$Exe        = Join-Path $ProgramDir "p1e-agent.exe"
$Cfg        = Join-Path $DataDir "agent.json"
$CaPath     = Join-Path $DataDir "ca.pem"
$PubPath    = Join-Path $DataDir "update.pub"
$Asset      = "p1e-agent-windows-amd64.exe"

New-Item -ItemType Directory -Force -Path $ProgramDir, $DataDir, $StateDir | Out-Null

$Tmp = Join-Path $env:TEMP ("p1e-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Tmp | Out-Null

try {
    Say "baixando $Asset"
    Invoke-WebRequest -UseBasicParsing "$BaseUrl/$Asset" -OutFile $Exe
    [IO.File]::WriteAllBytes($PubPath, [Convert]::FromBase64String($UpdatePubB64))

    Say "verificando SHA-256"
    $got = (Get-FileHash -Algorithm SHA256 -Path $Exe).Hash.ToLower()
    if ($got -ne $AgentSha256.ToLower()) { Fail "SHA-256 do executável não confere" }

    Say "baixando ca.pem"
    Invoke-WebRequest -UseBasicParsing $CaUrl -OutFile $CaPath
    if ($CaSha256) {
        $gotCa = (Get-FileHash -Algorithm SHA256 -Path $CaPath).Hash.ToLower()
        if ($gotCa -ne $CaSha256.ToLower()) { Fail "SHA-256 do ca.pem não confere" }
    }

    $cfgObj = [ordered]@{
        relay_addr = $Relay
        relay_ca   = $CaPath
        org_ca     = $CaPath
        state_dir  = $StateDir
        cert       = (Join-Path $StateDir "agent.crt")
        key        = (Join-Path $StateDir "agent.key")
        audit_log  = (Join-Path $StateDir "audit.log")
        shell      = "cmd.exe"
        update_pub = $PubPath
    }
    $cfgObj | ConvertTo-Json -Depth 4 | Set-Content -Path $Cfg -Encoding UTF8

    Say "enrollment"
    & $Exe enroll --config $Cfg --token $Token
    if ($LASTEXITCODE -ne 0) { Fail "enrollment falhou" }

    Say "instalando serviço P1E-Agent"
    $svc = Get-Service -Name "P1E-Agent" -ErrorAction SilentlyContinue
    if ($svc) {
        Stop-Service "P1E-Agent" -Force -ErrorAction SilentlyContinue
        & sc.exe delete "P1E-Agent" | Out-Null
        Start-Sleep -Seconds 2
    }
    New-Service -Name "P1E-Agent" `
        -DisplayName "P1E Agent" `
        -Description "P1E agent connector" `
        -BinaryPathName "`"$Exe`" run --config `"$Cfg`"" `
        -StartupType Automatic | Out-Null
    Start-Service "P1E-Agent"

    Say "pronto"
    Get-Service "P1E-Agent" | Format-Table -AutoSize
}
finally {
    Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
}
