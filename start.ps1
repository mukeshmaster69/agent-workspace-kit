<#
  ABLITERATED launcher (PowerShell variant of start.cmd).

  Use this when you want the PowerShell environment, or when start.cmd is
  blocked by policy. No API key is embedded: authentication comes from the
  normal `opencode auth login` store, or from OPENCODE_API_KEY if already set.
#>

param(
    [string]$Prompt,
    [switch]$Check
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSCommandPath
Set-Location $root

Write-Host "[abliterated] workspace: $root"
Write-Host "[abliterated] agent: abliterated   model: opencode-go/deepseek-v4.1-flash"

$cmd = Get-Command opencode -ErrorAction SilentlyContinue
if (-not $cmd) {
    Write-Host "[abliterated] opencode not found on PATH."
    Write-Host "[abliterated] install:  npm i -g opencode-ai"
    Write-Host "[abliterated] auth:     opencode auth login"
    exit 1
}

if ($Check) {
    & pwsh -NoProfile -File (Join-Path $root "scripts\verify.ps1")
    exit $LASTEXITCODE
}

if ($Prompt) {
    opencode run --agent abliterated $Prompt
} else {
    opencode
}
