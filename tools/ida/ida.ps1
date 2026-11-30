<#
.SYNOPSIS
  Launch, stop, or inspect the headless IDA (idalib) MCP service.

.DESCRIPTION
  One target per service instance. Starting a new target stops any existing
  listener on the port first, because idalib holds an exclusive database lock.

  Service is loopback-only and unauthenticated: http://127.0.0.1:<port>/sse

.PARAMETER Target
  Path to the binary to analyse. Required unless -Status or -Stop is used.

.PARAMETER Status
  Report whether the service is listening, plus its PID.

.PARAMETER Stop
  Kill the listener and any idalib-mcp process, then report stopped.

.PARAMETER Server
  Path to idalib-mcp.exe. Defaults to %USERPROFILE%\.local\bin\idalib-mcp.exe

.PARAMETER Port
  SSE port. Default 8745.

.PARAMETER TimeoutSec
  Readiness wait in seconds. Default 90.

.EXAMPLE
  .\ida.ps1 -Target C:\cases\sample.exe

.EXAMPLE
  .\ida.ps1 -Status

.EXAMPLE
  .\ida.ps1 -Stop
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [string]$Target,

  [switch]$Status,
  [switch]$Stop,

  [string]$Server = (Join-Path $env:USERPROFILE '.local\bin\idalib-mcp.exe'),

  [ValidateRange(1, 65535)]
  [int]$Port = 8745,

  [ValidateRange(5, 600)]
  [int]$TimeoutSec = 90
)

$ErrorActionPreference = 'Continue'

function Get-IdaListener {
  Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
    Select-Object -First 1
}

function Stop-IdaService {
  $conn = Get-IdaListener
  if ($conn) {
    Stop-Process -Id $conn.OwningProcess -Force -ErrorAction SilentlyContinue
  }
  Get-Process -Name 'idalib-mcp' -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
}

if ($Status) {
  $conn = Get-IdaListener
  if ($conn) {
    $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
    $name = if ($proc) { $proc.ProcessName } else { 'unknown' }
    Write-Host ("idalib-mcp: RUNNING (pid {0}, {1}) -> http://127.0.0.1:{2}/sse" -f $conn.OwningProcess, $name, $Port)
  }
  else {
    Write-Host 'idalib-mcp: NOT RUNNING'
  }
  exit 0
}

if ($Stop) {
  Stop-IdaService
  Start-Sleep -Seconds 2
  $still = Get-IdaListener
  if ($still) {
    Write-Warning ("port {0} still held by pid {1}" -f $Port, $still.OwningProcess)
    exit 1
  }
  Write-Host ("idalib-mcp: stopped (port {0} free)" -f $Port)
  exit 0
}

if ([string]::IsNullOrWhiteSpace($Target)) {
  Write-Error 'no target given: pass -Target <binary>, or use -Status / -Stop'
  exit 1
}

if (-not (Test-Path -LiteralPath $Target -PathType Leaf)) {
  Write-Error ("target not found: {0}" -f $Target)
  exit 1
}
$Target = (Resolve-Path -LiteralPath $Target).Path

if (-not (Test-Path -LiteralPath $Server -PathType Leaf)) {
  Write-Error ("server not found: {0} (place idalib-mcp.exe there or pass -Server)" -f $Server)
  exit 1
}

# One target per instance: stop the old listener before opening a new database,
# otherwise the new process fights the old one for the port and the DB lock.
$existing = Get-IdaListener
if ($existing) {
  Write-Host ("idalib-mcp: stopping pid {0} on port {1} before switch" -f $existing.OwningProcess, $Port)
  Stop-IdaService
  Start-Sleep -Seconds 2
}
else {
  Get-Process -Name 'idalib-mcp' -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
}

Write-Host ("idalib-mcp: starting for {0}" -f $Target)
Start-Process -FilePath $Server -ArgumentList @($Target) -WindowStyle Hidden

$deadline = (Get-Date).AddSeconds($TimeoutSec)
$up = $false
do {
  Start-Sleep -Seconds 3
  $up = [bool](Test-NetConnection -ComputerName 127.0.0.1 -Port $Port -InformationLevel Quiet -WarningAction SilentlyContinue)
} while (-not $up -and (Get-Date) -lt $deadline)

if ($up) {
  $conn = Get-IdaListener
  $pidText = if ($conn) { $conn.OwningProcess } else { '?' }
  Write-Host ("idalib-mcp: UP (pid {0}) -> http://127.0.0.1:{1}/sse ctx={2}" -f $pidText, $Port, $Target)
  Write-Host 'next: list tools -> "ida" namespace, then get_metadata()'
  exit 0
}

Write-Error ("idalib-mcp failed to start for {0} within {1}s (port {2})" -f $Target, $TimeoutSec, $Port)
exit 1
