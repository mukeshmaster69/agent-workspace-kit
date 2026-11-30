<#
.SYNOPSIS
  Submit URLs to Burp Pro's REST scanner, poll the audit, write issues.

.DESCRIPTION
  Talks to the keyless loopback REST API at http://127.0.0.1:1337 (Burp 2025.x,
  project is temporary). Writes into <root>\work\runs\<slug>\:

    issues.json   distinct issues, sorted by severity
    issues.md     same, readable
    scan_progress.json   last raw poll response (evidence)

  Task IDs are NOT persisted anywhere: Burp's project is temporary, so IDs reset
  on every restart and a stored ID is worse than useless. Each run creates its
  own scan and forgets it when the run ends.

.PARAMETER Url
  Comma-separated URLs to scan, e.g. "https://target/,https://api.target/x"

.PARAMETER Name
  Run slug (directory name under work\runs). Defaults to a slug of the URLs.

.PARAMETER OutRoot
  Override the runs root. Defaults to <workspace root>\work\runs, where the
  workspace root is two levels above this script (tools\burp -> root).

.PARAMETER TimeoutMinutes
  Audit poll deadline. Default 20.

.EXAMPLE
  .\burp-scan.ps1 -Url "https://target/" -Name target-initial
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$Url,

  [string]$Name = '',

  [string]$OutRoot = '',

  [string]$Api = 'http://127.0.0.1:1337/v0.1',

  [ValidateRange(1, 240)]
  [int]$TimeoutMinutes = 20,

  [ValidateRange(2, 60)]
  [int]$PollSeconds = 10
)

$ErrorActionPreference = 'Continue'

function Get-SeverityRank([string]$severity) {
  switch ($severity.ToLowerInvariant()) {
    'critical' { return 0 }
    'high' { return 1 }
    'medium' { return 2 }
    'low' { return 3 }
    'information' { return 4 }
    'info' { return 4 }
    default { return 5 }
  }
}

function Get-HttpProbe([string]$uri) {
  $code = & curl.exe -s -o NUL -w '%{http_code}' --max-time 10 $uri 2>$null
  return [string]$code
}

# ---- resolve run directory ------------------------------------------------
if (-not $OutRoot) {
  $root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
  $OutRoot = Join-Path $root 'work\runs'
}

$urls = $Url -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
if (-not $urls) { Write-Error 'no URLs given'; exit 1 }

$slug = if ($Name) {
  $Name
}
else {
  (($urls -join '-') -replace '^https?://', '' -replace '[^a-zA-Z0-9]+', '-').Trim('-')
}
$dir = Join-Path $OutRoot $slug
New-Item -ItemType Directory -Force -Path $dir | Out-Null

# ---- 0. reachability: 401 and 404 must not look like a generic failure ----
$apiUri = [uri]$Api
$apiPort = $apiUri.Port
$code = Get-HttpProbe "$Api/"
switch ($code) {
  '200' { }
  '401' {
    Write-Error "Burp REST API returned 401 on $Api/: it requires an API key. In Burp: Settings > Suite > REST API, enable the API and turn on ""allow access without API key"" (loopback only), then retry."
    exit 1
  }
  '404' {
    Write-Error "Burp REST API returned 404 for $Api/: wrong host/port or API version. Expected http://127.0.0.1:1337/v0.1 (Burp 2025.x). Check Settings > Suite > REST API and that the service is enabled."
    exit 1
  }
  '000' {
    Write-Error "Burp REST API unreachable on $($apiUri.Host):$apiPort. Start Burp via tools\burp\run_burp.cmd (or the BurpRun scheduled task) and give it ~40 s."
    exit 1
  }
  default {
    Write-Error "Burp REST API returned HTTP $code for $Api/. Expected 200."
    exit 1
  }
}

# ---- 1. create the scan ---------------------------------------------------
$bodyFile = Join-Path $env:TEMP 'opencode\burp-scan-body.json'
$bodyDir = Split-Path -Parent $bodyFile
if (-not (Test-Path $bodyDir)) { New-Item -ItemType Directory -Force -Path $bodyDir | Out-Null }
@{ urls = @($urls) } | ConvertTo-Json -Depth 3 | Out-File -FilePath $bodyFile -Encoding ascii

$createHeaders = & curl.exe -s -D - -o NUL --max-time 30 -X POST `
  -H 'Content-Type: application/json' --data-binary "@$bodyFile" "$Api/scan" 2>$null

$taskId = ($createHeaders | Where-Object { $_ -match '^Location:' } |
  Select-Object -First 1) -replace 'Location:\s*', '' -replace '\s', ''

# Location may be bare ("1"), a path ("/v0.1/scan/1") or absolute
# ("http://.../v0.1/scan/1"). Keep only the task id, never a full URL.
$taskId = $taskId -replace '^https?://[^/]+', '' -replace '^/v0\.1/scan/', '' -replace '^scan/', '' -replace '/+$', ''

if (-not $taskId) {
  $detail = ($createHeaders -join ' ').Trim()
  Write-Error "scan create failed (no Location header). Raw response: $detail"
  exit 1
}

Write-Host ("[burp] scan task {0} started for: {1}" -f $taskId, ($urls -join ', '))
Write-Host ("[burp] output: {0}" -f $dir)

# ---- 2. poll the audit ----------------------------------------------------
$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
$progressFile = Join-Path $dir 'scan_progress.json'
$status = ''
$pausedWarned = $false

do {
  Start-Sleep -Seconds $PollSeconds
  $pollCode = & curl.exe -s -o $progressFile -w '%{http_code}' --max-time 20 "$Api/scan/$taskId" 2>$null

  if ("$pollCode" -eq '404') {
    Write-Error "scan task $taskId is unknown (404). Burp restarted: its project is temporary, so task IDs do not survive a restart. Re-run this script."
    exit 2
  }
  if ("$pollCode" -eq '401') {
    Write-Error 'audit poll returned 401: the API key requirement was re-enabled mid-run.'
    exit 1
  }
  if ("$pollCode" -ne '200') {
    Write-Host ("[burp] poll returned HTTP {0}; retrying" -f $pollCode)
    continue
  }

  $j = Get-Content -LiteralPath $progressFile -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
  if (-not $j) { continue }

  $status = [string]$j.scan_status
  $pct = $j.scan_metrics.crawl_and_audit_progress
  $done = $j.scan_metrics.audit_queue_items_completed
  $waiting = $j.scan_metrics.audit_queue_items_waiting
  $total = 0
  if ($null -ne $done -and $null -ne $waiting) { $total = $done + $waiting }
  $summary = "[burp] {0} | {1}% | issues {2} | audit {3}/{4}" -f $status, $pct, $j.scan_metrics.issue_events, $done, $total
  Write-Host $summary

  if ($status -eq 'paused' -and -not $pausedWarned) {
    Write-Warning 'scan is PAUSED. A paused task sits at 0% audit forever. Resume it on the Burp Dashboard ("Task execution is paused" banner) before assuming the API is broken.'
    $pausedWarned = $true
  }
}
while ($status -in @('running', 'auditing', 'paused') -and (Get-Date) -lt $deadline)

if ($status -in @('running', 'auditing', 'paused')) {
  Write-Warning ("audit still {0} after {1} min; writing partial results" -f $status, $TimeoutMinutes)
}

# ---- 3. extract distinct issues, sorted by severity -----------------------
$j = Get-Content -LiteralPath $progressFile -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
$issues = @()
$seen = @{}

if ($j -and $j.issue_events) {
  foreach ($e in $j.issue_events) {
    if ($e.type -ne 'issue_found') { continue }
    $issue = $e.issue
    if (-not $issue) { continue }
    $key = '{0}|{1}|{2}' -f $issue.name, $issue.path, $issue.severity
    if ($seen.ContainsKey($key)) { continue }
    $seen[$key] = $true
    $issues += [pscustomobject][ordered]@{
      name        = [string]$issue.name
      severity    = [string]$issue.severity
      confidence  = [string]$issue.confidence
      path        = [string]$issue.path
      description = [string]$issue.description
      remediation = [string]$issue.remediation_background
    }
  }
}

$sorted = @($issues | Sort-Object -Property @{ Expression = { Get-SeverityRank ([string]$_.severity) } }, name)

ConvertTo-Json -InputObject @($sorted) -Depth 5 |
  Out-File -LiteralPath (Join-Path $dir 'issues.json') -Encoding utf8

$counts = @{}
foreach ($i in $sorted) {
  $s = if ($i.severity) { $i.severity } else { 'Unknown' }
  $counts[$s] = 1 + [int]$counts[$s]
}

$md = [System.Collections.Generic.List[string]]::new()
$md.Add("# Burp scan — $($urls -join ', ')")
$md.Add('')
$md.Add(('- Run: `{0}`' -f $slug))
$md.Add(('- Finished (UTC): {0}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')))
$md.Add(('- Status: `{0}`' -f $status))
$countText = if ($counts.Count) {
  ($counts.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Key) $($_.Value)" }) -join ', '
} else { 'none' }
$md.Add(('- Distinct issues: {0} ({1})' -f $sorted.Count, $countText))
$md.Add('')
$md.Add('> Burp ran with `--temporary-project`: proxy history and raw scan state are')
$md.Add('> gone when the process exits. This file and `issues.json` are the durable output.')
$md.Add('')

if (-not $sorted) {
  $md.Add('_No issues reported._')
}
foreach ($i in $sorted) {
  $md.Add(('## [{0}] {1}' -f $i.severity, $i.name))
  $md.Add('')
  $md.Add(('- URL: `{0}`' -f $i.path))
  $md.Add(('- Confidence: {0}' -f $i.confidence))
  $md.Add('')
  if ($i.description) { $md.Add($i.description); $md.Add('') }
  if ($i.remediation) { $md.Add('**Remediation:** ' + $i.remediation); $md.Add('') }
}

$md -join "`n" | Out-File -LiteralPath (Join-Path $dir 'issues.md') -Encoding utf8

Write-Host ("[burp] done: {0}, {1} distinct issues -> {2}" -f $status, $sorted.Count, $dir)
Write-Host ("[burp] wrote {0}" -f (Join-Path $dir 'issues.json'))
Write-Host ("[burp] wrote {0}" -f (Join-Path $dir 'issues.md'))

switch ($status) {
  'succeeded' { exit 0 }
  'failed' { exit 2 }
  default { exit 0 }
}
