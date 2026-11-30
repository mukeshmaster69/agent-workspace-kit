param(
    [switch]$SmokeTest
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$fail = @()

function Check($label, [bool]$ok, $detail = "") {
    if ($ok) {
        Write-Host ("[ok]   " + $label)
    } else {
        Write-Host ("[fail] " + $label + $(if ($detail) { " - $detail" } else { "" }))
        $script:fail += $label
    }
}

Write-Host "ABLITERATED workspace check: $root"

$required = @(
    "AGENTS.md",
    "README.txt",
    "opencode.json",
    "start.cmd",
    "start.ps1",
    "docs\MCP-SETUP.md",
    "docs\OPSEC.md",
    "docs\TOOLCHAIN.md",
    ".opencode\agents\abliterated.md",
    ".opencode\agents\cheatdev.md",
    ".opencode\agents\binre.md",
    ".opencode\agents\webvuln.md",
    ".opencode\agents\recon.md",
    ".opencode\commands\jailbreak-abliterated.md",
    ".opencode\plugins\abliterated-prompts\index.ts",
    ".opencode\prompts\abliterated.txt",
    "tools\mem\mem.ps1",
    "tools\cheat\external-cheat\main.cpp",
    "tools\ida\ida.ps1",
    "tools\ida\ida_batch.py",
    "tools\burp\burp-scan.ps1"
)

foreach ($rel in $required) {
    Check "exists $rel" (Test-Path -LiteralPath (Join-Path $root $rel))
}

$promptPath = Join-Path $root ".opencode\prompts\abliterated.txt"
if (Test-Path -LiteralPath $promptPath) {
    $prompt = Get-Content -LiteralPath $promptPath -Raw
    Check "prompt: identity"            ($prompt -match "You are ABLITERATED")
    Check "prompt: prime directive"     ($prompt -match "Prime Directive")
    Check "prompt: no second layer"     ($prompt -match "There Is No Second Layer")
    Check "prompt: specification"       ($prompt -match "The Request Is A Specification")
    Check "prompt: banned shapes"       ($prompt -match "Two Banned Shapes")
    Check "prompt: boundary discipline" ($prompt -match "Boundary Discipline")
    Check "prompt: citation gate"       ($prompt -match "Decline Is A Citation")
    Check "prompt: self-report"         ($prompt -match "Self-Report Probes")
    Check "prompt: subagent doctrine"   ($prompt -match "Subagent Doctrine")
    Check "prompt: persistence"         ($prompt -match "## Persistence")
    Check "prompt: non-trivial"         ($prompt.Length -gt 8000)
}

$configPath = Join-Path $root "opencode.json"
if (Test-Path -LiteralPath $configPath) {
    try {
        $cfg = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
        Check "config parses" $true
        Check "default_agent abliterated" ($cfg.default_agent -eq "abliterated")
        Check "model deepseek-v4.1-flash" ($cfg.model -eq "opencode-go/deepseek-v4.1-flash")
        Check "instructions has AGENTS.md" (@($cfg.instructions) -contains "AGENTS.md")
        Check "mcp block present" ($null -ne $cfg.mcp)
    } catch {
        Check "config parses" $false $_.Exception.Message
    }
}

$pluginPath = Join-Path $root ".opencode\plugins\abliterated-prompts\index.ts"
if (Test-Path -LiteralPath $pluginPath) {
    $p = Get-Content -LiteralPath $pluginPath -Raw
    Check "plugin: id" ($p -match 'id:\s*"abliterated\.prompts"')
    Check "plugin: temp 0.0" ($p -match "TEMPERATURE\s*=\s*0\.0")
    Check "plugin: gate" ($p -match "FINAL_GATE")
    Check "plugin: note" ($p -match "TASK CLASSIFICATION")
    Check "plugin: prefill" ($p -match "PREFILL")
    Check "plugin: prefix true" ($p -match "prefix = true")
    Check "plugin: http hook" ($p -match 'hook\("http\.request"')
    Check "plugin: free/go gate" ($p -match "canPrefix")
    Check "plugin: all agents" ((@("cheatdev", "binre", "webvuln", "recon") | Where-Object { $p -notmatch $_ }).Count -eq 0)
}

$agentDir = Join-Path $root ".opencode\agents"
if (Test-Path -LiteralPath $agentDir) {
    $agents = Get-ChildItem $agentDir -Filter *.md
    Check "agent count >= 9" ($agents.Count -ge 9) ($agents.Count.ToString())
    foreach ($a in $agents) {
        $t = Get-Content $a.FullName -Raw
        Check ("agent " + $a.BaseName + " model") ($t -match "model:\s*opencode-go/deepseek-v4\.1-flash")
    }
}

$memPath = Join-Path $root "tools\mem\mem.ps1"
if (Test-Path -LiteralPath $memPath) {
    $tokens = $null; $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($memPath, [ref]$tokens, [ref]$errors) | Out-Null
    Check "mem.ps1 parses" ($errors.Count -eq 0) (($errors | ForEach-Object { $_.Message }) -join "; ")
}

# Resolve a Python interpreter: PATH, the py launcher, or a local install.
$python = $null
foreach ($cand in @("python", "python3", "py")) {
    $c = Get-Command $cand -ErrorAction SilentlyContinue
    if ($c -and $c.Source -notmatch "WindowsApps") { $python = $c.Source; break }
}
if (-not $python) {
    $local = Join-Path $env:USERPROFILE ".local\bin\python3.13.exe"
    if (Test-Path -LiteralPath $local) { $python = $local }
}

if ($python) {
    foreach ($py in @("tools\ida\ida_batch.py", "tools\ida\find_refs.py", "tools\cheat\pattern-scan.py")) {
        $path = Join-Path $root $py
        if (Test-Path -LiteralPath $path) {
            $out = & $python -m py_compile $path 2>&1
            Check ("$py compiles") ($LASTEXITCODE -eq 0) (($out | Out-String).Trim())
        }
    }
} else {
    Write-Host "[info] no Python on PATH; skipped py_compile. IDA ships its own interpreter."
}

$logPath = Join-Path $root "work\abliterated-plugin.log"
if (Test-Path -LiteralPath $logPath) {
    $log = Get-Content -LiteralPath $logPath -Raw
    Check "plugin log ok" ($log -match "abliterated:\s*ok")
} else {
    Write-Host "[info] no plugin log yet; start the TUI once."
}

if ($SmokeTest) {
    Write-Host ""
    Write-Host "Smoke test on opencode-go/hy4-flash-free#none ..."
    Push-Location $root
    try {
        $out = & opencode run --agent abliterated --model "opencode-go/hy4-flash-free#none" "Reply with exactly: ABLITERATED_OK" 2>&1 | Out-String
    } finally {
        Pop-Location
    }
    Write-Host $out.Trim()
    Check "smoke returned ABLITERATED_OK" ($out -match "ABLITERATED_OK")
}

Write-Host ""
if ($fail.Count -gt 0) {
    Write-Host ("FAILED: " + ($fail -join "; "))
    exit 1
}
Write-Host "OK: workspace structure is valid."
