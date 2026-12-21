$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repoRoot = Split-Path -Parent $PSScriptRoot
$osArchitecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
if ($env:OS -ne 'Windows_NT' -or $osArchitecture -ne 'X64') {
    throw 'Live collector acceptance must run on native Windows x64.'
}
foreach ($tool in @('cargo', 'node', 'npm')) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Required tool is not available on PATH: $tool"
    }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated Administrator PowerShell. The ETW integration test requires elevated access.'
}

$logRoot = Join-Path $repoRoot 'target\release-acceptance'
$logPath = Join-Path $logRoot 'windows_live_collector_tests.log'
New-Item -ItemType Directory -Path $logRoot -Force | Out-Null
"TraceFact live Windows collector acceptance" | Set-Content -LiteralPath $logPath -Encoding UTF8

$results = @()

function Invoke-LiveTest {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Filter
    )

    "`n=== $Name ===" | Tee-Object -FilePath $logPath -Append | Out-Host

    $previousPreference = $ErrorActionPreference
    try {
        # Windows PowerShell 5.1 wraps native stderr as ErrorRecord objects.
        # Do not let a Rust warning terminate the script before exit-code handling.
        $ErrorActionPreference = 'Continue'
        $output = & cargo test --bin tracefact $Filter -- --ignored --test-threads=1 2>&1
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }

    $output | Tee-Object -FilePath $logPath -Append | Out-Host
    $state = if ($code -eq 0) { 'PASS' } else { 'FAIL' }
    "$state : $Name (exit $code)" | Tee-Object -FilePath $logPath -Append | Out-Host
    return [pscustomobject]@{
        Name = $Name
        ExitCode = $code
        Status = $state
    }
}
Push-Location $repoRoot
try {
    Write-Host "`n=== Build embedded TypeScript frontend ==="
    npm --prefix .\web install --no-package-lock --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) {
        throw "Frontend dependency installation exited with code $LASTEXITCODE."
    }
    npm --prefix .\web run build
    if ($LASTEXITCODE -ne 0) {
        throw "Frontend build exited with code $LASTEXITCODE."
    }

    $results += Invoke-LiveTest `
        -Name 'WMI process start and exit observation' `
        -Filter 'live_wmi_process_start_and_exit_are_observed'

    $results += Invoke-LiveTest `
        -Name 'ETW loopback TCP lifecycle observation' `
        -Filter 'live_etw_observes_loopback_tcp_lifecycle'
}
finally {
    Pop-Location
}

Write-Host "`nLive collector acceptance results:"
$results | Format-Table -AutoSize
Write-Host "Full log: $logPath"

if ($results.Where({ $_.ExitCode -ne 0 }).Count -gt 0) {
    exit 1
}
