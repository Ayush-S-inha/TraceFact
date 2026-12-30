param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repoRoot = Split-Path -Parent $PSScriptRoot
$osArchitecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()

if ($env:OS -ne 'Windows_NT') {
    throw 'This script must run on Windows.'
}
if ($osArchitecture -ne 'X64') {
    throw "Only native Windows x64 packaging is configured. Detected: $osArchitecture"
}

foreach ($tool in @('cargo', 'rustc', 'node', 'npm')) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Required tool is not available on PATH: $tool"
    }
}

$cargoToml = Get-Content -LiteralPath (Join-Path $repoRoot 'Cargo.toml') -Raw
$versionMatch = [regex]::Match($cargoToml, '(?m)^\s*version\s*=\s*"([^"]+)"')
if (-not $versionMatch.Success) {
    throw 'Could not read the package version from Cargo.toml.'
}
$version = $versionMatch.Groups[1].Value
$outputRoot = Join-Path $repoRoot 'target\release-packages'
$archiveName = "tracefact_v${version}_windows_x86_64.zip"
$archivePath = Join-Path $outputRoot $archiveName
$checksumPath = "$archivePath.sha256"

New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null
if ((Test-Path -LiteralPath $archivePath) -or (Test-Path -LiteralPath $checksumPath)) {
    if (-not $Force) {
        throw "The release archive already exists. Use -Force to replace: $archivePath"
    }
    Remove-Item -LiteralPath $archivePath, $checksumPath -Force -ErrorAction SilentlyContinue
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Command
    )

    Write-Host "`n=== $Name ==="
    $previousPreference = $ErrorActionPreference
    try {
        # Windows PowerShell 5.1 treats native stderr output as an ErrorRecord.
        # Cargo emits compiler warnings on stderr even when the command succeeds.
        $ErrorActionPreference = 'Continue'
        & $Command
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($null -ne $code -and $code -ne 0) {
        throw "$Name exited with code $code."
    }
}

$stageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("TraceFact_Release_" + [guid]::NewGuid().ToString('N'))

Push-Location $repoRoot
try {
    Invoke-Checked 'Install frontend build dependency' {
        npm --prefix .\web install --no-package-lock --no-audit --no-fund
    }
    Invoke-Checked 'Build TypeScript frontend' {
        npm --prefix .\web run build
    }

    $frontendScript = Join-Path $repoRoot 'web\dist\app.js'
    if (-not (Test-Path -LiteralPath $frontendScript -PathType Leaf)) {
        throw 'The TypeScript build did not produce web\dist\app.js.'
    }

    Invoke-Checked 'Check Rust formatting' {
        cargo fmt --all --check
    }
    Invoke-Checked 'Check all Rust targets' {
        cargo check --all-targets
    }
    Invoke-Checked 'Run all Rust target tests' {
        cargo test --all-targets
    }
    Invoke-Checked 'Build debug binaries' {
        cargo build --bins
    }
    Invoke-Checked 'Build release binaries' {
        cargo build --release --bins
    }
    Invoke-Checked 'Run Windows synthetic demo smoke test' {
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Cleanup
    }

    $binaryRoot = Join-Path $repoRoot 'target\release'
    $recoveryOutput = @()
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $recoveryOutput = & (Join-Path $binaryRoot 'tracefact_recover.exe') 'packaging-guard-check' '--not-confirmed' 2>&1
        $recoveryExit = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($recoveryExit -ne 1 -or (($recoveryOutput -join "`n") -notmatch 'Recovery requires --confirm-stopped')) {
        throw 'The recovery utility did not enforce its --confirm-stopped safety argument.'
    }

    $mainRecoveryOutput = @()
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $mainRecoveryOutput = & (Join-Path $binaryRoot 'tracefact.exe') 'recover' 'packaging-guard-check' 2>&1
        $mainRecoveryExit = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($mainRecoveryExit -ne 1 -or (($mainRecoveryOutput -join "`n") -notmatch 'Recovery requires --confirm-stopped')) {
        throw 'The main CLI recovery command did not enforce its --confirm-stopped safety argument.'
    }

    $requiredFiles = @(
        @{ Source = (Join-Path $binaryRoot 'tracefact.exe'); Name = 'tracefact.exe' },
        @{ Source = (Join-Path $binaryRoot 'tracefact_recover.exe'); Name = 'tracefact_recover.exe' },
        @{ Source = (Join-Path $binaryRoot 'tracefact_ui.exe'); Name = 'tracefact_ui.exe' },
        @{ Source = (Join-Path $repoRoot 'LICENSE'); Name = 'LICENSE' },
        @{ Source = (Join-Path $repoRoot 'NOTICE'); Name = 'NOTICE' },
        @{ Source = (Join-Path $repoRoot 'README.md'); Name = 'README.md' }
    )
    foreach ($item in $requiredFiles) {
        if (-not (Test-Path -LiteralPath $item.Source -PathType Leaf)) {
            throw "Required release file is missing: $($item.Source)"
        }
    }

    New-Item -ItemType Directory -Path $stageRoot | Out-Null
    foreach ($item in $requiredFiles) {
        Copy-Item -LiteralPath $item.Source -Destination (Join-Path $stageRoot $item.Name)
    }

    $releaseReadme = @"
TraceFact $version
Windows x86_64 native release package

Files:
- tracefact.exe: command-line interface
- tracefact_recover.exe: recovery utility for interrupted runs
- tracefact_ui.exe: local read-only interface with embedded frontend assets
- LICENSE and NOTICE: project licensing
- README.md: project overview and usage

Quick start:
1. Open PowerShell in this directory.
2. Run: .\tracefact.exe doctor
3. Run: .\tracefact_ui.exe
4. Open the exact http://127.0.0.1 URL printed by tracefact_ui.exe.
5. Press Ctrl+C in the UI process to stop the local server.

Recovery for interrupted runs:
- Main CLI: .\tracefact.exe recover <run_id> --confirm-stopped
- Standalone alternative: .\tracefact_recover.exe <run_id> --confirm-stopped
- The confirmation flag is an operator assertion. TraceFact cannot independently
  verify that the original collector process has stopped.
- Recovery preserves stored events, rebuilds the Runtime Passport, and marks
  the run interrupted. It does not make incomplete evidence a completed run or
  make it eligible as a completed baseline.
- Do not run recovery while the original collector is still active.

The UI frontend is embedded in tracefact_ui.exe. Node.js and a web build are not
required on the target machine.

Platform and collection boundaries:
- This archive contains a native Windows x86_64 build.
- Process, TCP, filesystem, and module collectors are available only on Windows.
- Process lifecycle observation uses WMI. Network observation uses Windows ETW
  and may require an elevated PowerShell session and an available ETW session.
- Access to protected processes and filesystem locations can be restricted by
  Windows permissions. Review each run's coverage summary and limitations.
- Evidence exports may contain process identifiers, executable names, endpoint
  addresses and ports, paths to loaded modules, and selected filesystem paths.
  Inspect exports before sharing them.
- Missing observations do not prove that behaviour did not occur.

This package build runs the automated test suite. The ignored live WMI and ETW
integration tests require a suitable Windows environment and are not run by
this packaging script. Run scripts\verify_live_windows.ps1 from an elevated
PowerShell in a source checkout to execute those tests.
"@
    [System.IO.File]::WriteAllText(
        (Join-Path $stageRoot 'RELEASE_README.txt'),
        $releaseReadme,
        [System.Text.Encoding]::UTF8
    )

    $manifestLines = @()
    Get-ChildItem -LiteralPath $stageRoot -File |
        Sort-Object -Property Name |
        ForEach-Object {
            $hash = Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256
            $manifestLines += "$($hash.Hash.ToLowerInvariant())  $($_.Name)"
        }
    [System.IO.File]::WriteAllLines(
        (Join-Path $stageRoot 'SHA256SUMS.txt'),
        [string[]]$manifestLines,
        [System.Text.Encoding]::ASCII
    )

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $stageRoot,
        $archivePath,
        [System.IO.Compression.CompressionLevel]::Optimal,
        $false
    )

    $zip = [System.IO.Compression.ZipFile]::OpenRead($archivePath)
    try {
        $entries = @($zip.Entries | ForEach-Object { $_.FullName })
        foreach ($required in @('tracefact.exe', 'tracefact_recover.exe', 'tracefact_ui.exe', 'RELEASE_README.txt', 'SHA256SUMS.txt')) {
            if ($entries -notcontains $required) {
                throw "Release archive is missing required entry: $required"
            }
        }
    }
    finally {
        $zip.Dispose()
    }

    $archiveHash = Get-FileHash -LiteralPath $archivePath -Algorithm SHA256
    [System.IO.File]::WriteAllText(
        $checksumPath,
        "$($archiveHash.Hash.ToLowerInvariant())  $archiveName`n",
        [System.Text.Encoding]::ASCII
    )
    $expectedHash = ((Get-Content -LiteralPath $checksumPath -Raw) -split '\s+')[0]
    if ($expectedHash -ne $archiveHash.Hash) {
        throw 'The release archive SHA-256 sidecar did not verify.'
    }

    Write-Host "`nRelease archive created:"
    Write-Host $archivePath
    Write-Host "SHA-256: $($archiveHash.Hash.ToLowerInvariant())"
    Write-Host 'Frontend assets are embedded in tracefact_ui.exe.'
}
finally {
    Pop-Location
    if (Test-Path -LiteralPath $stageRoot) {
        Remove-Item -LiteralPath $stageRoot -Recurse -Force
    }
}
