param(
    [switch]$Cleanup
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$releaseDir = Join-Path $repoRoot 'target\release'
$debugDir = Join-Path $repoRoot 'target\debug'

$binaryDir = $null
foreach ($candidate in @($releaseDir, $debugDir, $repoRoot)) {
    if ((Test-Path -LiteralPath (Join-Path $candidate 'tracefact.exe') -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $candidate 'tracefact_demo.exe') -PathType Leaf)) {
        $binaryDir = $candidate
        break
    }
}
if ($null -eq $binaryDir) {
    throw 'TraceFact binaries are missing. Run: cargo build --bins'
}

$cli = Join-Path $binaryDir 'tracefact.exe'
$demo = Join-Path $binaryDir 'tracefact_demo.exe'
$profile = Join-Path ([System.IO.Path]::GetTempPath()) ("TraceFact_Demo_" + [guid]::NewGuid().ToString('N'))
$oldLocalAppData = $env:LOCALAPPDATA
New-Item -ItemType Directory -Path $profile -Force | Out-Null

try {
    $env:LOCALAPPDATA = $profile
    Write-Host 'Creating an isolated synthetic TraceFact demo run...'
    $demoOutput = & $demo
    if ($LASTEXITCODE -ne 0) {
        throw "tracefact_demo exited with code $LASTEXITCODE"
    }

    $runLine = $demoOutput | Where-Object { $_ -like 'RUN_ID=*' } | Select-Object -Last 1
    if (-not $runLine) {
        throw 'The demo executable did not report a run ID.'
    }
    $runId = $runLine.Substring('RUN_ID='.Length)

    Write-Host "`nInspecting saved run $runId..."
    & $cli inspect $runId
    if ($LASTEXITCODE -ne 0) {
        throw "tracefact inspect exited with code $LASTEXITCODE"
    }

    $exportDir = Join-Path $profile 'exports'
    New-Item -ItemType Directory -Path $exportDir -Force | Out-Null
    $exportPath = Join-Path $exportDir 'tracefact_demo_evidence.json'
    Write-Host "`nExporting evidence to $exportPath..."
    & $cli export $runId $exportPath
    if ($LASTEXITCODE -ne 0) {
        throw "tracefact export exited with code $LASTEXITCODE"
    }

    $hash = Get-FileHash -LiteralPath $exportPath -Algorithm SHA256
    Write-Host "`nSHA-256: $($hash.Hash)"
    Write-Host "Demo data and export: $profile"
    if ($Cleanup) {
        Remove-Item -LiteralPath $profile -Recurse -Force
        Write-Host 'Isolated demo data removed.'
    } else {
        Write-Host 'Remove the isolated demo data after inspection with:'
        Write-Host "  Remove-Item -LiteralPath '$profile' -Recurse -Force"
    }
} finally {
    if ($null -eq $oldLocalAppData) {
        Remove-Item Env:LOCALAPPDATA -ErrorAction SilentlyContinue
    } else {
        $env:LOCALAPPDATA = $oldLocalAppData
    }
}
