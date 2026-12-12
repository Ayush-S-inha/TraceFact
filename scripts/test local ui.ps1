$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$serverPath = Join-Path $repoRoot 'target\debug\tracefact-ui.exe'
$frontendScript = Join-Path $repoRoot 'web\dist\app.js'
$frontendCss = Join-Path $repoRoot 'web\app.css'
$frontendHtml = Join-Path $repoRoot 'web\index.html'

foreach ($path in @($serverPath, $frontendScript, $frontendCss, $frontendHtml)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required build output is missing: $path. Build Rust and the frontend first."
    }
}

$runToken = [Guid]::NewGuid().ToString('N')
$stdoutPath = Join-Path $env:TEMP "tracefact-ui-$runToken-out.log"
$stderrPath = Join-Path $env:TEMP "tracefact-ui-$runToken-err.log"
$server = $null
$passed = 0
$failed = 0

function Assert-HttpStatus {
    param(
        [string]$Name,
        [string]$Uri,
        [int[]]$Expected,
        [string]$Method = 'GET',
        [hashtable]$Headers = @{}
    )

    try {
        $response = Invoke-WebRequest -Uri $Uri -Method $Method -Headers $Headers -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
        $actual = [int]$response.StatusCode
    }
    catch {
        if ($null -eq $_.Exception.Response) {
            throw
        }
        $actual = [int]$_.Exception.Response.StatusCode
    }

    if ($Expected -notcontains $actual) {
        throw "$Name expected HTTP $($Expected -join ' or ') but received $actual."
    }

    Write-Host "[PASS] $Name - HTTP $actual"
    $script:passed++
}

try {
    Write-Host 'Starting TraceFact local UI...'
    $server = Start-Process -FilePath $serverPath -WorkingDirectory $repoRoot -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath

    $listeners = @()
    $deadline = (Get-Date).AddSeconds(15)
    do {
        if ($server.HasExited) {
            throw 'TraceFact UI exited before opening its listener.'
        }

        $listeners = @(Get-NetTCPConnection -State Listen -OwningProcess $server.Id -ErrorAction SilentlyContinue)
        if ($listeners.Count -gt 0) {
            break
        }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)

    if ($listeners.Count -eq 0) {
        throw 'No listening socket appeared within 15 seconds.'
    }

    $nonLoopback = @($listeners | Where-Object { $_.LocalAddress -ne '127.0.0.1' })
    if ($nonLoopback.Count -gt 0) {
        throw 'The server opened a non-loopback listener.'
    }

    $port = [int]$listeners[0].LocalPort
    $base = "http://127.0.0.1:$port"
    Write-Host "Loopback listener verified: $base"

    Assert-HttpStatus 'Dashboard HTML' "$base/" @(200)
    Assert-HttpStatus 'Frontend CSS' "$base/app.css" @(200)
    Assert-HttpStatus 'Frontend JavaScript' "$base/app.js" @(200)

    $health = Invoke-RestMethod -Uri "$base/api/health" -TimeoutSec 10
    if ($health.status -ne 'ok' -or $health.storage -ne 'ready') {
        throw 'Health endpoint did not report status=ok and storage=ready.'
    }
    Write-Host '[PASS] API health and read-only database readiness'
    $passed++

    $runResponse = Invoke-RestMethod -Uri "$base/api/runs?limit=5" -TimeoutSec 10
    if ($null -eq $runResponse.runs -or $null -eq $runResponse.pagination) {
        throw 'Run list response is missing runs or pagination.'
    }
    Write-Host "[PASS] Run list and pagination envelope - $($runResponse.pagination.total) saved runs"
    $passed++

    $baselineResponse = Invoke-RestMethod -Uri "$base/api/baselines?limit=5" -TimeoutSec 10
    if ($null -eq $baselineResponse.baselines -or $null -eq $baselineResponse.pagination) {
        throw 'Baseline list response is missing baselines or pagination.'
    }
    Write-Host "[PASS] Baseline list and pagination envelope - $($baselineResponse.pagination.total) baselines"
    $passed++

    Assert-HttpStatus 'Zero page limit rejected' "$base/api/runs?limit=0" @(400)
    Assert-HttpStatus 'Unknown query parameter rejected' "$base/api/runs?unexpected=value" @(400)
    Assert-HttpStatus 'Malformed run identifier rejected' "$base/api/runs/bad%21id" @(400)
    Assert-HttpStatus 'Encoded traversal rejected' "$base/api/runs/%2e%2e" @(400)
    Assert-HttpStatus 'Missing run returns not found' "$base/api/runs/missing-run-id" @(404)
    Assert-HttpStatus 'Unknown API route returns not found' "$base/api/not-a-route" @(404)
    Assert-HttpStatus 'POST rejected' "$base/api/health" @(405) 'POST'
    Assert-HttpStatus 'Foreign Origin rejected' "$base/api/health" @(403) 'GET' @{ Origin = 'https://example.invalid' }
    Assert-HttpStatus 'Cross-site Fetch Metadata rejected' "$base/api/health" @(403) 'GET' @{ 'Sec-Fetch-Site' = 'cross-site' }

    $runs = @($runResponse.runs)
    if ($runs.Count -gt 0) {
        $run = $runs[0]
        $id = [uri]::EscapeDataString([string]$run.run_id)
        $detail = Invoke-RestMethod -Uri "$base/api/runs/$id" -TimeoutSec 10
        if ($detail.run.run_id -ne $run.run_id) {
            throw 'Run detail response did not match the requested run.'
        }
        Write-Host '[PASS] Run details and event-count metadata'
        $passed++

        $events = Invoke-RestMethod -Uri "$base/api/runs/$id/events?limit=10" -TimeoutSec 10
        if ($null -eq $events.events -or $null -eq $events.pagination) {
            throw 'Event endpoint response is missing events or pagination.'
        }
        Write-Host '[PASS] SQL-paginated events endpoint'
        $passed++

        Assert-HttpStatus 'Run Passport endpoint' "$base/api/runs/$id/passport" @(200)

        $policyStatus = 0
        try {
            $policy = Invoke-RestMethod -Uri "$base/api/runs/$id/policy" -TimeoutSec 20
            $policyStatus = 200
        }
        catch {
            if ($null -ne $_.Exception.Response) {
                $policyStatus = [int]$_.Exception.Response.StatusCode
            }
            else {
                throw
            }
        }
        if (@(200, 422) -notcontains $policyStatus) {
            throw "Policy endpoint returned unexpected HTTP $policyStatus. Expected 200 or 422 for an ineligible run."
        }
        Write-Host "[PASS] Policy endpoint - HTTP $policyStatus"
        $passed++
    }
    else {
        Write-Host '[INFO] No saved runs exist; run detail tests were skipped.'
    }

    $baselines = @($baselineResponse.baselines)
    if ($baselines.Count -gt 0) {
        $baseline = $baselines[0]
        $name = [uri]::EscapeDataString([string]$baseline.name)
        Assert-HttpStatus 'Named baseline detail endpoint' "$base/api/baselines/$name" @(200)

        $completedRuns = @($runs | Where-Object { $_.status -eq 'completed' })
        $comparisonRun = $completedRuns | Where-Object { $_.run_id -ne $baseline.source_run_id } | Select-Object -First 1
        if ($null -ne $comparisonRun) {
            $runId = [uri]::EscapeDataString([string]$comparisonRun.run_id)
            Assert-HttpStatus 'Baseline comparison endpoint' "$base/api/comparisons?baseline=$name&run_id=$runId" @(200, 422)
        }
        else {
            Write-Host '[INFO] No separate completed run on the first page; comparison test skipped.'
        }
    }
    else {
        Write-Host '[INFO] No named baselines exist; baseline detail and comparison tests were skipped.'
    }

    Write-Host "`nSmoke tests passed: $passed"
    Write-Host "Smoke tests failed: $failed"
    Write-Host 'Loopback UI and API smoke tests completed.'
}
catch {
    $failed++
    Write-Host "`n[FAIL] $($_.Exception.Message)"
    if (Test-Path -LiteralPath $stdoutPath) {
        Write-Host '--- Server stdout ---'
        Get-Content -LiteralPath $stdoutPath
    }
    if (Test-Path -LiteralPath $stderrPath) {
        Write-Host '--- Server stderr ---'
        Get-Content -LiteralPath $stderrPath
    }
    throw
}
finally {
    if ($null -ne $server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
        Write-Host 'TraceFact UI process stopped.'
    }
    Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue
}
