# SPDX-License-Identifier: MIT
# Targeted demo preflight. Does not start capture or claim GUI acceptance.
[CmdletBinding()]
param([switch]$Launch)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'The WPF demo requires Windows.'
}
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $branch = git branch --show-current
    if ($LASTEXITCODE -ne 0 -or $branch -ne 'feature/carthago-reliability-hardening') {
        throw 'Use the existing feature/carthago-reliability-hardening branch.'
    }
    $dirty = git status --porcelain
    if ($LASTEXITCODE -ne 0 -or $dirty) {
        throw 'Working tree must be clean. Preserve local changes before running this verification.'
    }
    $sha = git rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or -not $sha) { throw 'Cannot determine source SHA.' }

    $stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')
    $results = Join-Path $root ('TestResults\demo-' + $stamp + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $results | Out-Null
    $sha | Set-Content -Path (Join-Path $results 'source-sha.txt') -Encoding UTF8
    Write-Host "Demo candidate: $sha"
    Write-Host "Evidence: $results"

    $filter = 'FullyQualifiedName~ThreatFeedRefreshReliabilityTests|FullyQualifiedName~JournalCapacity|FullyQualifiedName~NtlmV1AuthenticateInspectorTests'
    dotnet test .\Carthago.Tests\Carthago.Tests.csproj -c Release --filter $filter --logger 'trx;LogFileName=demo-targeted.trx' --results-directory $results
    if ($LASTEXITCODE -ne 0) { throw 'Targeted tests or build failed; do not launch the demo.' }

    $trxPath = Join-Path $results 'demo-targeted.trx'
    if (-not (Test-Path -LiteralPath $trxPath)) { throw 'Missing test evidence.' }
    [xml]$trx = Get-Content -LiteralPath $trxPath -Raw
    $counter = $trx.SelectSingleNode("//*[local-name()='ResultSummary']/*[local-name()='Counters']")
    if (-not $counter -or [int]$counter.total -le 0 -or [int]$counter.failed -ne 0 -or [int]$counter.passed -ne [int]$counter.total) {
        throw 'Targeted test result is incomplete or not entirely passing.'
    }
    $newTests = @($trx.SelectNodes("//*[local-name()='UnitTestResult']") | Where-Object {
        $_.testName -like '*ThreatFeedRefreshReliabilityTests*' -and $_.outcome -eq 'Passed'
    })
    if ($newTests.Count -ne 5) { throw 'Expected all five new threat-feed regression tests to pass.' }

    dotnet build .\Carthago\Carthago.csproj -c Release --no-restore
    if ($LASTEXITCODE -ne 0) { throw 'Release WPF build failed.' }

    $after = git rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $after -ne $sha) { throw 'Source changed during verification.' }
    $dirtyAfter = git status --porcelain
    if ($LASTEXITCODE -ne 0 -or $dirtyAfter) { throw 'Worktree changed during verification.' }

    Write-Host "TARGETED PREFLIGHT PASS: $($counter.passed) tests. Source: $sha"
    Write-Host 'Manual GUI, live capture, incident linkage and clean restart are NOT yet verified.'
    if ($Launch) {
        Write-Host 'Launching labeled simulation mode; it is not live detection evidence.'
        dotnet run --project .\Carthago\Carthago.csproj -c Release --no-build -- --demo-mode
        if ($LASTEXITCODE -ne 0) { throw 'WPF process returned a failure exit code.' }
    }
}
finally {
    Pop-Location
}
