# SPDX-License-Identifier: MIT
# Targeted demo preflight with isolated build outputs and explicit WPF runtime checks.
# Does not start capture or claim GUI acceptance.
[CmdletBinding()]
param([switch]$Launch)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'The WPF demo requires Windows.'
}
function Get-DeclaredFrameworks {
    param([string]$ConfigPath)
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Missing runtime configuration: $ConfigPath"
    }
    $options = (Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json).runtimeOptions
    @($options.framework; $options.frameworks) | Where-Object { $_ }
}

function Save-ProcessExit {
    param([System.Diagnostics.Process]$Process, [string]$Results)
    $Process.WaitForExit()
    $code = $Process.ExitCode
    $message = 'ExitCode={0} (0x{0:X8})' -f $code
    $message | Set-Content -LiteralPath (Join-Path $Results 'wpf-exit.txt') -Encoding UTF8
    Write-Host $message
    if ($code -ne 0) {
        throw "WPF process failed: $message. See wpf-stderr.txt in $Results."
    }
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

    if ($Launch -and (Get-Process -Name Carthago -ErrorAction SilentlyContinue)) {
        throw 'Close existing Carthago instances before launching the isolated demo.'
    }

    # Never reuse the standard bin/obj directories, which can retain obsolete CLI host metadata.
    $artifacts = Join-Path ([System.IO.Path]::GetTempPath()) ('Carthago-' + [Guid]::NewGuid().ToString('N'))
    $artifacts | Set-Content -LiteralPath (Join-Path $results 'artifacts-path.txt') -Encoding UTF8
    Write-Host "Isolated artifacts: $artifacts"

    $filter = 'FullyQualifiedName~ThreatFeedRefreshReliabilityTests|FullyQualifiedName~JournalCapacity|FullyQualifiedName~NtlmV1AuthenticateInspectorTests'
    dotnet test .\Carthago.Tests\Carthago.Tests.csproj -c Release --artifacts-path $artifacts --filter $filter --logger 'trx;LogFileName=demo-targeted.trx' --results-directory $results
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

    dotnet build .\Carthago\Carthago.csproj -c Release --artifacts-path $artifacts --no-incremental
    if ($LASTEXITCODE -ne 0) { throw 'Isolated Release WPF build failed.' }

    $bin = Join-Path $artifacts 'bin'
    $wpfConfigs = @(Get-ChildItem -LiteralPath (Join-Path $bin 'Carthago') -Recurse -File -Filter 'Carthago.runtimeconfig.json')
    $cliConfigs = @(Get-ChildItem -LiteralPath (Join-Path $bin 'Carthago.Cli') -Recurse -File -Filter 'Carthago.Cli.runtimeconfig.json')
    if ($wpfConfigs.Count -ne 1 -or $cliConfigs.Count -ne 1) {
        throw 'Expected exactly one runtime configuration in each isolated host output.'
    }
    $wpfConfig = $wpfConfigs[0]
    $cliConfig = $cliConfigs[0]
    Copy-Item -LiteralPath $wpfConfig.FullName -Destination (Join-Path $results 'wpf-runtimeconfig.json')
    Copy-Item -LiteralPath $cliConfig.FullName -Destination (Join-Path $results 'cli-runtimeconfig.json')

    $wpfFrameworks = @(Get-DeclaredFrameworks $wpfConfig.FullName)
    $cliFrameworks = @(Get-DeclaredFrameworks $cliConfig.FullName)
    $desktop = @($wpfFrameworks | Where-Object { $_.name -eq 'Microsoft.WindowsDesktop.App' })
    if ($desktop.Count -ne 1 -or $wpfFrameworks.name -notcontains 'Microsoft.NETCore.App') {
        throw 'WPF runtime configuration is missing a required shared framework.'
    }
    if ($cliFrameworks.name -notcontains 'Microsoft.NETCore.App' -or
        $cliFrameworks.name -contains 'Microsoft.WindowsDesktop.App') {
        throw 'CLI runtime configuration must reference .NET Core without WPF.'
    }

    $dotnet = (Get-Command dotnet.exe -ErrorAction Stop).Source
    $desktopRoot = Join-Path (Split-Path -Parent $dotnet) 'shared\Microsoft.WindowsDesktop.App'
    $required = [version]$desktop[0].version
    $installed = @()
    if (Test-Path -LiteralPath $desktopRoot -PathType Container) {
        $installed = @(Get-ChildItem -LiteralPath $desktopRoot -Directory | Where-Object {
            $version = $null
            [version]::TryParse($_.Name, [ref]$version) -and
                $version.Major -eq $required.Major -and $version.Minor -eq $required.Minor -and
                $version -ge $required -and
                (Test-Path -LiteralPath (Join-Path $_.FullName 'PresentationFramework.dll') -PathType Leaf)
        })
    }
    if ($installed.Count -eq 0) {
        throw "No compatible Desktop runtime containing PresentationFramework.dll found under $desktopRoot."
    }
    $installed.FullName | Set-Content -LiteralPath (Join-Path $results 'desktop-runtime-candidates.txt') -Encoding UTF8

    $exe = Join-Path $wpfConfig.DirectoryName 'Carthago.exe'
    foreach ($file in @($exe, (Join-Path $wpfConfig.DirectoryName 'Carthago.dll'), (Join-Path $wpfConfig.DirectoryName 'Carthago.deps.json'))) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "Missing isolated WPF artifact: $file"
        }
    }
    Write-Host 'HOST FRAMEWORK PREFLIGHT PASS: isolated WPF and CLI configurations and Desktop runtime availability.'

    $after = git rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $after -ne $sha) { throw 'Source changed during verification.' }
    $dirtyAfter = git status --porcelain
    if ($LASTEXITCODE -ne 0 -or $dirtyAfter) { throw 'Worktree changed during verification.' }

    Write-Host "TARGETED PREFLIGHT PASS: $($counter.passed) tests. Source: $sha"
    Write-Host 'Manual GUI, live capture, incident linkage and clean restart are NOT yet verified.'
    if ($Launch) {
        Write-Host 'Launching labeled simulation mode; it is not live detection evidence.'
        $process = Start-Process -FilePath $exe -ArgumentList '--demo-mode' `
            -WorkingDirectory (Join-Path $root 'Carthago') `
            -RedirectStandardOutput (Join-Path $results 'wpf-stdout.txt') `
            -RedirectStandardError (Join-Path $results 'wpf-stderr.txt') -PassThru
        $null = $process.Handle
        $process.Id | Set-Content -LiteralPath (Join-Path $results 'wpf-pid.txt') -Encoding UTF8
        if ($process.WaitForExit(30000)) {
            Save-ProcessExit -Process $process -Results $results
            throw 'WPF exited before the startup observation completed.'
        }
        $process.Refresh()
        if ($process.HasExited) {
            Save-ProcessExit -Process $process -Results $results
            throw 'WPF exited during startup observation.'
        }
        if (-not $process.Responding -or $process.MainWindowHandle -eq [IntPtr]::Zero) {
            throw "WPF main window not confirmed after 30 seconds. PID $($process.Id) left running for diagnosis."
        }
        'STARTUP PASS: responsive process with main window after 30 seconds.' |
            Set-Content -LiteralPath (Join-Path $results 'wpf-startup.txt') -Encoding UTF8
        Write-Host 'WPF STARTUP PASS. Inspect the GUI, then close it normally to record the exit code.'
        Save-ProcessExit -Process $process -Results $results
        Write-Host 'WPF PROCESS EXIT PASS. Manual functionality and restart are still unverified.'
    }
}
finally {
    Pop-Location
}
