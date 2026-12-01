# SPDX-License-Identifier: MIT
# Windows PowerShell 5.1. No test authority or field qualification is inferred.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][string]$BaselineRun,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$BaselineManifestSHA256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedSource,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedDocumentationHead
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$baselineSource = 'aa075946e27c164f3a869638061e43549311ab96'
function Git-Checked {
    param([string]$Directory,[string[]]$Arguments)
    $out = @(& git -C $Directory @Arguments)
    if ($LASTEXITCODE -ne 0) { throw "Git failed: $($Arguments -join ' ')" }
    $out
}
function Get-Sha([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
}
function Get-EvidenceFiles([string]$Directory) {
    foreach ($item in Get-ChildItem -LiteralPath $Directory -Force -ErrorAction Stop) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Evidence reparse point: $($item.FullName)" }
        if ($item.PSIsContainer) { Get-EvidenceFiles $item.FullName }
        else { $item }
    }
}
function Verify-Manifest([string]$Directory,[string]$ManifestPath) {
    $entries = @(Import-Csv -LiteralPath $ManifestPath)
    $files = @(Get-EvidenceFiles $Directory | Where-Object { $_.FullName -cne $ManifestPath })
    $lookup = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($file in $files) { $lookup.Add($file.FullName.Substring($Directory.Length+1),$file) }
    if ($entries.Count -ne $lookup.Count) { throw 'Manifest cardinality mismatch.' }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $entries) {
        $key = [string]$entry.RelativePath
        if (-not $lookup.ContainsKey($key) -or -not $seen.Add($key)) { throw "Unexpected manifest entry: $key" }
        $file = $lookup[$key]
        if ((Get-Sha $file.FullName) -cne $entry.SHA256 -or $file.Length -ne [long]$entry.Bytes) {
            throw "Integrity mismatch: $key"
        }
    }
    $entries.Count
}
function Read-Trx([string]$Path) {
    [xml]$xml = Get-Content -LiteralPath $Path -Raw
    $c = @($xml.SelectNodes("//*[local-name()='ResultSummary']/*[local-name()='Counters']"))
    if ($c.Count -ne 1) { throw "Missing or ambiguous counters: $Path" }
    $classes = @{}
    foreach ($definition in $xml.SelectNodes("//*[local-name()='TestDefinitions']/*[local-name()='UnitTest']")) {
        $method = $definition.SelectSingleNode("*[local-name()='TestMethod']")
        if ($null -eq $method) { throw "Missing method: $Path" }
        $class = ($method.GetAttribute('className') -split ',',2)[0].Trim()
        $id = $definition.GetAttribute('id')
        if (-not $id -or -not $class -or ($classes.ContainsKey($id) -and $classes[$id] -cne $class)) { throw "Ambiguous definition: $Path" }
        $classes[$id]=$class
    }
    $ids = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $passedResults=0
    foreach ($result in $xml.SelectNodes("//*[local-name()='Results']/*[local-name()='UnitTestResult']")) {
        $id=$result.GetAttribute('testId'); $name=$result.GetAttribute('testName')
        if (-not $classes.ContainsKey($id) -or -not $name) { throw "Unresolved test identity: $Path" }
        $class=$classes[$id]; $key='{0}::{1}' -f $class,$name
        if ($ids.ContainsKey($key)) { throw "Duplicate test identity: $key" }
        $ids.Add($key,$class)
        if ($result.GetAttribute('outcome') -ceq 'Passed') { $passedResults++ }
    }
    $counter=$c[0]
    [PSCustomObject]@{Total=[int]$counter.GetAttribute('total');Executed=[int]$counter.GetAttribute('executed');
        Passed=[int]$counter.GetAttribute('passed');Failed=[int]$counter.GetAttribute('failed');
        Skipped=[int]$counter.GetAttribute('notExecuted');PassedResults=$passedResults;Identities=$ids;SHA256=(Get-Sha $Path)}
}
function Assert-GreenTrx($Trx,[int]$Expected) {
    if ($Trx.Total -ne $Expected -or $Trx.Executed -ne $Expected -or $Trx.Passed -ne $Expected -or
        $Trx.Failed -ne 0 -or $Trx.Skipped -ne 0 -or $Trx.Identities.Count -ne $Expected -or
        $Trx.PassedResults -ne $Expected) { throw "TRX did not satisfy expected green population: $Expected" }
}
function Compare-Identities($Before,$After,[string]$Directory,[int]$ExpectedNew,[string]$AllowedClass='') {
    $missing=@($Before.Keys | Where-Object { -not $After.ContainsKey($_) } | Sort-Object)
    $new=@($After.Keys | Where-Object { -not $Before.ContainsKey($_) } | Sort-Object)
    Set-Content -LiteralPath (Join-Path $Directory 'missing-tests.txt') -Value ($missing -join [Environment]::NewLine) -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $Directory 'new-tests.txt') -Value ($new -join [Environment]::NewLine) -Encoding UTF8
    $unexpected=@($new | Where-Object { $AllowedClass -and $After[$_] -cne $AllowedClass })
    [PSCustomObject]@{Missing=$missing.Count;New=$new.Count;UnexpectedNew=$unexpected.Count;
        Status=$(if ($missing.Count -eq 0 -and $new.Count -eq $ExpectedNew -and $unexpected.Count -eq 0) {'PASS'} else {'FAIL'})}
}
function Invoke-DotnetStep([string]$Directory,[string]$Name,[string[]]$Arguments) {
    $quoted=@($Arguments | ForEach-Object { '"' + $_ + '"' })
    Set-Content -LiteralPath "$Directory\$Name-command.txt" -Value ($dotnet+' '+($quoted -join ' ')) -Encoding UTF8
    Write-Host "=== $Name : $Directory ===" -ForegroundColor Cyan
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $start=@{FilePath=$dotnet;ArgumentList=$quoted;WorkingDirectory=$workspace;RedirectStandardOutput="$Directory\$Name-stdout.log";
        RedirectStandardError="$Directory\$Name-stderr.log";NoNewWindow=$true;PassThru=$true}
    $process=Start-Process @start
    try {
        $null=$process.Handle
        $process.WaitForExit()
        $code=$process.ExitCode
        if ($null -eq $code) { throw "Missing exit code: $Name" }
    } finally { $process.Dispose();$timer.Stop() }
    Set-Content -LiteralPath "$Directory\$Name-exit-code.txt" -Value $code -Encoding UTF8
    Get-Content -LiteralPath "$Directory\$Name-stdout.log" | Out-Host
    Get-Content -LiteralPath "$Directory\$Name-stderr.log" | Out-Host
    [PSCustomObject]@{ExitCode=$code;DurationSeconds=[math]::Round($timer.Elapsed.TotalSeconds,3)}
}
function Invoke-Suite {
    param([string]$Name,[string]$Project,[int]$Expected,[string[]]$Extra=@(),[string]$Filter='')
    $directory=Join-Path $results $Name
    New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null
    $summary=[PSCustomObject]@{Suite=$Name;Expected=$Expected;Total=$null;Passed=$null;Failed=$null;Skipped=$null;
        BuildExitCode=$null;TestExitCode=$null;BuildSeconds=$null;TestSeconds=$null;TrxSHA256=$null;Status='FAIL';Reason='Not executed'}
    $trx=$null
    try {
        $build=Invoke-DotnetStep $directory 'build' (@('build',$Project,'-c','Release','--no-incremental','-warnaserror')+$Extra)
        $summary.BuildExitCode=$build.ExitCode;$summary.BuildSeconds=$build.DurationSeconds
        if ($build.ExitCode -ne 0) { throw 'Clean warning-as-error build failed; tests blocked to avoid stale binaries.' }
        $testArgs=@('test',$Project,'-c','Release','--no-build','--no-restore','--logger','trx;LogFileName=regression.trx','--results-directory',$directory)+$Extra
        if ($Filter) { $testArgs+=@('--filter',$Filter) }
        $test=Invoke-DotnetStep $directory 'test' $testArgs
        $summary.TestExitCode=$test.ExitCode;$summary.TestSeconds=$test.DurationSeconds
        $trx=Read-Trx (Join-Path $directory 'regression.trx')
        $summary.Total=$trx.Total;$summary.Passed=$trx.Passed;$summary.Failed=$trx.Failed;$summary.Skipped=$trx.Skipped;$summary.TrxSHA256=$trx.SHA256
        if ($test.ExitCode -ne 0) { throw 'Test process failed.' }
        Assert-GreenTrx $trx $Expected
        $summary.Status='PASS';$summary.Reason='Clean warning-as-error build and complete test result'
    } catch { $summary.Reason=$_.Exception.Message;Write-Host $summary.Reason -ForegroundColor Red }
    $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath "$directory\summary.json" -Encoding UTF8
    $summary | Format-List | Out-Host
    [PSCustomObject]@{Summary=$summary;Trx=$trx;Directory=$directory}
}

if (-not (Test-Path -LiteralPath $EvidenceRoot -PathType Container)) { throw 'External evidence root unavailable.' }
$EvidenceRoot=(Get-Item -LiteralPath $EvidenceRoot).FullName.TrimEnd([char[]]@('\','/'))
if ((Get-Item -LiteralPath $EvidenceRoot).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Use the physical evidence directory.' }
if ([IO.Path]::GetPathRoot($EvidenceRoot) -ieq [IO.Path]::GetPathRoot($root)) { throw 'Evidence must be on a separate volume.' }
if ([IO.Path]::IsPathRooted($BaselineRun) -or $BaselineRun -ne [IO.Path]::GetFileName($BaselineRun) -or $BaselineRun -in @('.','..')) { throw 'Invalid baseline run name.' }
$baseline=Join-Path $EvidenceRoot $BaselineRun
if (-not (Test-Path -LiteralPath $baseline -PathType Container)) { throw 'Baseline evidence unavailable.' }
$baselineManifest=Join-Path $baseline 'integrity.csv'
if ((Get-Sha $baselineManifest) -cne $BaselineManifestSHA256.ToUpperInvariant()) { throw 'Baseline manifest digest mismatch.' }
$verifiedBaseline=Verify-Manifest $baseline $baselineManifest
if ((Get-Content -LiteralPath "$baseline\source-sha.txt" -Raw).Trim() -cne $baselineSource) { throw 'Baseline source identity mismatch.' }
$oldWin=Read-Trx "$baseline\Windows\regression.trx"
$oldCli=Read-Trx "$baseline\CLI\regression.trx"
Assert-GreenTrx $oldWin 14824
Assert-GreenTrx $oldCli 667

if (Get-Process -Name Carthago,testhost -ErrorAction SilentlyContinue) { throw 'Close Carthago and active test hosts.' }
if ((Git-Checked $root @('branch','--show-current')) -cne 'feature/carthago-reliability-hardening') { throw 'Unexpected branch.' }
if ((Git-Checked $root @('rev-parse','HEAD')) -cne $ExpectedDocumentationHead) { throw 'Synchronize to the expected documentation HEAD first.' }
if (Git-Checked $root @('status','--porcelain')) { throw 'Development checkout is not clean.' }
Git-Checked $root @('merge-base','--is-ancestor',$ExpectedSource,$ExpectedDocumentationHead) | Out-Null
$changed=@(Git-Checked $root @('diff','--name-only',$ExpectedSource,$ExpectedDocumentationHead))
if ($changed | Where-Object { $_ -notlike 'docs/*' }) { throw 'Non-documentation differences after tested source.' }
$workspace=(Get-Content -LiteralPath "$baseline\worktree-path.txt" -Raw).Trim()
if (-not (Test-Path -LiteralPath $workspace -PathType Container)) { throw 'Prior qualification worktree missing.' }
if ((Get-Item -LiteralPath $workspace).FullName -ieq (Get-Item -LiteralPath $root).FullName) { throw 'Refusing to detach development checkout.' }
if ((Git-Checked $workspace @('rev-parse','--path-format=absolute','--git-common-dir')) -ine (Git-Checked $root @('rev-parse','--path-format=absolute','--git-common-dir'))) { throw 'Worktree belongs to another repository.' }
$previous=Git-Checked $workspace @('rev-parse','HEAD')
if ($previous -cne $baselineSource -and $previous -cne $ExpectedSource) { throw 'Unexpected worktree revision.' }
if (Git-Checked $workspace @('status','--porcelain')) { throw 'Qualification worktree dirty.' }

$runId='M09.3-4-cleanup-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[Guid]::NewGuid().ToString('N').Substring(0,8)
$results=Join-Path $EvidenceRoot $runId
$artifacts=Join-Path ([IO.Path]::GetTempPath()) ('Carthago-layout-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $results -ErrorAction Stop | Out-Null
$dotnet=(Get-Command dotnet.exe -ErrorAction Stop).Source
Set-Content -LiteralPath "$results\source-sha.txt" -Value $ExpectedSource -Encoding UTF8
Set-Content -LiteralPath "$results\documentation-head.txt" -Value $ExpectedDocumentationHead -Encoding UTF8
Set-Content -LiteralPath "$results\documentation-difference.txt" -Value $changed -Encoding UTF8
Set-Content -LiteralPath "$results\worktree-path.txt" -Value $workspace -Encoding UTF8
Set-Content -LiteralPath "$results\external-artifacts-path.txt" -Value $artifacts -Encoding UTF8
Set-Content -LiteralPath "$results\baseline-manifest-sha.txt" -Value $BaselineManifestSHA256 -Encoding UTF8
Set-Content -LiteralPath "$results\baseline-verified-files.txt" -Value $verifiedBaseline -Encoding UTF8
$fixtureClasses=@(
    'ContentPackBenchmarkAndHuntTests','ContentPackDocumentationTests','ContentPackLifecycleTests',
    'Ga03ExistingRulePairedReplayTests','Ga04ExistingRulePairedReplayTests','Ga05JenkinsCrumbPairedReplayTests',
    'Ga06CanonicalReplayLabelTests','Ga07DevOpsTokenPairedReplayTests','Ga08DevOpsEnvironmentScopeTests',
    'R102PairedReplayQualityTests','R118R163AuthorityAndAzureReplayTests','R118R163EcsDigestReplayTests',
    'R118R163NvrAndImdsV6ReplayTests','R118R163PairedReplayQualityTests','R275R343R485PairedReplayTests',
    'ReplayOtParserIntegrationTests','SyntheticHoldoutContractTests','SyntheticHoldoutV2ContractTests',
    'TuningBenchmarkTests','TestRepositoryPathsTests'
)
$filter=($fixtureClasses | ForEach-Object { 'FullyQualifiedName~Carthago.Tests.'+$_ }) -join '|'
Set-Content -LiteralPath "$results\external-layout-filter.txt" -Value $filter -Encoding UTF8
$fixtureSet=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($name in $fixtureClasses) { $null=$fixtureSet.Add('Carthago.Tests.'+$name) }

$gate='FAIL'
try {
    Git-Checked $workspace @('checkout','--detach',$ExpectedSource) | Out-Null
    if ((Git-Checked $workspace @('rev-parse','HEAD')) -cne $ExpectedSource) { throw 'Source mismatch.' }
    $info=Invoke-DotnetStep $results 'dotnet-info' @('--info')
    if ($info.ExitCode -ne 0) { throw 'Environment capture failed.' }
    $windows=Invoke-Suite -Name Windows -Project 'Carthago.Tests\Carthago.Tests.csproj' -Expected 14830
    $cli=Invoke-Suite -Name CLI -Project 'Carthago.Cli.Tests\Carthago.Cli.Tests.csproj' -Expected 667
    $windowsIds=$null;$cliIds=$null;$layoutIds=$null;$layout=$null
    if ($windows.Summary.Status -eq 'PASS') {
        $windowsIds=Compare-Identities $oldWin.Identities $windows.Trx.Identities $windows.Directory 6 'Carthago.Tests.TestRepositoryPathsTests'
        $selected=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        foreach ($key in $windows.Trx.Identities.Keys) {
            if ($fixtureSet.Contains($windows.Trx.Identities[$key])) { $selected.Add($key,$windows.Trx.Identities[$key]) }
        }
        $covered=@($selected.Values | Sort-Object -Unique)
        if ($covered.Count -ne $fixtureClasses.Count) { throw 'A known affected fixture class was not present in the full run.' }
        $layout=Invoke-Suite -Name ExternalLayout -Project 'Carthago.Tests\Carthago.Tests.csproj' -Expected $selected.Count -Extra @('--artifacts-path',$artifacts) -Filter $filter
        if ($layout.Summary.Status -eq 'PASS') { $layoutIds=Compare-Identities $selected $layout.Trx.Identities $layout.Directory 0 }
    }
    if ($cli.Summary.Status -eq 'PASS') { $cliIds=Compare-Identities $oldCli.Identities $cli.Trx.Identities $cli.Directory 0 }
    $summary=[PSCustomObject]@{Source=$ExpectedSource;Baseline=$baselineSource;DocumentationHead=$ExpectedDocumentationHead;
        Windows=$windows.Summary;CLI=$cli.Summary;ExternalLayout=$(if ($null -ne $layout) {$layout.Summary} else {$null});
        WindowsIdentities=$windowsIds;CliIdentities=$cliIds;ExternalLayoutIdentities=$layoutIds}
    $summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath "$results\summary.json" -Encoding UTF8
    if ((Git-Checked $workspace @('rev-parse','HEAD')) -cne $ExpectedSource -or (Git-Checked $workspace @('status','--porcelain'))) { throw 'Qualification checkout changed.' }
    if ($windows.Summary.Status -eq 'PASS' -and $cli.Summary.Status -eq 'PASS' -and
        $null -ne $layout -and $layout.Summary.Status -eq 'PASS' -and
        $null -ne $windowsIds -and $windowsIds.Status -eq 'PASS' -and
        $null -ne $cliIds -and $cliIds.Status -eq 'PASS' -and
        $null -ne $layoutIds -and $layoutIds.Status -eq 'PASS') { $gate='PASS' }
} catch {
    Set-Content -LiteralPath "$results\qualification-error.txt" -Value $_.Exception.Message -Encoding UTF8
    Write-Host $_.Exception.Message -ForegroundColor Red
}
Set-Content -LiteralPath "$results\gate.txt" -Value $gate -Encoding UTF8
$files=@(Get-EvidenceFiles $results | Sort-Object FullName)
$manifest=@(foreach ($file in $files) {
    [PSCustomObject]@{RelativePath=$file.FullName.Substring($results.Length+1);Bytes=$file.Length;SHA256=(Get-Sha $file.FullName)}
})
$manifestPath=Join-Path $results 'integrity.csv'
if (Test-Path -LiteralPath $manifestPath) { throw 'Manifest already exists.' }
$manifest | Export-Csv -LiteralPath $manifestPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
$verified=Verify-Manifest $results $manifestPath
Write-Host "Evidence packaging: PASS; verified files: $verified" -ForegroundColor Green
Write-Host "Manifest SHA256: $(Get-Sha $manifestPath)"
Write-Host "Evidence: $results"
Write-Host "External build artifacts retained: $artifacts"
if (Test-Path -LiteralPath "$results\summary.json") { Get-Content -LiteralPath "$results\summary.json" -Raw | Out-Host }
if ($gate -ne 'PASS') { throw 'M09.3-4 qualification FAILED or BLOCKED. Evidence preserved.' }
Write-Host 'M09.3-4 CLEANUP QUALIFICATION: PASS' -ForegroundColor Green
