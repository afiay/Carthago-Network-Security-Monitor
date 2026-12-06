# SPDX-License-Identifier: MIT
# Windows PowerShell 5.1. No test authority or field qualification is inferred.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][string]$BaselineRun,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$BaselineManifestSHA256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedSource,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedDocumentationHead,
    [string]$QualificationWorkspace,
    [ValidateSet('Cleanup','NpcapDiagnostics','CoreParserAttribution','ParserObservationWindows','ParserRateDiagnostics','ParserRateEvaluation','ParserRateCorpus','ParserSharedContracts','PortableParserEngine','ParserCliEvaluation','ParserCorpusByteAdmission')][string]$Profile='Cleanup'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
# Explicit acceptance profiles; do not infer test populations from a candidate.
$baselineCli=667
$expectedCli=667
$expectedNewCli=0
$allowedNewCliClass=''
if ($Profile -eq 'Cleanup') {
    $baselineSource='aa075946e27c164f3a869638061e43549311ab96'
    $baselineWindows=14824
    $expectedWindows=14830
    $expectedNewWindows=6
    $allowedNewClass='Carthago.Tests.TestRepositoryPathsTests'
    $reviewedPredecessors=@($baselineSource,'9754073123e5bd6c8ada7af8bca02effc305c533',$ExpectedSource)
    $requireExternalLayout=$true
    $runPrefix='M09.3-4-cleanup'
} elseif ($Profile -eq 'NpcapDiagnostics') {
    $baselineSource='c1da921cd38b9f4b1b913c7103f6db94fda67c12'
    $baselineWindows=14830
    $expectedWindows=14842
    $expectedNewWindows=12
    $allowedNewClass='Carthago.Tests.NpcapParserDiagnosticsTests'
    $reviewedPredecessors=@($baselineSource,$ExpectedSource)
    $requireExternalLayout=$false
    $runPrefix='M10.1-npcap-diagnostics'
} elseif ($Profile -eq 'CoreParserAttribution') {
    $baselineSource='74f318ee890257b47971a9643ccfd2376fa31c81'
    $baselineWindows=14842
    $expectedWindows=14867
    $expectedNewWindows=25
    $allowedNewClass='Carthago.Tests.PortableFrameOutcomeTests'
    $reviewedPredecessors=@($baselineSource,$ExpectedSource)
    $requireExternalLayout=$false
    $runPrefix='M10.2-core-parser-attribution'
} elseif ($Profile -eq 'ParserObservationWindows') {
    $baselineSource='8e42400d0668855afd39cd83a6814d4667ad1c9a'
    $baselineWindows=14867
    $expectedWindows=14887
    $expectedNewWindows=20
    $allowedNewClass='Carthago.Tests.ParserObservationWindowsTests'
    $reviewedPredecessors=@($baselineSource,$ExpectedSource)
    $requireExternalLayout=$false
    $runPrefix='M10.3-parser-observation-windows'
} elseif ($Profile -eq 'ParserRateDiagnostics') {
    $baselineSource='ebd7825d5ffcd829a8ba8c792b90b4c071daf88f'
    $baselineWindows=14887
    $expectedWindows=14918
    $expectedNewWindows=31
    $allowedNewClass='Carthago.Tests.ParserRateDiagnosticsTests'
    $reviewedPredecessors=@($baselineSource,$ExpectedSource)
    $requireExternalLayout=$false
    $runPrefix='M10.4-parser-rate-diagnostics'
} elseif ($Profile -eq 'ParserRateEvaluation') {
    $baselineSource='de2b985c0d4d11074e2bcf5724eb559466621693'
    $baselineWindows=14918
    $expectedWindows=14936
    $expectedNewWindows=18
    $allowedNewClass='Carthago.Tests.ParserRateEvaluationTests'
    $reviewedPredecessors=@($baselineSource,$ExpectedSource)
    $requireExternalLayout=$false
    $runPrefix='M10.4b-parser-rate-evaluation'
} elseif ($Profile -eq 'ParserCorpusByteAdmission') {
    # C1.2 frozen test inventory; retain every M10.4d.3 case.
    $baselineSource='bae295b5ae3ccce4fbc4001cd2148c83eb72bed2'
    $baselineWindows=14958
    $expectedWindows=14958
    $expectedNewWindows=0
    $allowedNewClass=''
    $baselineCli=680
    $expectedCli=698
    $expectedNewCli=18
    $allowedNewCliClass='Carthago.Cli.Tests.ParserCorpusByteAdmissionTests'
    $reviewedPredecessors=@($baselineSource,$ExpectedSource)
    $requireExternalLayout=$false
    $runPrefix='M10.4d.4-C2-byte-admission-regression'
} elseif ($Profile -eq 'ParserCliEvaluation') {
    # Preserve the accepted M10.4d.2 identities; admit only CLI evaluation tests.
    $baselineSource='a9a582f27772d2539380f005c7f131955d79ed3d'
    $baselineWindows=14958
    $expectedWindows=14958
    $expectedNewWindows=0
    $allowedNewClass=''
    $baselineCli=670
    $expectedCli=680
    $expectedNewCli=10
    $allowedNewCliClass='Carthago.Cli.Tests.ParserEvaluateCommandTests'
    $reviewedPredecessors=@($baselineSource,$ExpectedSource)
    $requireExternalLayout=$false
    $runPrefix='M10.4d.3-parser-cli-regression'
} elseif ($Profile -eq 'PortableParserEngine') {
    # Preserve the accepted M10.4d.1 population; admit only architecture tests.
    $baselineSource='2b5231ebd85f147bdac700286c7f964f40a1a22a'
    $baselineWindows=14958
    $expectedWindows=14958
    $expectedNewWindows=0
    $allowedNewClass=''
    $expectedCli=670
    $expectedNewCli=3
    $allowedNewCliClass='Carthago.Cli.Tests.PortableParserDiagnosticArchitectureTests'
    $reviewedPredecessors=@($baselineSource,$ExpectedSource)
    $requireExternalLayout=$false
    $runPrefix='M10.4d.2-portable-engine-regression'
} elseif ($Profile -eq 'ParserSharedContracts') {
    # Behavior-preserving shared-contract extraction.
    # Preserve the complete accepted M10.4c test inventory.
    $baselineSource='6d5f346444e9f69726e817925ced75ca68a1080a'
    $baselineWindows=14958
    $expectedWindows=14958
    $expectedNewWindows=0
    $allowedNewClass=''
    $reviewedPredecessors=@($baselineSource,$ExpectedSource)
    $requireExternalLayout=$false
    $runPrefix='M10.4d.1-shared-contract-regression'
} else {
    # M10.4b remains unqualified; qualify both additions against M10.4.
    $baselineSource='de2b985c0d4d11074e2bcf5724eb559466621693'
    $baselineWindows=14918
    $expectedWindows=14958
    $expectedNewWindows=40
    $allowedNewClass='Carthago.Tests.ParserRateEvaluationTests'
    $reviewedPredecessors=@($baselineSource,'53e50a171245b765c32daa8408d5ee433ead1794',$ExpectedSource)
    $requireExternalLayout=$false
    $runPrefix='M10.4c-parser-rate-corpus'
}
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
function Read-TrxDocument([xml]$Xml,[string]$Label,[string]$SHA256='') {
    $c = @($Xml.SelectNodes("//*[local-name()='ResultSummary']/*[local-name()='Counters']"))
    if ($c.Count -ne 1) { throw "Missing or ambiguous counters: $Label" }
    $definitions = @{}
    foreach ($definition in $Xml.SelectNodes("//*[local-name()='TestDefinitions']/*[local-name()='UnitTest']")) {
        $method = $definition.SelectSingleNode("*[local-name()='TestMethod']")
        if ($null -eq $method) { throw "Missing method: $Label" }
        $class = ($method.GetAttribute('className') -split ',',2)[0].Trim()
        $methodName = $method.GetAttribute('name')
        $id = $definition.GetAttribute('id').ToLowerInvariant()
        $guid = [Guid]::Empty
        if (-not [Guid]::TryParse($id,[ref]$guid) -or $guid -eq [Guid]::Empty -or -not $class -or -not $methodName) {
            throw "Invalid test definition: $Label"
        }
        $id = $guid.ToString('D')
        if ($definitions.ContainsKey($id) -and
            ($definitions[$id].Class -cne $class -or $definitions[$id].Method -cne $methodName)) {
            throw "Conflicting definitions for test ID: $id"
        }
        $definitions[$id] = [PSCustomObject]@{Class=$class;Method=$methodName}
    }
    # Case IDs distinguish pre-enumerated theory rows even when their displayed
    # arguments are truncated. Some adapters emit multiple results for one case;
    # retain multiplicity rather than discarding rows or comparing execution GUIDs
    # across runs (execution GUIDs identify only an individual execution).
    $ids = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $groups = [Collections.Generic.Dictionary[string,int]]::new([StringComparer]::Ordinal)
    $displayGroups = [Collections.Generic.Dictionary[string,int]]::new([StringComparer]::Ordinal)
    $executions = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $passedResults=0
    foreach ($result in $Xml.SelectNodes("//*[local-name()='Results']/*[local-name()='UnitTestResult']")) {
        $id=[Guid]::Empty; $execution=[Guid]::Empty
        $name=$result.GetAttribute('testName')
        if (-not [Guid]::TryParse($result.GetAttribute('testId'),[ref]$id) -or $id -eq [Guid]::Empty -or
            -not [Guid]::TryParse($result.GetAttribute('executionId'),[ref]$execution) -or $execution -eq [Guid]::Empty -or -not $name) {
            throw "Invalid result identity: $Label"
        }
        if (-not $executions.Add($execution.ToString('D'))) { throw "Duplicate execution ID: $execution" }
        $idKey=$id.ToString('D')
        if (-not $definitions.ContainsKey($idKey)) { throw "Unresolved test ID: $idKey" }
        $definition=$definitions[$idKey]
        # Length-prefixed fields avoid delimiter ambiguity in parameter strings.
        $displayKey='{0}:{1}{2}:{3}{4}:{5}' -f $definition.Class.Length,$definition.Class,$definition.Method.Length,$definition.Method,$name.Length,$name
        $groupKey=$idKey+'::'+$displayKey
        if (-not $groups.ContainsKey($groupKey)) { $groups.Add($groupKey,0) }
        $groups[$groupKey]++
        if (-not $displayGroups.ContainsKey($displayKey)) { $displayGroups.Add($displayKey,0) }
        $displayGroups[$displayKey]++
        # The ordinal is only a multiplicity slot, never a claim about a
        # specific indistinguishable row. Sorting/reordering results is harmless.
        $key='{0}::occurrence={1}' -f $groupKey,$groups[$groupKey]
        $ids.Add($key,$definition.Class)
        if ($result.GetAttribute('outcome') -ceq 'Passed') { $passedResults++ }
    }
    $counter=$c[0]
    $shared=@($groups.Values | Where-Object { $_ -gt 1 })
    $indistinguishable=0
    foreach ($n in $shared) { $indistinguishable += $n }
    [PSCustomObject]@{Total=[int]$counter.GetAttribute('total');Executed=[int]$counter.GetAttribute('executed');
        Passed=[int]$counter.GetAttribute('passed');Failed=[int]$counter.GetAttribute('failed');
        Skipped=[int]$counter.GetAttribute('notExecuted');PassedResults=$passedResults;Identities=$ids;SHA256=$SHA256;
        DisplayCollisionGroups=@($displayGroups.Values | Where-Object { $_ -gt 1 }).Count;
        SharedIdentityGroups=$shared.Count;IndistinguishableRows=$indistinguishable;UniqueExecutionIds=$executions.Count}
}
function Read-Trx([string]$Path) {
    [xml]$xml=Get-Content -LiteralPath $Path -Raw
    Read-TrxDocument $xml $Path (Get-Sha $Path)
}
function Test-TrxIdentityContract {
    # Two distinct case IDs share a truncated display name. A third result
    # shares the first case ID/display and is represented by multiplicity.
    [xml]$sample=@'
<TestRun><TestDefinitions>
<UnitTest id="10000000-0000-0000-0000-000000000001"><TestMethod className="Fixture.Theory" name="Check"/></UnitTest>
<UnitTest id="10000000-0000-0000-0000-000000000002"><TestMethod className="Fixture.Theory" name="Check"/></UnitTest>
</TestDefinitions><Results>
<UnitTestResult testId="10000000-0000-0000-0000-000000000001" executionId="20000000-0000-0000-0000-000000000001" testName="Check(value: truncated)" outcome="Passed"/>
<UnitTestResult testId="10000000-0000-0000-0000-000000000002" executionId="20000000-0000-0000-0000-000000000002" testName="Check(value: truncated)" outcome="Passed"/>
<UnitTestResult testId="10000000-0000-0000-0000-000000000001" executionId="20000000-0000-0000-0000-000000000003" testName="Check(value: truncated)" outcome="Passed"/>
</Results><ResultSummary><Counters total="3" executed="3" passed="3" failed="0" notExecuted="0"/></ResultSummary></TestRun>
'@
    $first=Read-TrxDocument $sample 'synthetic identity fixture'
    Assert-GreenTrx $first 3
    if ($first.DisplayCollisionGroups -ne 1 -or $first.SharedIdentityGroups -ne 1 -or $first.IndistinguishableRows -ne 2) {
        throw 'TRX identity self-test did not retain the collision/multiplicity.'
    }
    $resultsNode=$sample.SelectSingleNode('/TestRun/Results')
    $null=$resultsNode.PrependChild($resultsNode.LastChild)
    $second=Read-TrxDocument $sample 'reordered identity fixture'
    if ($second.Identities.Count -ne 3 -or @($first.Identities.Keys | Where-Object { -not $second.Identities.ContainsKey($_) }).Count -ne 0) {
        throw 'TRX identity self-test is order dependent.'
    }
    $duplicate=$resultsNode.LastChild.GetAttribute('executionId')
    $resultsNode.FirstChild.SetAttribute('executionId',$duplicate)
    $rejected=$false
    try { $null=Read-TrxDocument $sample 'duplicate execution fixture' }
    catch {
        if ($_.Exception.Message -like 'Duplicate execution ID:*') { $rejected=$true }
        else { throw }
    }
    if (-not $rejected) { throw 'TRX identity self-test accepted duplicate execution ID.' }
    Write-Host 'TRX identity self-test: PASS' -ForegroundColor Green
}
function Assert-GreenTrx($Trx,[int]$Expected) {
    if ($Trx.Total -ne $Expected -or $Trx.Executed -ne $Expected -or $Trx.Passed -ne $Expected -or
        $Trx.Failed -ne 0 -or $Trx.Skipped -ne 0 -or $Trx.Identities.Count -ne $Expected -or
        $Trx.PassedResults -ne $Expected -or $Trx.UniqueExecutionIds -ne $Expected) { throw "TRX did not satisfy expected green population: $Expected" }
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
        BuildExitCode=$null;TestExitCode=$null;BuildSeconds=$null;TestSeconds=$null;TrxSHA256=$null;DisplayCollisionGroups=$null;SharedIdentityGroups=$null;IndistinguishableRows=$null;Status='FAIL';Reason='Not executed'}
    $trx=$null
    try {
        # Reject malformed project XML before invoking MSBuild.
        [xml]$projectXml=Get-Content -LiteralPath (Join-Path $workspace $Project) -Raw
        if ($projectXml.DocumentElement.LocalName -cne 'Project') { throw 'Invalid MSBuild project document.' }
        $build=Invoke-DotnetStep $directory 'build' (@('build',$Project,'-c','Release','--no-incremental','-warnaserror')+$Extra)
        $summary.BuildExitCode=$build.ExitCode;$summary.BuildSeconds=$build.DurationSeconds
        if ($build.ExitCode -ne 0) { throw 'Clean warning-as-error build failed; tests blocked to avoid stale binaries.' }
        $testArgs=@('test',$Project,'-c','Release','--no-build','--no-restore','--logger','trx;LogFileName=regression.trx','--results-directory',$directory)+$Extra
        if ($Filter) { $testArgs+=@('--filter',$Filter) }
        $test=Invoke-DotnetStep $directory 'test' $testArgs
        $summary.TestExitCode=$test.ExitCode;$summary.TestSeconds=$test.DurationSeconds
        $trx=Read-Trx (Join-Path $directory 'regression.trx')
        $summary.Total=$trx.Total;$summary.Passed=$trx.Passed;$summary.Failed=$trx.Failed;$summary.Skipped=$trx.Skipped;$summary.TrxSHA256=$trx.SHA256
        $summary.DisplayCollisionGroups=$trx.DisplayCollisionGroups;$summary.SharedIdentityGroups=$trx.SharedIdentityGroups;$summary.IndistinguishableRows=$trx.IndistinguishableRows
        if ($test.ExitCode -ne 0) { throw 'Test process failed.' }
        Assert-GreenTrx $trx $Expected
        $summary.Status='PASS';$summary.Reason='Clean warning-as-error build and complete test result'
    } catch { $summary.Reason=$_.Exception.Message;Write-Host $summary.Reason -ForegroundColor Red }
    $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath "$directory\summary.json" -Encoding UTF8
    $summary | Format-List | Out-Host
    [PSCustomObject]@{Summary=$summary;Trx=$trx;Directory=$directory}
}

Test-TrxIdentityContract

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
Assert-GreenTrx $oldWin $baselineWindows
Assert-GreenTrx $oldCli $baselineCli
Write-Host "Baseline Windows: $($oldWin.Total), display collisions: $($oldWin.DisplayCollisionGroups), indistinguishable rows: $($oldWin.IndistinguishableRows)"
Write-Host "Baseline CLI: $($oldCli.Total), display collisions: $($oldCli.DisplayCollisionGroups), indistinguishable rows: $($oldCli.IndistinguishableRows)"

if (Get-Process -Name Carthago,testhost -ErrorAction SilentlyContinue) { throw 'Close Carthago and active test hosts.' }
if ((Git-Checked $root @('branch','--show-current')) -cne 'feature/carthago-reliability-hardening') { throw 'Unexpected branch.' }
if ((Git-Checked $root @('rev-parse','HEAD')) -cne $ExpectedDocumentationHead) { throw 'Synchronize to the expected documentation HEAD first.' }
if (Git-Checked $root @('status','--porcelain')) { throw 'Development checkout is not clean.' }
Git-Checked $root @('merge-base','--is-ancestor',$baselineSource,$ExpectedSource) | Out-Null
Git-Checked $root @('merge-base','--is-ancestor',$ExpectedSource,$ExpectedDocumentationHead) | Out-Null
$changed=@(Git-Checked $root @('diff','--name-only',$ExpectedSource,$ExpectedDocumentationHead))
if ($changed | Where-Object { $_ -notlike 'docs/*' }) { throw 'Non-documentation differences after tested source.' }
$historicalWorkspace=(Get-Content -LiteralPath "$baseline\worktree-path.txt" -Raw).Trim()
$workspace=$historicalWorkspace
if (-not [string]::IsNullOrWhiteSpace($QualificationWorkspace)) {
    $workspace=(Resolve-Path -LiteralPath $QualificationWorkspace -ErrorAction Stop).ProviderPath
    if ([IO.Path]::GetPathRoot($workspace) -ine 'G:\') { throw 'Explicit qualification workspace must reside on G:.' }
}
if (-not (Test-Path -LiteralPath $workspace -PathType Container)) { throw 'Prior qualification worktree missing.' }
if ((Get-Item -LiteralPath $workspace).FullName -ieq (Get-Item -LiteralPath $root).FullName) { throw 'Refusing to detach development checkout.' }
if ((Git-Checked $workspace @('rev-parse','--path-format=absolute','--git-common-dir')) -ine (Git-Checked $root @('rev-parse','--path-format=absolute','--git-common-dir'))) { throw 'Worktree belongs to another repository.' }
$previous=Git-Checked $workspace @('rev-parse','HEAD')
if ($previous -cnotin $reviewedPredecessors) { throw 'Unexpected worktree revision.' }
Git-Checked $workspace @('merge-base','--is-ancestor',$previous,$ExpectedSource) | Out-Null
$workspaceBranch = Git-Checked $workspace @('rev-parse','--abbrev-ref','HEAD')
if ($workspaceBranch -cne 'HEAD') { throw 'Qualification worktree must be detached.' }
if (Git-Checked $workspace @('status','--porcelain')) { throw 'Qualification worktree dirty.' }

$runId=$runPrefix+'-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[Guid]::NewGuid().ToString('N').Substring(0,8)
$results=Join-Path $EvidenceRoot $runId
$artifacts=Join-Path ([IO.Path]::GetTempPath()) ('Carthago-layout-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $results -ErrorAction Stop | Out-Null
$dotnet=(Get-Command dotnet.exe -ErrorAction Stop).Source
Set-Content -LiteralPath "$results\source-sha.txt" -Value $ExpectedSource -Encoding UTF8
Set-Content -LiteralPath "$results\documentation-head.txt" -Value $ExpectedDocumentationHead -Encoding UTF8
Set-Content -LiteralPath "$results\documentation-difference.txt" -Value $changed -Encoding UTF8
Set-Content -LiteralPath "$results\worktree-path.txt" -Value $workspace -Encoding UTF8
Set-Content -LiteralPath "$results\qualification-profile.txt" -Value $Profile -Encoding UTF8
if ($requireExternalLayout) {
    Set-Content -LiteralPath "$results\external-artifacts-path.txt" -Value $artifacts -Encoding UTF8
}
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
if ($requireExternalLayout) {
    Set-Content -LiteralPath "$results\external-layout-filter.txt" -Value $filter -Encoding UTF8
}
$fixtureSet=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($name in $fixtureClasses) { $null=$fixtureSet.Add('Carthago.Tests.'+$name) }

$gate='FAIL'
try {
    Git-Checked $workspace @('checkout','--detach',$ExpectedSource) | Out-Null
    if ((Git-Checked $workspace @('rev-parse','HEAD')) -cne $ExpectedSource) { throw 'Source mismatch.' }
    $info=Invoke-DotnetStep $results 'dotnet-info' @('--info')
    if ($info.ExitCode -ne 0) { throw 'Environment capture failed.' }
    $windows=Invoke-Suite -Name Windows -Project 'Carthago.Tests\Carthago.Tests.csproj' -Expected $expectedWindows
    $cli=Invoke-Suite -Name CLI -Project 'Carthago.Cli.Tests\Carthago.Cli.Tests.csproj' -Expected $expectedCli
    $windowsIds=$null;$cliIds=$null;$layoutIds=$null;$layout=$null
    if ($windows.Summary.Status -eq 'PASS') {
        $windowsIds=Compare-Identities $oldWin.Identities $windows.Trx.Identities $windows.Directory $expectedNewWindows $allowedNewClass
    }
    if ($requireExternalLayout -and $windows.Summary.Status -eq 'PASS') {
        $selected=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        foreach ($key in $windows.Trx.Identities.Keys) {
            if ($fixtureSet.Contains($windows.Trx.Identities[$key])) { $selected.Add($key,$windows.Trx.Identities[$key]) }
        }
        $covered=@($selected.Values | Sort-Object -Unique)
        if ($covered.Count -ne $fixtureClasses.Count) { throw 'A known affected fixture class was not present in the full run.' }
        $layout=Invoke-Suite -Name ExternalLayout -Project 'Carthago.Tests\Carthago.Tests.csproj' -Expected $selected.Count -Extra @('--artifacts-path',$artifacts) -Filter $filter
        if ($layout.Summary.Status -eq 'PASS') { $layoutIds=Compare-Identities $selected $layout.Trx.Identities $layout.Directory 0 }
    }
    if ($cli.Summary.Status -eq 'PASS') { $cliIds=Compare-Identities $oldCli.Identities $cli.Trx.Identities $cli.Directory $expectedNewCli $allowedNewCliClass }
    $summary=[PSCustomObject]@{Source=$ExpectedSource;Baseline=$baselineSource;DocumentationHead=$ExpectedDocumentationHead;Profile=$Profile;ExternalLayoutRequired=$requireExternalLayout;
        Windows=$windows.Summary;CLI=$cli.Summary;ExternalLayout=$(if ($null -ne $layout) {$layout.Summary} else {$null});
        WindowsIdentities=$windowsIds;CliIdentities=$cliIds;ExternalLayoutIdentities=$layoutIds;
        BaselineIdentityDiagnostics=@{WindowsDisplayCollisionGroups=$oldWin.DisplayCollisionGroups;WindowsIndistinguishableRows=$oldWin.IndistinguishableRows;CliDisplayCollisionGroups=$oldCli.DisplayCollisionGroups;CliIndistinguishableRows=$oldCli.IndistinguishableRows};
        IdentityScope='TRX case ID, class, method, display and multiplicity; indistinguishable rows are not individually attested'}
    $summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath "$results\summary.json" -Encoding UTF8
    if ((Git-Checked $workspace @('rev-parse','HEAD')) -cne $ExpectedSource -or (Git-Checked $workspace @('status','--porcelain'))) { throw 'Qualification checkout changed.' }
    $layoutAccepted=(-not $requireExternalLayout) -or
        ($null -ne $layout -and $layout.Summary.Status -eq 'PASS' -and
         $null -ne $layoutIds -and $layoutIds.Status -eq 'PASS')
    if ($windows.Summary.Status -eq 'PASS' -and $cli.Summary.Status -eq 'PASS' -and
        $layoutAccepted -and
        $null -ne $windowsIds -and $windowsIds.Status -eq 'PASS' -and
        $null -ne $cliIds -and $cliIds.Status -eq 'PASS') { $gate='PASS' }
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
if ($requireExternalLayout) { Write-Host "External build artifacts retained: $artifacts" }
if (Test-Path -LiteralPath "$results\summary.json") { Get-Content -LiteralPath "$results\summary.json" -Raw | Out-Host }
if ($gate -ne 'PASS') { throw "$runPrefix qualification FAILED or BLOCKED. Evidence preserved." }
Write-Host "$runPrefix QUALIFICATION: PASS" -ForegroundColor Green
