"""Read-only qualification preflight; never starts Carthago, opens a capture or admits F."""
import argparse, datetime, hashlib, json, os, pathlib, shutil, subprocess, sys, zipfile, re
from pathlib import Path
BASE='0904573269d5ec9541f8f6ca3c4afbc09d8e74d6'
TREE='878567a8d8996510c330fa3b0ac1c67e577990b0'
R2='925defe677055be422c0e7d538b89ce3c7b8819c'
R2_TREE='1194bfc7cceca753c00b51b6ec3a25ef0eb78369'
NATIVE='R2-FinalNative-20261211T0056009505875Z.zip'
NATIVE_SHA='0F9BA577901271C8EB358BDAC7EC4BE98F2C274A0B07E15CF9684EF18D478017'
E='M10.4d.4-E-Preservation-20261211T144259325937Z.zip'
E_SHA='6607500A31ED447B35ED45F2ED048742860603D9434FE3866A036841B7CC6317'
RECEIPT='D1C5-R2-FinalNative-IndependentAcceptance.json'
RECEIPT_SHA='CA60097838B8D9D278DEAE703B6004E513E9DFFB692E400C6AEB7EF951CDD313'
CLI={f'Carthago.Cli{suffix}/ParserCorpus{name}{test}.cs' for suffix,test in [('', ''),('.Tests','Tests')] for name in ['AdmissionLedger','GovernanceContinuity','ReviewGovernance']}
HERE=Path(__file__).resolve().parent
FAILED='M10.4d.4-F-Readiness-20261211T155757701179Z.zip'
FAILED_SHA='2C212754C1ECDB0EA273C33914DB7E7DF6CBD7F667C57A78D005E6E08E53F691'
ORIGINAL_RUNNER_SHA='5CC0359F22BB98AA32D5B89DA31286195AB7A5877AC190CAC011CFCA17488638'

class ContractError(ValueError):
    def __init__(self, message):
        # Only fixed assertion text or a known input-pin prefix becomes portable evidence.
        self.reason_code = ('INPUT_PIN_MISMATCH' if message.startswith('input pin mismatch: ') else
                            re.sub(r'[^A-Z0-9]+','_',message.upper()).strip('_'))
        super().__init__(message)
def require(ok,message):
    if not ok: raise ContractError(message)
def sha(b): return hashlib.sha256(b).hexdigest().upper()
def read_json(b): return json.loads(b.decode('utf-8-sig'))
def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest().upper()
def write_json(p,value):
    with p.open('x',encoding='utf-8') as f: json.dump(value,f,indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
def pinned(path,expected):
    require(path.is_file() and digest(path)==expected,'input pin mismatch: '+path.name)
def raw_member_index(z):
    # Use original central-directory names, not platform-normalized lookup keys.
    raw={}; canonical=set()
    for info in z.infolist():
        name=info.orig_filename; logical=name.replace('\\','/')
        require(name and '\x00' not in name and not info.is_dir() and
                all(part not in ('','.','..') and ':' not in part for part in logical.split('/')),
                'unsafe archive member name')
        require(name not in raw and logical not in canonical,'archive member collision')
        require(info.filename.replace('\\','/')==logical,'archive member identity mismatch')
        raw[name]=info; canonical.add(logical)
    return raw

def check_failure(folder):
    pinned(folder/FAILED,FAILED_SHA); pinned(folder/'Run-F-Readiness.py',ORIGINAL_RUNNER_SHA)
    with zipfile.ZipFile(folder/FAILED) as z:
        require(set(z.namelist())=={'ReadinessReceipt.json','MANIFEST.json'} and
                len(z.namelist())==2 and z.testzip() is None,'original failure archive integrity')
        b=z.read('ReadinessReceipt.json'); manifest=read_json(z.read('MANIFEST.json'))
        require(manifest==[{'path':'ReadinessReceipt.json','bytes':len(b),'sha256':sha(b)}],
                'original failure manifest mismatch')
        r=read_json(b)
        require(r['disposition']=='F_READINESS_BLOCKED' and r['failure_type']=='ValueError' and
                r['new_product_builds']==r['new_product_tests']==r['guest_operations']==r['capture_operations']==0 and
                all(r[k] is False for k in ('operational_launch_authorized','full_nq2_accepted','provenance_verified','calibration_established','detection_authority')) and
                'host' not in r and 'source' not in r and 'historical_native' not in r,
                'original failure scope mismatch')
    return {'archive_sha256':FAILED_SHA,'receipt_sha256':sha(b),'manifest_payloads':1,
            'failure_type':'ValueError','exact_host_assertion':'UNRECORDED',
            'reproduced_compatibility_defect':'ZIP_MEMBER_SEPARATOR_NORMALIZATION'}

def check_package(folder):
    manifest=read_json((folder/'PackageManifest.json').read_bytes())
    files={p.relative_to(folder).as_posix() for p in folder.rglob('*') if p.is_file()}-{'PackageManifest.json'}
    require(len(manifest)==len(files) and {x['path'] for x in manifest}==files,'package manifest coverage')
    for x in manifest:
        p=folder/x['path']; require(p.stat().st_size==x['bytes'] and digest(p)==x['sha256'],'package payload mismatch')
    return len(manifest)

def check_native(folder):
    pinned(folder/NATIVE,NATIVE_SHA); pinned(folder/RECEIPT,RECEIPT_SHA)
    r=read_json((folder/RECEIPT).read_bytes())
    with zipfile.ZipFile(folder/NATIVE) as z:
        members=raw_member_index(z); names=set(members); require(len(names)==16 and z.testzip() is None,'native archive integrity')
        def read(name): return z.read(members[name])
        manifest=read_json(read('EvidenceManifest.json'))
        require(len(manifest)==15 and {x['path'] for x in manifest}==set(names)-{'EvidenceManifest.json'},'native manifest coverage')
        for x in manifest:
            b=read(x['path']); require(len(b)==x['bytes'] and sha(b)==x['sha256'],'native payload mismatch')
        witness=read_json(read('WitnessManifest.json'))
        require(len(witness)==11 and {'witness\\'+x['name'] for x in witness}=={n for n in names if n.startswith('witness\\')},'witness manifest coverage')
        for x in witness:
            b=read('witness\\'+x['name']); require(len(b)==x['bytes'] and sha(b)==x['sha256'],'witness payload mismatch')
        events=[json.loads(line) for line in read('stdout.jsonl').decode('utf-8-sig').splitlines()]
        require([x['seq'] for x in events]==list(range(1,12)),'native event order')
        stop=events[6]['data']; final=events[-1]['data']; execution=read_json(read('Execution.json'))
        require(execution['tree']==R2_TREE and execution['exit_code']==0 and execution['exit_observed'] and not execution['forced_termination'],'native exit binding')
        require(events[6]['phase']=='stop-observed' and stop['outcome']=='JoinedClosed' and stop['source_termination']=='Unverified' and stop['admitted']==0 and final['packets_observed']==0,'native scope mismatch')
        require(final['generation']==stop['generation']==events[1]['data']['generation'] and final['peak_working_set_bytes']==r['peak_working_set_bytes'],'native generation/measurement mismatch')
        require(r['full_nq2_accepted'] is False and r['archive_sha256']==NATIVE_SHA,'native receipt scope')
    return {'native_archive_sha256':NATIVE_SHA,'native_payloads':15,'nested_witness_payloads':11,'native_events':11,'source_termination':'Unverified','packets_observed':0,'exit_code':0,'stop_observation_ms':r['stop_observation_ms'],'peak_working_set_bytes':r['peak_working_set_bytes'],'gates':[{'id':g['id'],'status':g['status']} for g in r['gates']]}
def check_e(folder):
    pinned(folder/E,E_SHA)
    with zipfile.ZipFile(folder/E) as z:
        require(len(z.namelist())==3 and len(set(z.namelist()))==3 and z.testzip() is None,'E archive integrity')
    return {'archive_sha256':E_SHA,'members':3,'regression_inventory_retained':15888,'new_tests':0}
def check_delta(rows):
    names=set()
    for row in rows:
        status,path=row.split('\t',1)
        require(status=='A' and (path.startswith('docs/') or path in CLI),'unexpected R2-to-E delta')
        require(path not in names,'duplicate delta path'); names.add(path)
    require(CLI <= names,'missing known CLI additions')
    return {'added_cli_paths':len(CLI),'added_documentation_paths':len(names-CLI),'modified_or_removed_paths':0}
def git(repo,*args):
    r=subprocess.run(['git','-C',str(repo),*args],capture_output=True,check=True,timeout=60)
    return r.stdout.decode('utf-8','strict').strip()
def check_source(repo):
    require(git(repo,'rev-parse',BASE+'^{tree}')==TREE,'E tree mismatch')
    require(git(repo,'rev-parse',R2+'^{tree}')==R2_TREE,'R2 tree mismatch')
    git(repo,'merge-base','--is-ancestor',R2,BASE)
    d=check_delta(git(repo,'diff','--name-status','--no-renames',R2,BASE).splitlines())
    return {'baseline':BASE,'tree':TREE,'r2':R2,'r2_tree':R2_TREE,**d}
def cpath(p):
    p=Path(os.path.abspath(p)); require(p.drive.upper()=='C:','C: path required')
    for ancestor in [p,*p.parents]:
        if ancestor.exists():
            require(not (getattr(ancestor.lstat(),'st_file_attributes',0)&0x400),'reparse path refused')
    return p

def host_metadata():
    ps=r'''$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$v=Get-Volume -DriveLetter C
$d=Get-Partition -DriveLetter C | Get-Disk
if($v.FileSystem -ne 'NTFS' -or $v.HealthStatus -ne 'Healthy' -or $d.BusType -eq 'USB' -or $v.SizeRemaining -lt 2GB){throw 'C storage not admitted'}
$os=Get-CimInstance Win32_OperatingSystem
$ad=@(Get-NetAdapter -Physical -ErrorAction Stop)
$drv=@(Get-CimInstance Win32_SystemDriver | Where-Object {$_.Name -in @('npcap','npf') } | Select-Object Name,State,StartMode)
$files=@()
foreach($pair in @(@{name='npcap.sys';path='drivers\npcap.sys'},@{name='wpcap.dll';path='Npcap\wpcap.dll'},@{name='packet.dll';path='Npcap\packet.dll'})){
 $p=Join-Path ([Environment]::SystemDirectory) $pair.path
 if(Test-Path -LiteralPath $p -PathType Leaf){$f=Get-Item -LiteralPath $p;$files+=@{name=$pair.name;present=$true;bytes=$f.Length;sha256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash;version=$f.VersionInfo.FileVersion}}
 else{$files+=@{name=$pair.name;present=$false}}
}
$dotnet=Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
$sdk=@();$runtime=@()
if(Test-Path -LiteralPath $dotnet){$sdk=@(& $dotnet --list-sdks | ForEach-Object {($_ -split ' ')[0]}); if($LASTEXITCODE -ne 0){throw 'SDK inventory failed'};$runtime=@(& $dotnet --list-runtimes | ForEach-Object {($_ -split ' \[')[0]});if($LASTEXITCODE -ne 0){throw 'runtime inventory failed'}}
[ordered]@{os_build=$os.BuildNumber;architecture=$os.OSArchitecture;free_ram_bytes=([int64]$os.FreePhysicalMemory*1024);total_ram_bytes=([int64]$os.TotalVisibleMemorySize*1024);c_free_bytes=[int64]$v.SizeRemaining;c_fs=[string]$v.FileSystem;c_health=[string]$v.HealthStatus;c_bus=[string]$d.BusType;physical_adapter_count=$ad.Count;disconnected_physical_adapter_count=@($ad|Where-Object Status -eq 'Disconnected').Count;driver_services=$drv;native_files=$files;sdk_versions=$sdk;runtime_versions=$runtime}|ConvertTo-Json -Depth 6 -Compress
'''
    executable=Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
    p=subprocess.run([str(executable),'-NoProfile','-NonInteractive','-Command',ps],capture_output=True,timeout=120,check=True)
    result=read_json(p.stdout)
    expected={'npcap.sys':'FC31A31243FF0DC2427EBE6B429ADE2AED33A336CD767D6F403D2ED96738A07B','wpcap.dll':'332F81CC1671A6D12AB4D20264A00EE16D12F6883745E05C92EE4030B3896A9F','packet.dll':'6F9116D9747DD356DB97F6DFAF02FE1B9B0859EA3214856F17CED84D790658C2'}
    for x in result['native_files']: x['historical_r2_disk_pin_match']=x.get('sha256')==expected[x['name']]
    return result

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--repo');parser.add_argument('--root');parser.add_argument('--self-check',action='store_true');a=parser.parse_args()
    if a.self_check:
        print(json.dumps({'package_payloads':check_package(HERE),'original_failure':check_failure(HERE/'historical'),'native':check_native(HERE/'evidence'),'e':check_e(HERE/'evidence')},indent=2)); return 0
    require(os.name=='nt' and a.repo and a.root,'Windows physical host paths required')
    repo=cpath(a.repo); root=cpath(a.root); cpath(HERE); require(root.is_dir(),'existing C: root required')
    ident=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'); work=root/('M10.4d.4-F-Readiness-HF1-'+ident); work.mkdir()
    record={'schema':'carthago.f.readiness.hf1.v1','utc':ident,'scope':'metadata_only_physical_host','operational_launch_authorized':False,'full_nq2_accepted':False,'provenance_verified':False,'calibration_established':False,'detection_authority':False,'new_product_builds':0,'new_product_tests':0,'guest_operations':0,'capture_operations':0,'originals_and_independent_review':'NOT_ADMITTED','evaluation_consumption_integration':'OPEN'}
    status=0; stage='PACKAGE_INTEGRITY'
    try:
        record['package_payloads']=check_package(HERE)
        stage='ORIGINAL_FAILURE'
        record['original_failure']=check_failure(HERE/'historical')
        print('ORIGINAL BLOCKED ARCHIVE AND RECEIPT: PASS',flush=True)
        print('=== ORIGINAL E AND R2 EVIDENCE ===',flush=True)
        stage='NATIVE_EVIDENCE'; record['historical_native']=check_native(HERE/'evidence')
        print('NATIVE 15/15 + NESTED 11/11: PASS',flush=True)
        stage='E_EVIDENCE'; record['historical_e']=check_e(HERE/'evidence'); print('E ARCHIVE: PASS',flush=True)
        stage='SOURCE_CONTINUITY'; print('=== FROZEN SOURCE CONTINUITY ===',flush=True);record['source']=check_source(repo);print('R2 TO E: NO NATIVE SOURCE CHANGES',flush=True)
        stage='HOST_METADATA'; print('=== PHYSICAL HOST METADATA ===',flush=True);record['host']=host_metadata();print(json.dumps(record['host'],indent=2),flush=True)
        record['disposition']='F_READINESS_HF1_OBSERVED_OPERATIONAL_CAMPAIGN_BLOCKED_REVIEW_PENDING'
    except Exception as exc:
        record['disposition']='F_READINESS_HF1_BLOCKED'; record['failure_type']=type(exc).__name__; record['failure_stage']=stage; record['failure_reason']=exc.reason_code if isinstance(exc,ContractError) else 'UNEXPECTED_EXCEPTION'; status=1
        # No raw process stderr or exception paths in portable receipt.
        print('READINESS BLOCKED: '+stage+' / '+record['failure_reason']+' / '+type(exc).__name__,flush=True)
    write_json(work/'ReadinessReceipt.json',record)
    files=[work/'ReadinessReceipt.json']; manifest=[{'path':x.name,'bytes':x.stat().st_size,'sha256':digest(x)} for x in files];write_json(work/'MANIFEST.json',manifest)
    archive=root/(work.name+'.zip')
    with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
        for f in [*files,work/'MANIFEST.json']:z.write(f,f.name)
    print('DISPOSITION: '+record['disposition']); print('ARCHIVE SHA256: '+digest(archive));print('HOST ARCHIVE: '+str(archive));print('SELECT: explorer.exe /select,"'+str(archive)+'"');return status
if __name__=='__main__': raise SystemExit(main())
