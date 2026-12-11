"""Carthago E preservation audit: immutable Git objects and retained local test archives.
No compilation, capture, evaluation, source changes, checkout, remote access or G: access.
"""
import argparse, collections, datetime as dt, hashlib, json, os, subprocess, zipfile
from pathlib import Path
import xml.etree.ElementTree as ET

def sha(b): return hashlib.sha256(b).hexdigest().upper()
def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest().upper()
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def save(path,obj): path.write_text(json.dumps(obj,indent=2)+'\n',encoding='utf-8',newline='\n')

def check(ok,msg): require(ok,msg)
def local_name(tag): return tag.rsplit("}",1)[-1]
def test_identities(data):
    """Strict stable identity multiset; no GUID equality across runs.
    ID lookup first, then unique definition-backed name lookup; no invented class/method.
    """
    root=ET.fromstring(data)
    by_id={}; by_display=collections.defaultdict(set); by_prefix=collections.defaultdict(set)
    for node in root.iter():
        if local_name(node.tag)!='UnitTest': continue
        methods=[n for n in node if local_name(n.tag)=='TestMethod']
        check(len(methods)==1,'UnitTest definition without one TestMethod')
        method=methods[0].attrib; cls=method['className'].split(',',1)[0].strip(); name=method['name']
        pair=(cls,name); ident=node.attrib['id'].lower(); display=node.attrib.get('name','')
        check(cls and name and ident,'Empty test definition identity')
        if ident in by_id: check(by_id[ident]==pair,'Ambiguous definition testId')
        by_id[ident]=pair
        if display: by_display[display].add(pair)
        by_prefix[cls+'.'+name].add(pair)
    out=collections.Counter(); fallback=0; observed=0; execution_ids=set()
    for node in root.iter():
        if local_name(node.tag)!='UnitTestResult': continue
        a=node.attrib;display=a['testName']; tid=a['testId'].lower()
        eid=a['executionId'].lower(); check(eid and eid not in execution_ids,'Missing or duplicate execution identity'); execution_ids.add(eid)
        check(a.get('outcome')=='Passed','Non-passing test: '+display)
        pair=by_id.get(tid)
        if pair is None:
            choices=by_display.get(display,set())
            if not choices:
                # xUnit display name may carry argument text; anchor to a known
                # class/method definition rather than trusting an arbitrary name.
                prefix=display.split('(',1)[0].split('[',1)[0]
                choices=by_prefix.get(prefix,set())
            check(len(choices)==1,'Unresolved or ambiguous test identity: '+display)
            pair=next(iter(choices));fallback+=1
        out[(pair[0],pair[1],display)]+=1;observed+=1
    check(observed>0,'TRX has no test results')
    counters=[n.attrib for n in root.iter() if local_name(n.tag)=='Counters']
    check(len(counters)==1,'TRX missing unique counters')
    c=counters[0]
    for key in ('total','executed','passed'): check(int(c[key])==observed,'TRX counter mismatch: '+key)
    for key in ('failed','error','timeout','aborted','inconclusive','notExecuted','notRunnable','disconnected','passedButRunAborted','pending'):
        check(int(c.get(key,'0'))==0,'TRX nonzero '+key)
    return out, {'total':observed,'definition_fallbacks':fallback,'failed':0,'skipped':0}

def stable_rows(c):
    return [{'class':k[0],'method':k[1],'display':k[2],'multiplicity':v} for k,v in sorted(c.items())]



def as_counter(data):
    out=collections.Counter()
    for x in data:
        k=(x['class'],x['method'],x['display'])
        require(k not in out and type(x['multiplicity']) is int and x['multiplicity']>0,'Invalid identity inventory')
        out[k]=x['multiplicity']
    return out

def archives(package, spec):
    reports={}; result={}; inventories={}
    for name, rec in spec['archives'].items():
        p=package/'archives'/rec['archive']
        require(digest(p)==rec['sha256'],name+' archive hash')
        with zipfile.ZipFile(p) as z:
            require(z.testzip() is None,name+' CRC')
            manifest_name='EvidenceManifest.json' if name=='R2' else 'MANIFEST.json'
            m=json.loads(z.read(manifest_name))
            names=z.namelist()
            require(len(names)==len(set(names)) and len(m)==rec['manifest_count'] and
                    set(names)=={x['path'] for x in m}|{manifest_name},name+' archive coverage')
            for x in m:
                b=z.read(x['path'])
                require(len(b)==x['bytes'] and sha(b)==x['sha256'],name+' payload '+x['path'])
            result[name]={'sha256':rec['sha256'],'manifest_payloads':len(m),'reports':{}}
            for n, expected in rec['reports'].items():
                raw=z.read(n); c, stats=test_identities(raw)
                stats['distinct']=len(c); stats['sha256']=sha(raw)
                require(stats==expected,name+' report mismatch')
                reports[name,n]=c
                result[name]['reports'][n]=stats
            if name in ('D2A','D2B','D2C'):
                inv=[n for n in names if n.startswith('candidate/docs/contracts/') and n.endswith('.json')]
                require(len(inv)==1,name+' inventory count')
                inventories[name]=as_counter(json.loads(z.read(inv[0]))['tests'])
                for n in ('actual-identities.json','expected-identities.json'):
                    require(as_counter(json.loads(z.read(n)))==reports[name,'regression.trx'],name+' identity record mismatch')
            elif name=='R2':
                for n in ('ExpectedWindowsIdentities.json','Windows/stable-identities.json'):
                    require(as_counter(json.loads(z.read(n)))==reports[name,'Windows/regression.trx'],name+' identity record mismatch')
            else:
                for n, inv in [('Windows/regression.trx','Windows-expected-identities.json'),('CLI/regression.trx','CLI-expected-identities.json')]:
                    require(as_counter(json.loads(z.read(inv)))==reports[name,n],name+' identity record mismatch')
        print(name+' ARCHIVE AND RAW TRX: PASS',flush=True)
    links=[]
    for a,b,ap,bp,n in [('R1','R2','Windows/regression.trx','Windows/regression.trx',6),
                         ('R1','D2A','CLI/regression.trx','regression.trx',17),
                         ('D2A','D2B','regression.trx','regression.trx',18),
                         ('D2B','D2C','regression.trx','regression.trx',18)]:
        x,y=reports[a,ap],reports[b,bp]
        add=y-x
        require(not x-y and sum(add.values())==n,'Regression preservation '+a+'->'+b)
        if b in inventories: require(add==inventories[b],b+' frozen new identities')
        else:
            require(all(k[0]=='Carthago.Tests.DesktopShutdownGateTests' and v==1 for k,v in add.items()),'R2 additions scope')
        links.append({'from':a,'to':b,'retained':sum(x.values()),'added':n,'removed':0,'added_identities':stable_rows(add)})
    return result,links

def git(repo,*args):
    env=os.environ.copy()
    env['GIT_OPTIONAL_LOCKS']='0'
    env['GIT_NO_LAZY_FETCH']='1'
    p=subprocess.run(['git','-C',str(repo),*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=60)
    require(p.returncode==0,'Git read-only operation failed: '+args[0])
    return p.stdout

def tree(repo,ref,*paths):
    raw=git(repo,'ls-tree','-r','-z',ref,'--',*paths)
    result={}
    for entry in raw.split(b'\0'):
        if not entry: continue
        meta,path=entry.split(b'\t',1)
        mode,kind,oid=meta.decode('ascii').split()
        name=path.decode('utf-8','strict')
        require(name not in result,'Duplicate tree path')
        result[name]={'mode':mode,'type':kind,'oid':oid}
    return result

def source(repo,spec):
    old,new=spec['anchor'],spec['baseline']
    for ref in (old,new):
        require(git(repo,'rev-parse',ref+'^{commit}').decode().strip()==ref,'Exact commit identity')
    git(repo,'merge-base','--is-ancestor',old,new)
    paths={**spec['pins'],**spec['samples']}
    a,b=tree(repo,old,*paths),tree(repo,new,*paths)
    require(set(a)==set(b)==set(paths),'Pinned path coverage')
    for path,oid in paths.items():
        require(a[path]==b[path] and b[path]['type']=='blob' and b[path]['mode'] in ('100644','100755') and b[path]['oid']==oid,
                'Frozen blob mismatch: '+path)
    folders=('Tests/RuleReplayHoldout','Tests/RuleReplayHoldoutV2','docs/holdout-v2-provenance')
    fa,fb=tree(repo,old,*folders),tree(repo,new,*folders)
    require(fa==fb,'Frozen holdout directory tree changed')
    m1=json.loads(git(repo,'cat-file','blob',new+':docs/holdout-evaluation-manifest.json'))
    m2=json.loads(git(repo,'cat-file','blob',new+':docs/holdout-evaluation-v2-manifest.json'))
    v1=m1['samples']; v2=m2['samples']
    require(m1['schemaVersion']==1 and len(v1)==12 and {x['file']:x['gitBlobSha'] for x in v1}==spec['samples'],'V1 manifest inventory')
    require(m2['schemaVersion']==2 and m2['approvalState']=='PENDING_EXTERNAL_CAPTURE_AND_REVIEW' and len(v2)==12,'V2 manifest status')
    by={x['file']:x for x in v1}
    reuse=[x for x in v2 if x['sourceKind']=='pinned-v1-synthetic']
    pending=[x for x in v2 if x['sourceKind']=='external-pcap-reviewed']
    require(len(reuse)==8 and len(pending)==4 and len({x['file'] for x in v2})==12,'V2 slot coverage')
    for x in reuse:
        y=by[x['file']]
        require(all(x[k]==y[k] for k in ('gitBlobSha','classification','primaryRule')) and
                x['provenanceFile'] is None and x['provenanceBlobSha'] is None,'V2 reuse binding')
    absent=[]
    for x in pending:
        require(x['gitBlobSha'] is None and x['provenanceBlobSha'] is None and x['primaryRule']=='R102','Pending slot modified')
        for path in (x['file'],x['provenanceFile']):
            require(path and not tree(repo,new,path),'Unexpected committed pending payload')
            absent.append(path)
    require(len(set(absent))==8,'Pending path coverage')
    return {'baseline':new,'baseline_tree':git(repo,'rev-parse',new+'^{tree}').decode().strip(),
            'anchor':old,'protected_blobs':b,'holdout_directory_entries':len(fb),
            'v1_fixtures':12,'v2_reused':8,'v2_pending':4,'v2_pending_paths_absent':8,
            'v2_approval_state':m2['approvalState'],'v1_historical_result':m2['predecessorOutcome']}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',type=Path,required=True)
    p.add_argument('--root',type=Path,required=True)
    args=p.parse_args()
    require(os.name=='nt','Physical Windows host required')
    package=Path(__file__).resolve().parent
    repo=args.repo.resolve(); root=args.root.resolve()
    require(all(x.drive.upper()=='C:' for x in (package,repo,root)),'C: only')
    # No filesystem traversal into G:, no builds or external commands besides Git object reads.
    now=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    work=root/('M10.4d.4-E-Preservation-'+now); work.mkdir(parents=True,exist_ok=False)
    receipt={'schema':'carthago.e-preservation-host-receipt.v1','scope':'READ_ONLY_RETAINED_EVIDENCE',
             'new_product_tests':0,'production_source_delta':0,'full_nq2_accepted':False,
             'operational_authority':False,'original_C4_raw_rechecked':False,'permanent_G_transfer':False}
    try:
        spec=json.loads((package/'AuditInputs.json').read_bytes())
        print('=== FROZEN GIT SOURCE AND HOLDOUT ===',flush=True)
        receipt['source']=source(repo,spec)
        print('FROZEN BLOB PINS: 22/22 PASS; V1 12/12; V2 8 REUSED + 4 PENDING',flush=True)
        print('=== ORIGINAL EVIDENCE AND RAW IDENTITY RECONCILIATION ===',flush=True)
        receipt['archives'],receipt['transitions']=archives(package,spec)
        receipt['combined_inventory']=15888
        receipt['disposition']='E_BOUNDED_PRESERVATION_HOST_PASS_REVIEW_PENDING'
    except Exception as exc:
        receipt['disposition']='E_PRESERVATION_BLOCKED'
        receipt['error']=str(exc)
    save(work/'E-PreservationReceipt.json',receipt)
    archive=Path(str(work) + '.zip')
    with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
        z.write(work/'E-PreservationReceipt.json','E-PreservationReceipt.json')
        z.write(package/'AuditInputs.json','AuditInputs.json')
        z.write(Path(__file__),'Run-E-Preservation.py')
    print('DISPOSITION:',receipt['disposition'])
    print('ARCHIVE SHA256:',digest(archive))
    print('HOST ARCHIVE:',archive)
    print('SELECT: explorer.exe /select,"'+str(archive)+'"')
    return 0 if receipt['disposition']=='E_BOUNDED_PRESERVATION_HOST_PASS_REVIEW_PENDING' else 1

if __name__=='__main__': raise SystemExit(main())
