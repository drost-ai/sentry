#!/usr/bin/env python3
"""Check one observed bounded-settlement trace; not a general Go refinement."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import check
from trace import tla

ROOT = Path(__file__).resolve().parents[2]
FIELDS = {'op','source','request_history','key','through','fingerprint','result','receipt_floor','floor','history','last_kind','last_key','last_fingerprint'}

def validate(d):
    if not isinstance(d,dict) or set(d) != {'format','catalog','writers','binary_sha256','steps'}:
        raise ValueError('unknown trace fields')
    if d['format']!='drost.sentry.bounded-conformance.v1' or d['catalog'] not in ('bbolt','postgresql') or type(d['writers']) is not int or d['writers'] not in (1,3):
        raise ValueError('unsupported trace identity')
    if not isinstance(d['binary_sha256'],str) or not re.fullmatch('[0-9a-f]{64}',d['binary_sha256']):
        raise ValueError('missing binary identity')
    if not isinstance(d['steps'],list) or not 10<=len(d['steps'])<=128:
        raise ValueError('trace size outside bounds')
    for x in d['steps']:
        if not isinstance(x,dict) or set(x)!=FIELDS: raise ValueError('unknown step fields')
        for k in ('key','through','receipt_floor','floor','last_key'):
            if type(x[k]) is not int or not 0<=x[k]<=4: raise ValueError('sequence outside scope')
        for k in ('request_history','history'):
            if type(x[k]) is not int or not 0<=x[k]<=1: raise ValueError('history outside scope')
        if x['op'] not in ('submit','legacy','snapshot','restore','restart') or x['source'] not in ('','owner','other'):
            raise ValueError('invalid operation/source')
        if x['result'] not in ('','accepted','duplicate','conflict','history_unavailable','refused','legacy','snapshot','restored') or x['last_kind'] not in ('none','bounded','legacy'):
            raise ValueError('invalid result/state')
        for k in ('fingerprint','last_fingerprint'):
            if not isinstance(x[k],str) or not re.fullmatch(r'(?:f[1-9][0-9]?|none)?',x[k]): raise ValueError('invalid fingerprint')
        if x['op']=='submit' and (not x['source'] or not x['fingerprint'].startswith('f') or x['key']==0 or x['through']==0):
            raise ValueError('incomplete request')
    coverage={(x['op'],x['result']) for x in d['steps']}
    required={('submit',r) for r in ('accepted','duplicate','conflict','history_unavailable','refused')}
    required|={('legacy','legacy'),('snapshot','snapshot'),('restore','restored'),('restart','')}
    if not required<=coverage: raise ValueError('missing protocol outcomes')
    return d

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--trace',type=Path,required=True);ap.add_argument('--tools',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);ap.add_argument('--negative-control',action='store_true')
    args=ap.parse_args()
    with args.trace.open('rb') as f: raw=f.read((256<<10)+1)
    if len(raw)>256<<10: ap.error('trace too large')
    original=validate(json.loads(raw));d=copy.deepcopy(original)
    if args.negative_control: next(x for x in d['steps'] if x['result']=='accepted')['floor']=4
    lock=json.loads((ROOT/'formal/tools.lock.json').read_text());expected=next(t['sha256'] for t in lock['tools'] if t['component']=='tlc')
    jar=args.tools.resolve()/'tlc-1.7.4.jar'
    if not jar.is_file() or check.sha(jar)!=expected: ap.error('pinned TLC missing or changed')
    out=args.out.resolve();out.mkdir(parents=True,exist_ok=False);model=out/'model';model.mkdir()
    shutil.copy2(ROOT/'formal/catalog/BoundedSettlement.tla',model/'BoundedSettlement.tla');shutil.copy2(ROOT/'formal/traces/BoundedConformance.tla',model/'BoundedConformance.tla')
    (out/'observed-trace.json').write_bytes(raw);(out/'checked-trace.json').write_text(json.dumps(d,indent=2)+'\n')
    (model/'BoundedTraceData.tla').write_text('---- MODULE BoundedTraceData ----\nEXTENDS Naturals, Sequences\nTrace == '+tla(d['steps'])+'\n====\n')
    fps=sorted({x['fingerprint'] for x in d['steps'] if x['fingerprint'].startswith('f')})
    (model/'BoundedConformance.cfg').write_text('''SPECIFICATION TraceSpec
CONSTANTS MaxSeq = 4
 MaxRestores = 1
 Fingerprints = %s
 Sources = {"owner", "other"}
 Owner = "owner"
 NoFingerprint = "none"
 Fault = "none"
INVARIANTS BoundedInvariant TraceType
CHECK_DEADLOCK TRUE
''' % tla(fps,True))
    hashes={p.name:check.sha(p) for p in model.iterdir()};log=out/'check.log'
    code=check.run(['java','-Xmx256m','-XX:+UseParallelGC','-cp',str(jar),'tlc2.TLC','-workers','1','-seed','1','-config','BoundedConformance.cfg','-metadir',str(out/'states'),'BoundedConformance.tla'],model,log,{'PATH':os.defpath,'HOME':os.environ.get('HOME',''),'TZ':'UTC'},60)
    text=log.read_text();m=re.search(r'([\d,]+) distinct states found',text);states=int(m[1].replace(',','')) if m else None
    passed=(code==11 and 'Deadlock reached.' in text) if args.negative_control else (check.verdict('model',code,text) and states==len(d['steps'])+1)
    if any(check.sha(model/n)!=h for n,h in hashes.items()): raise RuntimeError('model changed while checking')
    report={'format':'drost.sentry.bounded-trace-check.v1','pass':passed,'exit':code,'negative_control':args.negative_control,'catalog':d['catalog'],'writers':d['writers'],'observed_steps':len(d['steps']),'distinct_states':states,'models':hashes,'trace_sha256':hashlib.sha256(raw).hexdigest(),'test_binary_sha256':d['binary_sha256'],'runner_sha256':check.sha(Path(__file__)),'tlc_sha256':expected,'log_sha256':check.sha(log),'claim':'this observed finite trace only; no general Go or provider proof'}
    (out/'results.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report),flush=True)
    return 0 if passed else 1
if __name__=='__main__':raise SystemExit(main())
