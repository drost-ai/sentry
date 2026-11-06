#!/usr/bin/env python3
"""Pinned, immutable E08 group-model checks and selected proof obligations."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
from check import sha, run, verdict, verify_package
ROOT=Path(__file__).resolve().parents[2]
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--tools',type=Path,required=True)
    ap.add_argument('--out',type=Path,required=True)
    args=ap.parse_args()
    tools=args.tools.resolve();out=args.out.resolve()
    lock=json.loads((ROOT/'formal/tools.lock.json').read_text())
    tlc=next(x for x in lock['tools'] if x['component']=='tlc')
    proof=next(x for x in lock['tools'] if x['component']=='tlaps')
    jar=tools/'tlc-1.7.4.jar'
    if not jar.is_file() or sha(jar)!=tlc['sha256']:ap.error('pinned TLC changed or absent')
    verify_package(tools,proof)
    pm=tools/'tlaps-native/tlapm'
    for name,digest in proof['verified_files'].items():
        if sha(pm/name)!=digest:ap.error('pinned proof component changed: '+name)
    out.mkdir(parents=True,exist_ok=False);snapshot=out/'model';shutil.copytree(ROOT/'formal/groups',snapshot)
    hashes={p.name:sha(p) for p in snapshot.iterdir()}
    jobs=[('Correct','model',None)]
    jobs += [('Fault_'+x,'negative','Invariant') for x in ('owner','policy','consumer','custody','settlement','exceptions','release','readers','late_join')]
    jobs += [('Witness_'+x,'witness','No'+x+'Witness') for x in ('Retirement','TwoOwners','LateCitation')]
    jobs += [('GroupRetirementProof','proof',None)]
    env={'PATH':str(pm/'lib/tlapm/backends/bin')+os.pathsep+os.defpath,'HOME':os.environ.get('HOME',''),'LANG':'C.UTF-8','TZ':'UTC'}
    report={'format':'drost.sentry.group-formal.v1','models':hashes,'tool_lock_sha256':sha(ROOT/'formal/tools.lock.json'),'claims':{'bounded_model':True,'selected_parameterized_obligations':True,'full_inductive_theorem':False,'go_sql_refinement':False,'throughput_deadline_proved':False},'cases':[]}
    passed=True
    for name,kind,inv in jobs:
        if kind=='proof':
            cmd=[str(pm/'bin/tlapm'),'--strict','--nofp','--threads','2','--prefer-stdlib','--cache-dir',str(out/(name+'-cache')),name+'.tla']
        else:
            cfg=(snapshot/(name+'.cfg')).read_text()
            if 'SPECIFICATION Spec' not in cfg or ('INVARIANT '+(inv or 'Invariant')) not in cfg:raise ValueError('missing required model check')
            cmd=['java','-Xmx1g','-XX:+UseParallelGC','-cp',str(jar),'tlc2.TLC','-workers','2','-seed','1','-config',name+'.cfg','-metadir',str(out/(name+'-states')),'GroupRetirement.tla']
        log=out/(name+'.log');start=time.monotonic();code=run(cmd,snapshot,log,env,180)
        text=log.read_text();ok=verdict(kind,code,text,inv)
        row={'case':name,'kind':kind,'exit':code,'pass':ok,'seconds':round(time.monotonic()-start,3),'log_sha256':sha(log)}
        m=re.search(r'([\d,]+) states generated, ([\d,]+) distinct states found, ([\d,]+) states left',text)
        if m:row.update(zip(('generated','distinct','queued'),(int(x.replace(',','')) for x in m.groups())))
        m=re.search(r'All (\d+) obligations proved\.',text)
        if m:row['proved_obligations']=int(m[1])
        if inv:row['expected_invariant_violation']=inv
        report['cases'].append(row);passed &= ok;report['pass']=passed and len(report['cases'])==len(jobs)
        (out/'results.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(row),flush=True)
        if any(sha(snapshot/name)!=h for name,h in hashes.items()):raise RuntimeError('model snapshot changed')
        if code==130:break
    return 0 if report['pass'] else 1
if __name__=='__main__':sys.exit(main())
