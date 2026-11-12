#!/usr/bin/env python3
"""Run the separately authorized, bounded same-key KMS qualification drill."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

os.umask(0o077)
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('authorization',type=Path)
parser.add_argument('work',type=Path)
parser.add_argument('--execute',action='store_true')
args=parser.parse_args()
repo=Path(__file__).resolve().parent.parent
auth_path=args.authorization.resolve();work=args.work.resolve()
data=auth_path.read_bytes();auth=json.loads(data);digest=hashlib.sha256(data).hexdigest()
watchdog=repo/'scripts/aws-qualification-key-watchdog.py'
watchdog_digest=hashlib.sha256(watchdog.read_bytes()).hexdigest()
owner=auth.get('owner_faults',{})
assert owner.get('disable_enable_primary') is True, 'missing explicit primary-key disable/enable approval'
assert owner.get('owner_arn','').startswith('arn:aws:iam::'+auth['account_id']+':'), 'owner ARN outside approved account'
assert owner.get('owned_stack','').startswith('sentry-qa-e03-'), 'not an owned Sentry provider stack'
assert owner.get('watchdog_sha256')==watchdog_digest, 'watchdog source differs from authorization'
assert auth['region']=='us-east-1' and 0<auth['spend_ceiling_usd']<=0.25, 'owner drill region/budget differs from prepared scope'
subprocess.run(['sh',str(repo/'scripts/qualify-aws-provider.sh'),str(auth_path),str(work)],cwd=repo,check=True)
if not args.execute:
    print('Owner fault scope validated. No AWS API called; execution additionally requires --execute and the exact authorization confirmation digest.')
    sys.exit(0)
assert os.environ.get('SENTRY_AWS_QUALIFICATION_CONFIRM')==digest, 'authorization confirmation mismatch'
assert not work.exists()
work.mkdir(mode=0o700);(work/'reports').mkdir(mode=0o700)
(work/'authorization.json').write_bytes(data)
env=dict(os.environ)
for key in list(env):
    if key in ['AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','AWS_SESSION_TOKEN','AWS_SECURITY_TOKEN','AWS_ROLE_ARN','AWS_WEB_IDENTITY_TOKEN_FILE','AWS_ROLE_SESSION_NAME','AWS_CONTAINER_CREDENTIALS_FULL_URI','AWS_CONTAINER_CREDENTIALS_RELATIVE_URI','AWS_CONTAINER_AUTHORIZATION_TOKEN','AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE','SENTRY_AWS_QUALIFICATION_REHEARSAL','SENTRY_AWS_QUALIFICATION_REHEARSAL_CEILING'] or key.startswith('AWS_ENDPOINT_URL'):
        env.pop(key)
env.update(AWS_PROFILE='default',AWS_REGION=auth['region'],AWS_DEFAULT_REGION=auth['region'],AWS_PAGER='',SENTRY_AWS_QUALIFICATION_AUTH=str(work/'authorization.json'),SENTRY_AWS_QUALIFICATION_RUN='run-kms-fault-'+secrets.token_hex(6),SENTRY_AWS_QUALIFICATION_REPORT=str(work/'reports'),SENTRY_AWS_QUALIFICATION_STATE_ROOT=str(work/'private-state'),SENTRY_AWS_QUALIFICATION_OWNER_CASE='kms-same-key',SENTRY_AWS_KEY_WATCHDOG_SCRIPT=str(watchdog),SENTRY_AWS_PRICE_PUT_PER_1000='.005',SENTRY_AWS_PRICE_GET_PER_1000='.0004',SENTRY_AWS_PRICE_GB_MONTH='.023',SENTRY_AWS_PRICE_KMS_PER_10000='.03')
files=['internal/awsqual/kms_fault_test.go','internal/awsqual/awsqual_test.go','internal/awsqual/meter.go','scripts/aws-qualification-key-watchdog.py','scripts/qualify-aws-kms-recovery.py','internal/keys/awskms/awskms.go','internal/archive/archive.go','internal/archive/cold.go','internal/archive/objstore/s3.go','go.mod','go.sum']
sha=lambda name:hashlib.sha256((repo/name).read_bytes()).hexdigest()
source={f:sha(f) for f in files};commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip()
(work/'source-private.json').write_text(json.dumps({'commit':commit,'files':source,'authorization_sha256':digest,'no_vps':True,'scope':'Exactly one owner-coordinated synthetic same-key drill; no other keys, policies or services'},indent=2)+'\n')
code=None;error=None
try:
    with (work/'reports/tests.log').open('x') as out:
        code=subprocess.run(['go','test','-tags','awsqual,awsfault','-count=1','-v','-run','^TestAWSKMSSameKeyRevocationAndRecovery$','-timeout','6m','./internal/awsqual'],cwd=repo,env=env,stdout=out,stderr=subprocess.STDOUT,timeout=420).returncode
except Exception as e:
    error=repr(e)
terminal={'exit':code,'error':error,'source_commit':commit,'source_stable':all(sha(f)==h for f,h in source.items()),'completed_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'watchdog_terminal_present':(work/'watchdog-terminal.json').exists(),'primary_restore_receipt_present':(work/'owner-key-restored.json').exists()}
(work/'terminal-private.json').write_text(json.dumps(terminal,indent=2)+'\n')
print(json.dumps(terminal));print((work/'reports/tests.log').read_text()[-7000:])
if code==0 and terminal['source_stable']:
    receipt=json.loads((work/'owner-key-restored.json').read_text());watch=json.loads((work/'watchdog-terminal.json').read_text());cleanup=json.loads((work/'reports/cleanup.json').read_text())
    assert receipt['key_enabled_verified'] is True and watch['status']=='PARENT_VERIFIED_KEY_RESTORED' and cleanup['remaining_versions_observer']==0
    sys.exit(0)
sys.exit(code or 1)
