#!/usr/bin/env python3
"""Qualification-only recovery for one explicitly owned synthetic KMS key."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

os.umask(0o077)
auth_path, root, nonce = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
data = auth_path.read_bytes()
assert hashlib.sha256(data).hexdigest() == os.environ['SENTRY_AWS_QUALIFICATION_CONFIRM']
auth = json.loads(data)
approval = auth['owner_faults']
assert approval['disable_enable_primary'] is True
assert auth['region'] == 'us-east-1' and auth['kms_key_arn'].startswith('arn:aws:kms:us-east-1:' + auth['account_id'] + ':key/')
assert root.is_absolute() and root.is_dir() and not root.is_symlink() and root.stat().st_mode & 0o077 == 0
assert root == auth_path.parent
assert len(nonce) == 32 and all(c in '0123456789abcdef' for c in nonce)
env = dict(os.environ)
for key in list(env):
    if key in ['AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','AWS_SESSION_TOKEN','AWS_SECURITY_TOKEN','AWS_ROLE_ARN','AWS_WEB_IDENTITY_TOKEN_FILE','AWS_ROLE_SESSION_NAME','AWS_CONTAINER_CREDENTIALS_FULL_URI','AWS_CONTAINER_CREDENTIALS_RELATIVE_URI','AWS_CONTAINER_AUTHORIZATION_TOKEN','AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE'] or key.startswith('AWS_ENDPOINT_URL'):
        env.pop(key)
env.update(AWS_PROFILE='default',AWS_REGION=auth['region'],AWS_DEFAULT_REGION=auth['region'],AWS_MAX_ATTEMPTS='1',AWS_PAGER='')
calls = 0

def api(args):
    global calls
    calls += 1
    assert calls <= 20, 'watchdog owner API cap'
    p = subprocess.run(['aws',*args,'--region',auth['region'],'--output','json','--no-cli-pager','--cli-connect-timeout','5','--cli-read-timeout','10'],env=env,text=True,capture_output=True,timeout=20)
    if p.returncode:
        raise RuntimeError(p.stderr.strip())
    return json.loads(p.stdout) if p.stdout.strip() else {}

def save(name,value):
    p=root/name
    with p.with_suffix(p.suffix+'.new').open('x') as f:
        json.dump(value,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
    os.replace(p.with_suffix(p.suffix+'.new'),p)
    fd=os.open(root,os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)

identity=api(['sts','get-caller-identity'])
assert identity['Account']==auth['account_id'] and identity['Arn']==approval['owner_arn']
metadata=api(['kms','describe-key','--key-id',auth['kms_key_arn']])['KeyMetadata']
assert metadata['Arn']==auth['kms_key_arn'] and metadata['Enabled']
tags={x['TagKey']:x['TagValue'] for x in api(['kms','list-resource-tags','--key-id',auth['kms_key_arn']])['Tags']}
assert tags.get('drost:qualification')==approval['owned_stack'] and tags.get('drost:synthetic-only')=='true'
deadline=time.monotonic()+300
save('watchdog-armed.json',{'nonce':nonce,'key_arn':auth['kms_key_arn'],'pid':os.getpid(),'recovery_seconds':300,'at':datetime.datetime.now(datetime.timezone.utc).isoformat()})
while time.monotonic()<deadline:
    p=root/'owner-key-restored.json'
    if p.exists():
        receipt=json.loads(p.read_text())
        if receipt.get('nonce')==nonce and receipt.get('key_arn')==auth['kms_key_arn'] and receipt.get('key_enabled_verified') is True:
            save('watchdog-terminal.json',{'status':'PARENT_VERIFIED_KEY_RESTORED','nonce':nonce,'owner_api_calls':calls,'at':datetime.datetime.now(datetime.timezone.utc).isoformat()})
            sys.exit(0)
    time.sleep(1)
last_error=None
for attempt in range(4):
    try:
        metadata=api(['kms','describe-key','--key-id',auth['kms_key_arn']])['KeyMetadata']
        assert metadata['Arn']==auth['kms_key_arn']
        if not metadata['Enabled']:
            api(['kms','enable-key','--key-id',auth['kms_key_arn']])
        metadata=api(['kms','describe-key','--key-id',auth['kms_key_arn']])['KeyMetadata']
        if metadata['Enabled']:
            save('watchdog-terminal.json',{'status':'WATCHDOG_VERIFIED_KEY_RESTORED','nonce':nonce,'owner_api_calls':calls,'at':datetime.datetime.now(datetime.timezone.utc).isoformat()})
            sys.exit(0)
    except Exception as error:
        last_error=repr(error)
    time.sleep(1)
save('watchdog-terminal.json',{'status':'KEY_RESTORATION_NOT_VERIFIED','nonce':nonce,'owner_api_calls':calls,'error':last_error,'at':datetime.datetime.now(datetime.timezone.utc).isoformat()})
sys.exit(1)
