"""Exercise the actual watchdog with a local fake CLI and controlled clock."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess  # Import before controlling only the watchdog's clock.
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

FAKE = '''#!/usr/bin/env python3
import json,os,sys
from pathlib import Path
p=Path(os.environ['SENTRY_FAKE_WATCHDOG_STATE']);s=json.loads(p.read_text());cmd=sys.argv[1:3];s['calls'].append(':'.join(cmd));p.write_text(json.dumps(s))
if cmd==['sts','get-caller-identity']:r={'Account':'000000000000','Arn':s['owner']}
elif cmd==['kms','describe-key']:r={'KeyMetadata':{'Arn':s['key'],'Enabled':s['enabled']}}
elif cmd==['kms','list-resource-tags']:r={'Tags':[{'TagKey':'drost:qualification','TagValue':s['tag']},{'TagKey':'drost:synthetic-only','TagValue':'true'}]}
elif cmd==['kms','enable-key']:
 if s.get('deny_enable'):print('simulated restore denial',file=sys.stderr);sys.exit(1)
 s['enabled']=True;p.write_text(json.dumps(s));r={}
else:raise AssertionError(cmd)
print(json.dumps(r))
'''

class WatchdogTest(unittest.TestCase):
    script = Path(__file__).with_name('aws-qualification-key-watchdog.py')

    def exercise(self, mode):
        with tempfile.TemporaryDirectory(prefix='watchdog-') as tmp:
            root=Path(tmp);(root/'bin').mkdir();exe=root/'bin/aws';exe.write_text(FAKE);exe.chmod(0o755)
            key='arn:aws:kms:us-east-1:000000000000:key/synthetic'
            owner='arn:aws:iam::000000000000:user/qualification'
            nonce='a'*32
            auth={'account_id':'000000000000','region':'us-east-1','kms_key_arn':key,'owner_faults':{'disable_enable_primary':True,'owner_arn':owner,'owned_stack':'sentry-qa-e03-unit'}}
            state={'owner':owner,'key':key,'enabled':True,'tag':'sentry-qa-e03-unit','calls':[],'deny_enable':mode=='restore-denied'}
            if mode=='foreign-key':auth['kms_key_arn']=key.replace('000000000000','999999999999')
            if mode=='wrong-tag':state['tag']='another-stack'
            state_path=root/'fake.json';state_path.write_text(json.dumps(state));auth_path=root/'authorization.json';auth_path.write_text(json.dumps(auth))
            digest=hashlib.sha256(auth_path.read_bytes()).hexdigest()
            if mode=='wrong-digest':digest='0'*64
            if mode in ['parent-restored','wrong-receipt']:
                (root/'owner-key-restored.json').write_text(json.dumps({'nonce':nonce if mode=='parent-restored' else 'b'*32,'key_arn':key,'key_enabled_verified':True}))
            ticks=iter([0,1] if mode=='parent-restored' else [0,1,400] if mode=='wrong-receipt' else [0,400])
            def clock():
                value=next(ticks)
                if value==400:
                    s=json.loads(state_path.read_text());s['enabled']=False;state_path.write_text(json.dumps(s))
                return value
            env={'PATH':str(root/'bin')+os.pathsep+os.environ['PATH'],'SENTRY_FAKE_WATCHDOG_STATE':str(state_path),'SENTRY_AWS_QUALIFICATION_CONFIRM':digest}
            status=None
            with patch.dict(os.environ,env),patch.object(sys,'argv',[str(self.script),str(auth_path),str(root),nonce]),patch.object(time,'monotonic',clock),patch.object(time,'sleep',lambda _:None):
                try:runpy.run_path(str(self.script),run_name='__main__')
                except SystemExit as error:status=error.code
                except AssertionError:status='REFUSED'
            final=json.loads(state_path.read_text());terminal=json.loads((root/'watchdog-terminal.json').read_text()) if (root/'watchdog-terminal.json').exists() else None
            return status,final,terminal

    def test_verified_parent_receipt_disarms_without_mutation(self):
        status,state,result=self.exercise('parent-restored')
        self.assertEqual(status,0);self.assertEqual(result['status'],'PARENT_VERIFIED_KEY_RESTORED');self.assertNotIn('kms:enable-key',state['calls'])

    def test_deadline_restores_only_the_owned_key(self):
        status,state,result=self.exercise('deadline')
        self.assertEqual(status,0);self.assertTrue(state['enabled']);self.assertEqual(state['calls'].count('kms:enable-key'),1);self.assertEqual(result['status'],'WATCHDOG_VERIFIED_KEY_RESTORED')

    def test_wrong_receipt_cannot_disarm(self):
        status,state,result=self.exercise('wrong-receipt')
        self.assertEqual(status,0);self.assertTrue(state['enabled']);self.assertIn('kms:enable-key',state['calls']);self.assertEqual(result['status'],'WATCHDOG_VERIFIED_KEY_RESTORED')

    def test_auth_and_resource_mismatch_refuse_mutation(self):
        for mode in ['foreign-key','wrong-tag','wrong-digest']:
            with self.subTest(mode=mode):
                status,state,result=self.exercise(mode)
                self.assertEqual(status,'REFUSED');self.assertNotIn('kms:enable-key',state['calls']);self.assertIsNone(result)

    def test_failed_restore_is_reported_without_success(self):
        status,state,result=self.exercise('restore-denied')
        self.assertEqual(status,1);self.assertFalse(state['enabled']);self.assertEqual(result['status'],'KEY_RESTORATION_NOT_VERIFIED');self.assertLessEqual(result['owner_api_calls'],20)

if __name__=='__main__':unittest.main()
