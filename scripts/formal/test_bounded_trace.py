import copy
import importlib.util
import json
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('bounded_trace',Path(__file__).with_name('bounded_trace.py'))
trace=importlib.util.module_from_spec(spec)
spec.loader.exec_module(trace)

class BoundedInput(unittest.TestCase):
 def setUp(self):self.data=json.loads((trace.ROOT/'formal/traces/fixtures/bounded.json').read_text())
 def test_observed_fixture(self):trace.validate(self.data)
 def test_missing_state_not_inferred(self):
  del self.data['steps'][0]['floor']
  with self.assertRaises(ValueError):trace.validate(self.data)
 def test_fingerprint_not_source_code(self):
  self.data['steps'][0]['fingerprint']='"\\nVARIABLE forged'
  with self.assertRaises(ValueError):trace.validate(self.data)
 def test_boolean_not_sequence(self):
  self.data['steps'][0]['floor']=True
  with self.assertRaises(ValueError):trace.validate(self.data)
 def test_missing_restore_refused(self):
  self.data['steps']=[x for x in self.data['steps'] if x['op']!='restore']
  with self.assertRaises(ValueError):trace.validate(self.data)
if __name__=='__main__':unittest.main()
