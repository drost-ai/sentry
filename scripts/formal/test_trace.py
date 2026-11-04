import copy
import importlib.util
import json
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("formal_trace",Path(__file__).with_name("trace.py"))
trace=importlib.util.module_from_spec(spec)
spec.loader.exec_module(trace)

class TraceInput(unittest.TestCase):
 def setUp(self):
  self.data=json.loads((trace.ROOT/"formal/traces/fixtures/replay.json").read_text())
 def test_real_fixture_has_complete_coverage(self):
  trace.validate(self.data)
 def test_missing_observation_is_not_inferred(self):
  del self.data["steps"][0]["rows"]
  with self.assertRaises(ValueError):trace.validate(self.data)
 def test_malformed_labels_cannot_become_tla_source(self):
  self.data["steps"][3]["fingerprint"]='"\\nVARIABLE forged'
  with self.assertRaises(ValueError):trace.validate(self.data)
 def test_boolean_is_not_a_sequence_number(self):
  self.data["steps"][0]["seq"]=True
  with self.assertRaises(ValueError):trace.validate(self.data)
 def test_inert_or_incomplete_trace_is_rejected(self):
  self.data["steps"]=[x for x in self.data["steps"] if x["op"]!="restore"]
  with self.assertRaises(ValueError):trace.validate(self.data)
 def test_sentinel_uses_a_model_value_not_a_record_incompatible_string(self):
  self.assertEqual(trace.tla(["a","NONE"]),'<<"a", TraceNone>>')

if __name__=="__main__":unittest.main()
