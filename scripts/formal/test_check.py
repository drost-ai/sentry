import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("formal_check",Path(__file__).with_name("check.py"))
check=importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

class VerificationVerdicts(unittest.TestCase):
 def test_incomplete_model_is_not_success(self):
  self.assertFalse(check.verdict("model",124,"Model checking completed. No error has been found.\n0 states left on queue"))
  self.assertFalse(check.verdict("model",0,"Progress: 10 states left on queue"))
 def test_expected_failure_must_be_the_requested_counterexample(self):
  self.assertFalse(check.verdict("negative",150,"Parsing failed", "Safety"))
  self.assertFalse(check.verdict("negative",12,"Invariant Other is violated.","Safety"))
  self.assertFalse(check.verdict("negative",124,"Invariant Safety is violated.","Safety"))
  self.assertTrue(check.verdict("negative",12,"Invariant Safety is violated.","Safety"))
 def test_proof_needs_positive_count_and_no_failed_obligations(self):
  self.assertFalse(check.verdict("proof",0,"All 0 obligations proved."))
  self.assertFalse(check.verdict("proof",0,"All 2 obligations proved. [ERROR] omitted proof"))
  self.assertFalse(check.verdict("proof",10,"All 2 obligations proved."))
  self.assertTrue(check.verdict("proof",0,"All 2 obligations proved."))
 def test_missing_property_is_refused(self):
  with self.assertRaises(ValueError):
   check.require_checks("SPECIFICATION LiveSpec\nINVARIANTS InductiveInvariant Safety", "CatalogCore","model",None)
  with self.assertRaises(ValueError):
   check.require_checks("SPECIFICATION Spec\nINVARIANT TypeOK", "CatalogCore","model",None)
  check.require_checks("SPECIFICATION LiveSpec\nINVARIANTS InductiveInvariant Safety\nPROPERTY DetectionProgress", "CatalogCore","model",None)

 def test_bounded_receipt_checks_cannot_be_omitted(self):
  with self.assertRaises(ValueError):
   check.require_checks("SPECIFICATION BoundedSpec\nINVARIANT TypeOK", "BoundedSettlement", "model", None)
  check.require_checks("SPECIFICATION BoundedSpec\nINVARIANTS BoundedInvariant BoundedSafety", "BoundedSettlement", "model", None)

 def test_terminal_checks_cannot_be_omitted(self):
  with self.assertRaises(ValueError):
   check.require_checks("SPECIFICATION TerminalSpec\nINVARIANT TypeOK", "TerminalRetirement", "model", None)
  check.require_checks("SPECIFICATION TerminalSpec\nINVARIANTS TerminalInvariant TerminalSafety", "TerminalRetirement", "model", None)

 def test_publication_checks_cannot_be_omitted(self):
  with self.assertRaises(ValueError):
   check.require_checks("SPECIFICATION PublicationSpec\nINVARIANT TypeOK", "PreparedPublication", "model", None)
  check.require_checks("SPECIFICATION PublicationSpec\nINVARIANTS PublicationInvariant PublicationSafety", "PreparedPublication", "model", None)

 def test_physical_collection_checks_cannot_be_omitted(self):
  with self.assertRaises(ValueError):
   check.require_checks("SPECIFICATION CollectionSpec\nINVARIANT TypeOK", "PhysicalCollection", "model", None)
  check.require_checks("SPECIFICATION CollectionSpec\nINVARIANTS CollectionInvariant CollectionSafety", "PhysicalCollection", "model", None)

class IndexedConfigurationGate(unittest.TestCase):
 def test_requires_discovery_safety_not_only_typing(self):
  with self.assertRaises(ValueError):
   check.require_checks("SPECIFICATION IndexedSpec\nINVARIANT TypeOK", "IndexedWork", "model", None)
  check.require_checks("SPECIFICATION IndexedSpec\nINVARIANTS IndexedInvariant IndexedSafety", "IndexedWork", "model", None)

class RelocationConfigurationGate(unittest.TestCase):
 def test_requires_member_and_collection_safety(self):
  with self.assertRaises(ValueError):
   check.require_checks("SPECIFICATION RelocationSpec\nINVARIANT TypeOK", "SharedRelocation", "model", None)
  check.require_checks("SPECIFICATION RelocationSpec\nINVARIANTS RelocationInvariant RelocationSafety", "SharedRelocation", "model", None)

if __name__=="__main__":unittest.main()
