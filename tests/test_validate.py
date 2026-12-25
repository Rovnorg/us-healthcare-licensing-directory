"""Tests for scripts/validate.py. Each test breaks one thing in a copy of the real data."""
from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import validate  # noqa: E402

DATA = json.loads((ROOT / "data" / "jurisdictions_51.json").read_text(encoding="utf-8"))
SCHEMA = json.loads((ROOT / "schema.json").read_text(encoding="utf-8"))


class ValidateTest(unittest.TestCase):
    def setUp(self):
        self.data = copy.deepcopy(DATA)
        self.rows = {row["state_abbr"]: row for row in self.data["jurisdictions"]}

    def assert_problem(self, text):
        problems = validate.validate(self.data, SCHEMA)
        self.assertTrue(any(text in p for p in problems), f"{text!r} not in {problems[:5]}")

    def test_published_file_is_valid(self):
        self.assertEqual(validate.validate(self.data, SCHEMA), [])
        self.assertEqual(validate.main([]), 0)

    def test_missing_jurisdiction(self):
        self.data["jurisdictions"].pop()
        self.assert_problem("has 50 items")

    def test_duplicate_jurisdiction(self):
        self.data["jurisdictions"][0] = copy.deepcopy(self.data["jurisdictions"][1])
        self.assert_problem("listed more than once")

    def test_unknown_key(self):
        self.rows["TX"]["source_commits"] = []
        self.assert_problem("unexpected key source_commits")

    def test_plain_http_link(self):
        self.rows["TX"]["boards"]["nursing_bon_url"] = "http://www.bon.texas.gov/"
        self.assert_problem("does not match")

    def test_enacted_is_not_live(self):
        self.rows["MA"]["compacts"]["nlc"] = True
        self.assert_problem("MA: nlc and nlc_status disagree")

    def test_imlc_flag_follows_status(self):
        self.rows["AR"]["compacts"]["imlc"] = False
        self.assert_problem("AR: imlc and imlc_status disagree")

    def test_null_value_cannot_claim_a_reader(self):
        rule = self.rows["TX"]["renewal_rules"]["RN"]
        rule["estimated_fee_usd"] = None
        rule["field_status"]["estimated_fee_usd"] = "two_readers"
        self.assert_problem("estimated_fee_usd is null")

    def test_official_claim_needs_a_link(self):
        check = self.rows["CO"]["prestart_checks"][0]
        check["official_url"] = None
        check["confidence"] = "official_text_seen"
        self.assert_problem("claims official text")

    def test_private_reference(self):
        self.data["notice"] += " See Rovnorg/rovn #1234."
        self.assert_problem("private reference")

    def test_dash(self):
        self.data["notice"] += " a \u2014 b"
        self.assert_problem("em or en dash")

    def test_unsupported_schema_keyword_is_refused(self):
        with self.assertRaises(ValueError):
            validate.validate(self.data, {**SCHEMA, "oneOf": []})


class NorthCarolinaTest(unittest.TestCase):
    """The hijacked domain must not return, and the three credentials stay apart."""

    def setUp(self):
        self.nc = next(row for row in DATA["jurisdictions"] if row["state_abbr"] == "NC")

    def test_old_domain_is_gone_from_the_whole_file(self):
        self.assertNotIn("ncnar.org", json.dumps(DATA))

    def test_registry_link(self):
        self.assertEqual(self.nc["boards"]["cna_registry_url"], "https://ncnarforms.ncdhhs.gov/verify_listings1.jsp")

    def test_credentials_are_separate(self):
        lookups = {item["credential"]: item["url"] for item in self.nc["nurse_aide_registry"]["related_lookups"]}
        self.assertEqual(set(lookups), {"Nurse Aide I", "Nurse Aide II", "RN and LPN"})
        self.assertIn("ncdhhs.gov", lookups["Nurse Aide I"])
        self.assertIn("ncbon.com", lookups["Nurse Aide II"])
        self.assertIn("ncbon.com", lookups["RN and LPN"])


class AnchorCitationTest(unittest.TestCase):
    def test_named_prestart_citations(self):
        checks = {row["state_abbr"]: " | ".join(c["citation"] for c in row["prestart_checks"]) for row in DATA["jurisdictions"]}
        self.assertIn("C.R.S. 26-3.1-111", checks["CO"])
        self.assertIn("C.R.S. 8-2-130", checks["CO"])
        self.assertIn("IDAPA 16.05.06", checks["ID"])


if __name__ == "__main__":
    unittest.main()
