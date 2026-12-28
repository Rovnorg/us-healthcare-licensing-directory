"""Tests for scripts/validate.py. Each test breaks one thing in a copy of the real data."""
from __future__ import annotations

import contextlib
import copy
import datetime
import io
import json
import re
import sys
import tempfile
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

    def test_counts_and_flags_follow_the_rows(self):
        boards = self.rows["TX"]["boards"]
        boards["cna_registry_url"] = boards["nursing_bon_url"]
        self.rows["FL"]["compacts"]["pt_compact"] = True
        self.rows["CT"]["renewal_rules"]["RN"]["provenance_note"] = ""
        self.data.update(jurisdiction_count=52, dedicated_cna_urls_count=51)
        for text in ("TX: a dedicated nurse aide link", "FL: pt_compact and pt_compact_status disagree",
                     "CT RN: a null value needs a note", "jurisdiction_count does not match", "dedicated_cna_urls_count does not"):
            with self.subTest(text=text):
                self.assert_problem(text)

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
        for text, count in (("Rovnorg/internal", 1), ("#1234", 1), ("Rovnorg/healthcare-ops-mcp", 0)):
            with self.subTest(text=text):
                self.data["notice"] = f"{DATA['notice']} See {text}."
                self.assertEqual(len(validate.validate(self.data, SCHEMA)), count)

    def test_dash(self):
        self.data["notice"] += " a \u2014 b"
        self.assert_problem("em or en dash")

    def test_a_reader_needs_a_source(self):
        """A row cannot say two people read an official text and then not say where."""
        self.rows["TX"]["renewal_rules"]["RN"]["source_url"] = None
        self.assert_problem("TX RN: a field has a reader but source_url is null")
        self.rows["TX"]["np_source_url"] = None
        self.assert_problem("TX: np_review_status has a reader but np_source_url is null")

    def test_a_statute_cannot_be_blank(self):
        self.rows["TX"]["np_cpa_statute"] = ""
        self.assert_problem("np_cpa_statute: too short")

    def test_live_claims_need_a_live_report(self):
        boards = self.rows["TX"]["boards"]
        for status, outcome in (("live_confirmed", "ok"), ("waf_gated", "waf_gated")):
            boards["link_review"]["nursing_bon_url"]["status"] = status
            self.assert_problem(f"TX: nursing_bon_url says {status} but no live report shows it")
            for mode, seen, count in (("live", outcome, 0), ("live", "http_error", 1), ("offline", outcome, 1)):
                with self.subTest(status=status, mode=mode, seen=seen):
                    report = {"mode": mode, "results": [{"url": boards["nursing_bon_url"], "outcome": seen}]}
                    self.assertEqual(len(validate.validate(self.data, SCHEMA, report)), count)
        self.data["review_method"] = "Every page was opened live."
        self.assert_problem("review_method must say")

    def test_hours_that_contradict_their_basis(self):
        cases = {
            "cannot ask for 48 hours": {"ce_basis": "no_general_requirement"},
            "fixed_hours needs": {"required_hours": 0},
            "needs required_hours above 0 and ce_period_months": {"ce_period_months": None},
            "ce_basis is unverified": {"ce_basis": "unverified"},
        }
        for text, change in cases.items():
            with self.subTest(text=text):
                self.setUp()
                self.rows["TX"]["renewal_rules"]["MD"].update({"required_hours": 48, "ce_basis": "fixed_hours", **change})
                self.assert_problem(text)

    def test_zero_hours_needs_a_reader(self):
        rule = self.rows["CT"]["renewal_rules"]["RN"]
        self.assertEqual((rule["required_hours"], rule["field_status"]["required_hours"]), (None, "unverified"))
        rule["required_hours"] = 0
        self.assert_problem("CT RN: 0 hours needs a reader")

    def test_values_out_of_range(self):
        for field, value in (("required_hours", 2000), ("cycle_months", 240), ("ce_period_months", 240),
                             ("estimated_fee_usd", 68000)):
            with self.subTest(field=field):
                self.setUp()
                self.rows["TX"]["renewal_rules"]["RN"][field] = value
                self.assert_problem(f"{field}: {value} is above")

    def test_dates_are_real_and_not_in_the_future(self):
        later = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=3)
        for field, value, text in (("last_reviewed_utc", "2099-99-99T99:99:99Z", "not a real date"),
                                   ("last_reviewed_utc", later.strftime("%Y-%m-%dT00:00:00Z"), "in the future"),
                                   ("last_exported_utc", "yesterday", "not a real date")):
            with self.subTest(value=value):
                self.setUp()
                (self.data if field in self.data else self.rows["TX"])[field] = value
                self.assert_problem(text)
        self.setUp()
        self.rows["TX"]["boards"]["link_review"]["pa_board_url"]["reviewed_on"] = "2026-02-30"
        self.assert_problem("pa_board_url.reviewed_on")

    def test_prestart_checks_are_present_and_listed_once(self):
        self.rows["CO"]["prestart_checks"].append(copy.deepcopy(self.rows["CO"]["prestart_checks"][0]))
        self.assert_problem("CO: a pre-start check is listed twice")
        self.rows["TX"]["prestart_checks"] = []
        self.assert_problem("prestart_checks: has 0 items")

    def test_a_compact_note_and_status_agree(self):
        self.rows["AK"]["compacts"].update(imlc=True, imlc_status="member_spl_and_issuing")
        self.assert_problem("AK: imlc_status and imlc_note disagree")
        self.setUp()
        self.rows["AK"]["compacts"]["imlc_note"] = None
        self.assert_problem("AK: imlc_status and imlc_note disagree")

    def test_a_row_cannot_carry_another_name(self):
        for field, value in (("state_name", "Utah"), ("slug", "utah")):
            with self.subTest(field=field):
                self.setUp()
                self.rows["TX"][field] = value
                self.assert_problem("TX: state_name or slug belongs to another state")

    def test_files_that_are_not_strict_json(self):
        text = json.dumps(DATA)
        for old, new, problem in (
            ('"license": "MIT"', '"license": "MIT", "license": "MIT"', "INVALID: data.json is not valid JSON: duplicate JSON key"),
            ('"jurisdiction_count": 51', '"jurisdiction_count": NaN', "INVALID: data.json is not valid JSON: NaN"),
        ):
            with self.subTest(new=new), tempfile.TemporaryDirectory() as folder:
                path = Path(folder, "data.json")
                path.write_text(text.replace(old, new, 1), encoding="utf-8")
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(validate.main(["--data", str(path)]), 1)
                self.assertIn(problem, out.getvalue())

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

    def test_agencies_and_notes(self):
        items = {item["credential"]: item for item in self.nc["nurse_aide_registry"]["related_lookups"]}
        self.assertIn("Health Care Personnel Registry Section", self.nc["nurse_aide_registry"]["agency"])
        self.assertEqual(items["Nurse Aide I"]["agency"], "NCDHHS Health Care Personnel Registry Section")
        self.assertEqual(items["Nurse Aide II"]["agency"], "North Carolina Board of Nursing")
        self.assertEqual(items["RN and LPN"]["agency"], "North Carolina Board of Nursing")
        self.assertIn("A Nurse Aide I listing does not prove it.", items["Nurse Aide II"]["note"])
        self.assertIn("never shown in the Nurse Aide I Registry", items["RN and LPN"]["note"])

    def test_no_link_to_a_page_that_prints_the_old_address(self):
        self.assertNotIn("info.ncdhhs.gov/dhsr/hcpr", json.dumps(self.nc["nurse_aide_registry"]))
        self.assertIn("do not follow it", self.nc["nurse_aide_registry"]["related_lookups"][0]["note"])


class HonestRowTest(unittest.TestCase):
    def setUp(self):
        self.rows = {row["state_abbr"]: row for row in DATA["jurisdictions"]}

    def test_compacts_that_are_not_live(self):
        self.assertEqual({code for code, row in self.rows.items()
                          if row["compacts"]["imlc_status"] == "enacted_implementation_in_process"}, {"AK", "NM", "RI"})
        self.assertEqual({code for code, row in self.rows.items()
                          if row["compacts"]["nlc_status"] == "Enacted, not implemented"}, {"MA"})

    def test_arkansas_gives_its_evidence(self):
        note = self.rows["AR"]["compacts"]["imlc_note"]
        for text in ("imlcc.com", "October 12, 2026", "not yet operational", "confirm with the board"):
            self.assertIn(text, note)

    def test_utah_says_the_link_is_not_a_lookup(self):
        utah = self.rows["UT"]
        self.assertFalse(utah["boards"]["cna_portal_dedicated"])
        self.assertIn("not a search page", utah["nurse_aide_registry"]["related_lookups"][0]["note"])


class ReadmeTest(unittest.TestCase):
    """Counts and examples in the README come from the published file."""

    def setUp(self):
        self.text = (ROOT / "README.md").read_text(encoding="utf-8")

    def test_example_runs_and_prints_what_it_says(self):
        code = self.text.split("```python\n")[1].split("```")[0].replace(
            '"jurisdictions_51.json"', repr(str(ROOT / "data" / "jurisdictions_51.json")))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            exec(code, {})
        expected = [line.removeprefix("# ") for line in code.splitlines() if line.startswith("# ")]
        self.assertEqual(out.getvalue().splitlines(), expected)
        self.assertTrue(expected)

    def test_citation_names_this_version(self):
        self.assertIn(f"schema {DATA['schema_version']}, exported {DATA['last_exported_utc'][:10]}", self.text)

    def test_counts(self):
        rows = DATA["jurisdictions"]
        links = [r["status"] for row in rows for r in row["boards"]["link_review"].values()]
        fields = [s for row in rows for rule in row["renewal_rules"].values() for s in rule["field_status"].values()]
        checks = [c["confidence"] for row in rows for c in row["prestart_checks"]]
        for values, names in ((links, ("indexed_official", "unconfirmed", "live_confirmed", "waf_gated")),
                              (fields, ("two_readers", "one_reader", "unverified")),
                              (checks, ("official_text_seen", "secondary_source_only"))):
            for name in names:
                with self.subTest(name=name):
                    self.assertRegex(self.text, rf"\| `{name}` \|[^|]+\| {values.count(name)} \|")


class RenewalNoteTest(unittest.TestCase):
    def test_hours_with_another_way_to_comply_are_not_called_fixed(self):
        another_way = re.compile(
            r"certification instead|(?:deemed )?met by|certification (?:may|can) (?:replace|satisfy)|can (?:replace|satisfy) (?:proof|the requirement)"
            r"|accepted as proof|accepted alternative|recognized as \d+ contact hours|exempt from general CE|certification meets them"
            r"|other routes|either \d+ hours|rules also accept|academic nursing course instead")
        for row in DATA["jurisdictions"]:
            for role, rule in row["renewal_rules"].items():
                if another_way.search(rule["provenance_note"]):
                    with self.subTest(state=row["state_abbr"], role=role):
                        self.assertNotEqual(rule["ce_basis"], "fixed_hours")


class AnchorCitationTest(unittest.TestCase):
    def test_named_prestart_citations(self):
        checks = {row["state_abbr"]: " | ".join(c["citation"] for c in row["prestart_checks"]) for row in DATA["jurisdictions"]}
        self.assertIn("C.R.S. 26-3.1-111", checks["CO"])
        self.assertIn("C.R.S. 8-2-130", checks["CO"])
        self.assertIn("IDAPA 16.05.06", checks["ID"])


if __name__ == "__main__":
    unittest.main()
