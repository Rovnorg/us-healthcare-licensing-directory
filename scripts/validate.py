#!/usr/bin/env python3
"""Validate the data file against schema.json and the rules a schema cannot express.

Usage: python scripts/validate.py [--data PATH]
A link may say live_confirmed or waf_gated only when data/link-check.json, the --json report of a live run of
check_links.py, says the same. Standard library only. Exit 0 when valid, 1 when not.
"""
from __future__ import annotations

import argparse
import datetime
import re
import sys
from pathlib import Path

from check_links import STATE_NAMES, ConfigError, load_json

ROOT = Path(__file__).resolve().parent.parent
STATES = set(STATE_NAMES)
LIVE_REPORT = ROOT / "data" / "link-check.json"
LIVE_OUTCOMES = {"live_confirmed": "ok", "waf_gated": "waf_gated"}
READ = {"one_reader", "two_readers"}
NOT_LIVE_YET = re.compile(r"in process|not be live until|live date of|no compact licenses are issued")
# Any repository of ours that is not public, or a ticket number.
PRIVATE_REFERENCE = re.compile(r"\bRovnorg/(?!(?:us-healthcare-licensing-directory|healthcare-ops-mcp)\b)|(?<!\w)#\d{3,}\b", re.I)
RULE_FIELDS = ("cycle_months", "required_hours", "ce_broker_mandated", "estimated_fee_usd")
SUPPORTED = {
    "$schema", "$id", "$defs", "$ref", "title", "description", "type", "enum", "pattern", "minLength", "minimum",
    "maximum", "minItems", "maxItems", "items", "required", "properties", "additionalProperties",
}
TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "null": lambda v: v is None,
}


def check_schema(value, schema, root, path="$"):
    """Yield problems. Covers the keywords schema.json uses and refuses any other."""
    unknown = set(schema) - SUPPORTED
    if unknown:
        raise ValueError(f"schema.json uses unsupported keywords: {sorted(unknown)}")
    if "$ref" in schema:
        schema = root["$defs"][schema["$ref"].removeprefix("#/$defs/")]
    allowed = schema.get("type")
    if allowed:
        names = allowed if isinstance(allowed, list) else [allowed]
        if not any(TYPES[name](value) for name in names):
            yield f"{path}: expected {' or '.join(names)}, got {type(value).__name__}"
            return
    if "enum" in schema and value not in schema["enum"]:
        yield f"{path}: {value!r} is not one of {schema['enum']}"
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            yield f"{path}: {value!r} does not match {schema['pattern']}"
        if len(value) < schema.get("minLength", 0):
            yield f"{path}: too short"
    if TYPES["number"](value) and value < schema.get("minimum", value):
        yield f"{path}: {value} is below {schema['minimum']}"
    if TYPES["number"](value) and value > schema.get("maximum", value):
        yield f"{path}: {value} is above {schema['maximum']}"
    if isinstance(value, list):
        if not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", len(value)):
            yield f"{path}: has {len(value)} items"
        for index, item in enumerate(value):
            yield from check_schema(item, schema.get("items", {}), root, f"{path}[{index}]")
    if isinstance(value, dict):
        known = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in value:
                yield f"{path}: missing {key}"
        for key, item in value.items():
            if key in known:
                yield from check_schema(item, known[key], root, f"{path}.{key}")
            elif schema.get("additionalProperties") is False:
                yield f"{path}: unexpected key {key}"


def strings(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, str):
        yield value


def check_dates(value, path="$"):
    """Yield dates that do not exist or have not come yet. One day ahead allows for time zones."""
    if isinstance(value, (dict, list)):
        for key, item in value.items() if isinstance(value, dict) else enumerate(value):
            if str(key).endswith("_utc") or key == "reviewed_on":
                try:
                    day = datetime.datetime.strptime(item, "%Y-%m-%d" + "T%H:%M:%SZ" * str(key).endswith("_utc"))
                except ValueError:
                    yield f"{path}.{key}: {item!r} is not a real date"
                    continue
                if day > datetime.datetime.now(datetime.UTC).replace(tzinfo=None) + datetime.timedelta(days=1):
                    yield f"{path}.{key}: {item} is in the future"
            else:
                yield from check_dates(item, f"{path}.{key}")


def check_renewal_rule(where, rule):
    hours, status, basis = rule["required_hours"], rule["field_status"], rule["ce_basis"]
    if basis == "fixed_hours" and not (hours and rule["ce_period_months"]):
        yield f"{where}: fixed_hours needs required_hours above 0 and ce_period_months"
    if basis == "no_general_requirement" and hours:
        yield f"{where}: no_general_requirement cannot ask for {hours} hours"
    if basis == "unverified" and status["required_hours"] != "unverified":
        yield f"{where}: required_hours has a reader but ce_basis is unverified"
    if hours == 0 and status["required_hours"] == "unverified":
        yield f"{where}: 0 hours needs a reader. Use null when nobody could settle it"
    if not rule["source_url"] and not READ.isdisjoint(status.values()):
        yield f"{where}: a field has a reader but source_url is null"
    for field in ("cycle_months", "ce_broker_mandated", "estimated_fee_usd"):
        if rule[field] is None and status[field] != "unverified":
            yield f"{where}: {field} is null but its status is {status[field]}"
    if any(rule[f] is None for f in RULE_FIELDS) and not rule["provenance_note"]:
        yield f"{where}: a null value needs a note"


def check_rules(data, live_report=None):
    """Facts that must agree with each other."""
    rows = data["jurisdictions"]
    live = {}
    if live_report and live_report["mode"] == "live":
        live = {result["url"]: result["outcome"] for result in live_report["results"]}
    if not live and "not opened live" not in data["review_method"]:
        yield "review_method must say that pages were not opened live: there is no live report"
    yield from check_dates(data)
    codes = [row["state_abbr"] for row in rows]
    for code in sorted({c for c in codes if codes.count(c) > 1}):
        yield f"{code}: listed more than once"
    if set(codes) != STATES:
        yield f"wrong jurisdictions: missing {sorted(STATES - set(codes))}, unknown {sorted(set(codes) - STATES)}"
    if data["jurisdiction_count"] != len(rows):
        yield "jurisdiction_count does not match the rows"
    if data["dedicated_cna_urls_count"] != sum(row["boards"]["cna_portal_dedicated"] for row in rows):
        yield "dedicated_cna_urls_count does not match the rows"
    for row in rows:
        code, boards, compacts = row["state_abbr"], row["boards"], row["compacts"]
        name = STATE_NAMES.get(code, "")
        if (row["state_name"], row["slug"]) != (name, name.lower().replace(" ", "-")):
            yield f"{code}: state_name or slug belongs to another state"
        for field, review in boards["link_review"].items():
            wanted = LIVE_OUTCOMES.get(review["status"])
            if wanted and live.get(boards[field]) != wanted:
                yield f"{code}: {field} says {review['status']} but no live report shows it"
        if boards["cna_portal_dedicated"] and boards["cna_registry_url"] == boards["nursing_bon_url"]:
            yield f"{code}: a dedicated nurse aide link cannot be the nursing board home page"
        if compacts["nlc"] != (compacts["nlc_status"] == "NLC Compact"):
            yield f"{code}: nlc and nlc_status disagree"
        if compacts["imlc"] != compacts["imlc_status"].startswith("member_"):
            yield f"{code}: imlc and imlc_status disagree"
        waiting = bool(NOT_LIVE_YET.search(compacts["imlc_note"] or ""))
        if waiting != (compacts["imlc_status"] == "enacted_implementation_in_process"):
            yield f"{code}: imlc_status and imlc_note disagree on whether the compact is live"
        if compacts["pt_compact"] != (compacts["pt_compact_status"] == "issuing"):
            yield f"{code}: pt_compact and pt_compact_status disagree"
        for role, rule in row["renewal_rules"].items():
            yield from check_renewal_rule(f"{code} {role}", rule)
        if row["np_review_status"] in READ and not row["np_source_url"]:
            yield f"{code}: np_review_status has a reader but np_source_url is null"
        listed = [(check["kind"], check["citation"]) for check in row["prestart_checks"]]
        if len(set(listed)) != len(listed):
            yield f"{code}: a pre-start check is listed twice"
        for check in row["prestart_checks"]:
            if check["confidence"] == "official_text_seen" and not check["official_url"]:
                yield f"{code}: {check['citation']} claims official text but has no official_url"
    for text in strings(data):
        if re.search("[\u2013\u2014]", text):
            yield f"em or en dash in: {text[:80]!r}"
        if PRIVATE_REFERENCE.search(text):
            yield f"private reference in: {text[:80]!r}"


def validate(data, schema, live_report=None):
    problems = list(check_schema(data, schema, schema))
    return problems or list(check_rules(data, live_report))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate the licensing directory data file.")
    parser.add_argument("--data", type=Path, default=ROOT / "data" / "jurisdictions_51.json")
    args = parser.parse_args(argv)
    try:
        data = load_json(args.data)
        live_report = load_json(LIVE_REPORT) if LIVE_REPORT.exists() else None
    except ConfigError as exc:
        print(f"INVALID: {exc}")
        return 1
    problems = validate(data, load_json(ROOT / "schema.json"), live_report)
    if problems:
        print(f"INVALID: {len(problems)} problem(s)")
        for problem in problems[:100]:
            print(f"  - {problem}")
        return 1
    rules = [rule for row in data["jurisdictions"] for rule in row["renewal_rules"].values()]
    statuses = [rule["field_status"][field] for rule in rules for field in RULE_FIELDS]
    counts = ", ".join(f"{statuses.count(name)} {name}" for name in ("two_readers", "one_reader", "unverified"))
    checks = sum(len(row["prestart_checks"]) for row in data["jurisdictions"])
    print(f"VALID: {len(data['jurisdictions'])} jurisdictions, {len(rules)} renewal rules, {checks} pre-start checks")
    print(f"Renewal fields by review status: {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
