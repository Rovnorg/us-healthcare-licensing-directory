import json, sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
data = json.loads((root / "data" / "jurisdictions_51.json").read_text(encoding="utf-8"))
rows = data.get("jurisdictions", [])
errors = []
if len(rows) != 51:
    errors.append(f"Expected 51 jurisdictions, found {len(rows)}")
seen = set()
verified = 0
for r in rows:
    st = r.get("state_abbr")
    if st in seen:
        errors.append(f"Duplicate state_abbr: {st}")
    seen.add(st)
    if r.get("data_status") == "verified_from_3172":
        verified += 1
        for k in ("nursing_bon_url", "cna_registry_url", "medical_md_url"):
            u = r.get("boards", {}).get(k)
            if not (isinstance(u, str) and u.startswith("https://")):
                errors.append(f"{st}: missing https URL for {k}")
if "--strict-publish" in sys.argv and verified < 51:
    errors.append(f"STRICT PUBLISH GATE: only {verified}/51 verified_from_3172 — export #3172/#3174 first!")
if errors:
    print("VALIDATION FAILED:", "\n  - ".join(errors))
    sys.exit(1)
print(f"OK: {len(rows)} unique jurisdictions validated ({verified}/51 hydrated from #3172).")
