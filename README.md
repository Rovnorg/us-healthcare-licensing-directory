# us-healthcare-licensing-directory

Open, MIT-licensed structured directory of official US healthcare licensing boards, CNA registries, interstate compacts, renewal rules (cycle months, CE/CME hours, CE Broker flags, estimated board fees), and NP/PA practice-authority statutes across **all 50 US states + District of Columbia (`51` jurisdictions, `306` statutory rules)**.

Maintained by [Rōvn](https://rovn.to) · [Developers & API](https://rovn.to/developers) · Zero-auth MCP server: `https://rovn.to/api/mcp` ([manifest](https://rovn.to/.well-known/mcp.json)).

## Scope & Strict Legal Boundaries
- **Official link-out pointers & statutory metadata ONLY.**
- Does **not** scrape, mirror, cache, or redistribute NCSBN / Nursys license records or private personal clinician data.
- Informational reference only: not legal advice, not a Consumer Reporting Agency (CRA) determination, and not affiliated with or endorsed by CMS, HHS, or any state board (`42 U.S.C. §1320b-10`). Always verify current statutes directly at each jurisdiction's official government portal.
- Separate gates: `can_start`, `can_practice`, and `can_bill` are tracked independently and never collapsed into a single worker score.

## Files
- `schema.json`: JSON Schema (`2020-12`) for every jurisdiction entry.
- `data/jurisdictions_51.json`: All **51/51** US jurisdictions (`306` rules across MD, DO, NP, PA, RN, CRNA + `51` NP/PA collaborative practice authority statutes), exported from Rōvn's merged `#3172` and `#3174` statutory rulebooks (`15` dedicated CNA registry sub-URLs; remaining `36` link to official state board portals flagged `cna_portal_dedicated: false`).
- `scripts/validate.py`: Zero-dependency CI validator ensuring all 51 jurisdictions exist, zero duplicates appear, and verified URLs use `https://`.

## Quick Validation
```bash
python scripts/validate.py --strict-publish
```

## Contributing
PRs updating official `.gov` URLs (especially dedicated CNA / nurse aide registry search links), renewal cycles, CE/CME hours, or newly enacted interstate compact legislation are welcome. Cite the official state statute or board bulletin in your PR description.

## Related Live Endpoints & Tools
- All 17 healthcare interstate compacts: https://rovn.to/compacts
- 51-state NP & PA practice authority matrix: https://rovn.to/tools/np-cpa-matrix
- Medicare PECOS revalidation lookup (2.99M enrollments): https://rovn.to/medicare-revalidation-lookup
- HHS OIG LEIE exclusion check guide: https://rovn.to/oig-exclusion-check
- Nurse paycheck & shift-differential audit calculator: https://rovn.to/tools/paycheck-shift-diff-audit
