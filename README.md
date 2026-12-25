# US healthcare licensing directory

Official licensing links and rules for all 50 states and DC, in one JSON file. It covers nursing, medical, osteopathic and physician assistant boards, nurse aide registries, license renewal, compact membership, nurse practitioner practice authority, and the abuse registry and background checks some employers must complete before a start.

Maintained by [Rōvn](https://rovn.to). Data and code are MIT licensed.

## Use it

```bash
curl -sSO https://raw.githubusercontent.com/Rovnorg/us-healthcare-licensing-directory/main/data/jurisdictions_51.json
```

```python
import json

rows = {r["state_abbr"]: r for r in json.load(open("jurisdictions_51.json"))["jurisdictions"]}
rows["NC"]["boards"]["cna_registry_url"]
rows["AR"]["compacts"]["imlc_status"]
rows["CO"]["prestart_checks"][0]["citation"]
```

The same data answers questions in Claude, ChatGPT, Cursor and other assistants through the [Rōvn healthcare operations MCP server](https://github.com/Rovnorg/healthcare-ops-mcp).

## How sure is each value

Every rule carries its own review status. Read it before you rely on the number.

| Status | Meaning |
|---|---|
| `two_readers` | Two independent readers saw official text for the value. |
| `one_reader` | One reader saw official text for the value. |
| `unverified` | Nobody could settle it. Treat it as a lead, not a fact. |

Links carry a status too, in `boards.link_review`:

| Status | Meaning |
|---|---|
| `live_confirmed` | The live page named the state and the subject. |
| `waf_gated` | The site refuses automated requests. Nothing was bypassed. |
| `indexed_official` | Seen as an official page in a search index, not opened live. |
| `unconfirmed` | Right agency, but the exact page was not seen. |

The December 2026 review read official text through a search index. It did not open every page live, and it is not legal advice.

## Fields people misread

- **`cycle_months` and `ce_period_months` are different.** The first is how often the license renews. The second is the window for `required_hours`. Several states use different periods for the two.
- **`nlc` is true only where multistate practice is live.** Massachusetts has enacted the Nurse Licensure Compact but has not implemented it, so it is false there.
- **`imlc` is true only where the board issues compact licenses today.** `imlc_status` separates full members, states that issue but cannot be a State of Principal License, and states still implementing.
- **Nursys is not the compact.** `nursys_participating` says the board shares license data with Nursys.
- **A nurse aide registry is usually not run by the nursing board.** `nurse_aide_registry.agency` names who runs it.
- **North Carolina keeps three separate records.** Nurse Aide I sits with the state health department. Nurse Aide II and RN or LPN licenses sit with the Board of Nursing. See `nurse_aide_registry.related_lookups`.
- **A pre-start check may cover only some employers.** Read `applies_to`.

## Why links are checked by content

`www.ncnar.org` was once North Carolina's nurse aide registry address. A search index now shows gambling pages under that name. A link checker that trusts HTTP 200 would pass it.

`scripts/check_links.py` passes a link only when the final host is an official one, the page is not parked or spam, and the page names the right state and profession. It never tries to get around a firewall or a CAPTCHA. A site that refuses automated requests is reported as `waf_gated`.

```bash
python scripts/validate.py                               # schema and consistency
python scripts/check_links.py --offline-policy-check     # hosts and rules, no network
python scripts/check_links.py --json report.json         # live check
python -m unittest discover -s tests                     # tests
```

Python 3.11 or later, standard library only. The live check runs every week and on each pull request that touches the data.

## What changed in the December 2026 review

[docs/link-changes-2026-12.md](docs/link-changes-2026-12.md) lists every replaced link with its reason. [docs/rule-changes-2026-12.md](docs/rule-changes-2026-12.md) lists every changed rule. Schema 2.0.0 renames `last_verified_utc` to `last_reviewed_utc`, removes `source_commits`, and adds the status fields above.

## Limits

- This is a reference, not a license verification. Always check the person with the official authority.
- It holds no license records and no personal data, and it does not copy Nursys.
- Fees and hours change. A value reviewed in December 2026 can be out of date when you read it.
- Fair chance entries cover statewide laws for private employers. City and county rules are not included.
- Not affiliated with or endorsed by CMS, HHS, NCSBN or any state board.

## Cite it

> Rōvn, US healthcare licensing directory, reviewed December 2026, https://github.com/Rovnorg/us-healthcare-licensing-directory

For the rule itself, cite the official source in `source_url`, `np_source_url` or `official_url`.

## Correct something

Open an issue or a pull request with the official page that shows the right value. Links must be on a government host, or on a host listed in `scripts/link_policy.json` with the government page that leads to it.
