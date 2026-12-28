# US healthcare licensing directory

Official licensing links and rules for all 50 states and DC, in one JSON file. It covers nursing, medical, osteopathic and physician assistant boards, nurse aide registries, license renewal, compact membership, nurse practitioner practice authority, and the abuse registry and background checks some employers must complete before a start.

Maintained by [Rōvn](https://rovn.to). Data and code are MIT licensed.

## One state, in plain words

This is what the file says about nurse aides in North Carolina.

| Question | Answer | Status |
|---|---|---|
| Who runs the Nurse Aide I Registry? | The Health Care Personnel Registry Section of the state health department (NCDHHS), not the Board of Nursing. | none given |
| Where do I check a person? | https://ncnarforms.ncdhhs.gov/verify_listings1.jsp | `indexed_official` |
| What must happen before hire? | A covered health care facility must check the Health Care Personnel Registry and note the check in its files. N.C.G.S. 131E-256(d2). | `official_text_seen` |

Some older North Carolina state pages still print the registry's former address, `www.ncnar.org`. Do not follow it. A search index shows gambling pages under that name.

## Use it

```bash
curl -sSO https://raw.githubusercontent.com/Rovnorg/us-healthcare-licensing-directory/main/data/jurisdictions_51.json
```

This page describes `schema_version` 2.0.0. If your copy says 1.0.0, it is the old file and still has the old North Carolina address.

```python
import json

with open("jurisdictions_51.json", encoding="utf-8") as file:
    rows = {row["state_abbr"]: row for row in json.load(file)["jurisdictions"]}

print(rows["NC"]["boards"]["cna_registry_url"])
# https://ncnarforms.ncdhhs.gov/verify_listings1.jsp

rule = rows["NC"]["renewal_rules"]["RN"]
print(rule["required_hours"], rule["ce_basis"], rule["field_status"]["required_hours"])
# 30 one_of_several_options two_readers

for check in rows["CO"]["prestart_checks"]:
    if check["kind"] == "abuse_or_misconduct_registry":
        print(check["citation"], check["confidence"])
# C.R.S. 26-3.1-111; 12 CCR 2518-1 official_text_seen
```

The same data answers questions in Claude, ChatGPT, Cursor and other assistants through the [Rōvn healthcare operations MCP server](https://github.com/Rovnorg/healthcare-ops-mcp).

## What is in a row

[schema.json](schema.json) describes every field.

| Field | What it holds |
|---|---|
| `boards` | Links to the nursing, medical, osteopathic and physician assistant boards and the nurse aide registry, with `link_review` for each |
| `nurse_aide_registry` | Who runs the registry, other lookups and guidance pages |
| `renewal_rules` | Renewal period, hours, fee and source for MD, DO, NP, PA, RN and CRNA |
| `compacts` | Nurse (`nlc`), physician (`imlc`) and physical therapy (`pt_compact`) compact status |
| `np_*` | Nurse practitioner practice authority, statute, transition hours and source |
| `prestart_checks` | Checks some employers must do before a start, with who they apply to |
| `rovn_guide_urls` | Rōvn's own guide pages for the state. They are not a source. Three are `null` for North Carolina until those pages stop naming the registry's former address |

## How sure is each value

Read the status before you rely on a value. These are the counts in the December 2026 file.

**Renewal rules** carry a status for `cycle_months`, `required_hours`, `ce_broker_mandated` and `estimated_fee_usd`, in `field_status`. **Nurse practitioner rules** carry one status, `np_review_status`, with the same words. The counts are for renewal rules.

| Status | Meaning | Fields |
|---|---|---:|
| `two_readers` | Two independent readers saw official text for the value. | 431 |
| `one_reader` | One reader saw official text for the value. | 425 |
| `unverified` | Nobody could settle it. Treat it as a lead, not a fact. | 368 |

**Board links** carry a status in `boards.link_review`. The automated check requests every link, and some sites refuse it. A pass means that the page answers with the expected words, not that a value is right. No report of a run is saved in this repository, so no link carries `live_confirmed` or `waf_gated` yet.

| Status | Meaning | Links |
|---|---|---:|
| `live_confirmed` | The live page named the state and the subject. | 0 |
| `waf_gated` | The site refuses automated requests. Nothing was bypassed. | 0 |
| `indexed_official` | Seen as an official page in a search index, not opened by a reviewer. | 237 |
| `unconfirmed` | The exact page was not seen, it is not a lookup (Georgia, Utah), or it is not the board's own site (Ohio). | 18 |

**Pre-start checks** carry `confidence`.

| Status | Meaning | Checks |
|---|---|---:|
| `official_text_seen` | A reader saw the official text. | 146 |
| `secondary_source_only` | Only another source was seen. Treat it as a lead. | 7 |

**Everything else has no status.** That includes compacts, `nursys_participating`, `ce_basis`, `ce_period_months`, and the agency, lookups and guidance pages in `nurse_aide_registry`. Compacts have no source link either, so confirm them with the board or the compact commission.

The December 2026 review read official text through a search index. It is not legal advice.

## Fields people misread

- **`null` has two meanings in `required_hours`.** With `one_reader` or `two_readers`, official text sets no single number, so read `ce_basis` and `provenance_note`. With `unverified`, nobody could settle it. A `0` means a reader saw text that asks for no hours.
- **`ce_basis` says how the requirement is met.** It can be a fixed number of hours, one of several options, a national certification, or no general requirement. Where hours are one of several options, some topics can still be required of everyone, so read the note.
- **`cycle_months` and `ce_period_months` are different.** The first is how often the license renews. The second is the window for `required_hours`. Several states use different periods for the two.
- **Florida's `abuse_or_misconduct_registry` entry is not a search.** It records that employers cannot query the state's hotline records.
- **`cna_portal_dedicated` includes general license searches.** It is true when the link leads to a lookup that covers nurse aides, even if it also covers other professions.
- **`nlc` is true only where multistate practice is live.** Massachusetts has enacted the Nurse Licensure Compact but has not implemented it, so it is false there.
- **`imlc` is true only where the board issues compact licenses today.** `imlc_status` separates full members, states that issue but cannot be a State of Principal License, and states still implementing. `imlc_note` gives the evidence for Arkansas, where the sources disagree.
- **`pt_compact` is false for Florida although a statute enacts it.** Section 486.112 is on the books, but the Florida Board of Physical Therapy says the state was found ineligible for membership. Minnesota is the same: Minn. Stat. 148.699 enacts the compact, but the commission lists the state as a non-member.
- **Nursys is not the compact.** `nursys_participating` says the board shares license data with Nursys.
- **A nurse aide registry is usually not run by the nursing board.** `nurse_aide_registry.agency` names who runs it.
- **North Carolina keeps three separate records.** Nurse Aide I sits with the state health department. Nurse Aide II and RN or LPN licenses sit with the Board of Nursing. See `nurse_aide_registry.related_lookups`.
- **Ohio's board links go to the law that governs each board.** Both board sites, `nursing.ohio.gov` and `med.ohio.gov`, answer "page not found" to the automated check on every address, so no link there can be checked. A search index shows both in use in 2026. Open them in a browser.
- **Georgia and Utah have no confirmed lookup.** Their nurse aide links are state pages, not search pages, so `cna_portal_dedicated` is false for both. New Hampshire's lookup page was seen, but an undated state notice says its search is unavailable, so check it by phone if it does not answer.
- **A pre-start check may cover only some employers.** Read `applies_to`.

## Why links are checked by content

`www.ncnar.org` was once North Carolina's nurse aide registry address. A search index now shows gambling pages under that name. A link checker that trusts a status code alone could pass it.

`scripts/check_links.py` passes a link only when all of this holds:

- The final host is a government host, or one listed in `scripts/link_policy.json`.
- The page shows none of the spam, parking and sale wording the checker knows, in its text, labels or link targets.
- No redirect, page refresh or full-page frame leads to a host that is not listed, and no plainly written script does.
- The page names the right state and subject. A title alone does not count. On a government host, at least one of the two has to be in text a visitor can see. On any other host, both do. For statutes and rules, a host the state itself runs also identifies the state. Some right pages use other words. They are listed one by one in `url_overrides`, with the words to look for and the reason.

It can still be fooled. A passing link is evidence, not proof:

- **Wording.** It knows a list of spam words. A careful copy that avoids them can pass, and so can words that are misspelled on purpose. It does not read images.
- **Scripts.** It reads the scripts inside a page but never runs them, so it finds only redirects that are plainly written there. It does not open script files, and it does not decode disguised addresses.
- **Hidden text.** It knows common ways to hide text, not all of them. It does not load external style sheets, and it does not notice text in the same color as the background or behind another box.

Some good pages fail until a person looks at them. Examples are a page that builds its text with a script or keeps it in closed tabs, a page that is not in English, and an official warning that quotes spam. The report names the entry to add to `scripts/link_policy.json`.

It never tries to get around a firewall or a CAPTCHA. A site that refuses automated requests is reported as `waf_gated`. A person can open such a page and record it in `scripts/link_policy.json` with a date.

A dated record counts for 180 days and covers only what it names. Spam wording can be recorded only for a government host. No record covers an HTTP 404, a dead name or a link that ends on a host that is not listed.

```bash
python scripts/validate.py                               # schema and consistency
python scripts/check_links.py --offline-policy-check     # hosts and rules, no network
python scripts/check_links.py --json report.json         # live check
python -m unittest discover -s tests                     # tests
```

Python 3.11 or later, standard library only.

The live check is set to run every Monday. A pull request checks only the links it adds or changes, and the links whose entry in `scripts/link_policy.json` it changes. If the base branch has no readable copy of either file, it checks every link. GitHub turns the weekly run off after 60 days without activity in the repository, and an archived repository runs nothing. To turn it back on, open **Actions**, choose **link-check** and select **Enable workflow**. Look at the date of the last run before you rely on it.

## What changed in the December 2026 review

[docs/link-changes-2026-12.md](docs/link-changes-2026-12.md) lists every replaced board link with its reason, and the links that failed the first live runs. [docs/rule-changes-2026-12.md](docs/rule-changes-2026-12.md) lists every changed rule. Schema 2.0.0 renames `last_verified_utc` to `last_reviewed_utc`, removes `source_commits`, and adds the status fields above.

## Limits

- This is a reference, not a license verification. Always check the person with the official authority.
- It holds no license records and no personal data, and it does not copy Nursys.
- Fees and hours change. A value reviewed in December 2026 can be out of date when you read it.
- Fair chance entries cover statewide laws for private employers. City and county rules are not included.
- Not affiliated with or endorsed by CMS, HHS, NCSBN or any state board.

## Cite it

Name the state, the field and its status, and link to the commit you read, so the value can be traced:

> Rōvn, US healthcare licensing directory, schema 2.0.0, exported 2026-12-28. North Carolina, `renewal_rules.RN.required_hours`, `two_readers`. https://github.com/Rovnorg/us-healthcare-licensing-directory/blob/COMMIT/data/jurisdictions_51.json

Replace `COMMIT` with the commit ID. For the rule itself, cite the official source in `source_url`, `np_source_url` or `official_url`.

## Correct something

Open an issue or a pull request with the official page that shows the right value. Links must be on a government host, or on a host listed in `scripts/link_policy.json` with a government page as evidence. Four listed hosts are marked `"confirmed": false`, because no government page was seen giving their exact name. Every full report lists them until someone follows the link from the agency's page. If the repository is archived, issues and pull requests are closed.
