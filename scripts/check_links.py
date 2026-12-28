#!/usr/bin/env python3
"""Content-verified link checker for the licensing directory.

Why this exists: a search index shows gambling pages under www.ncnar.org, an old
North Carolina nurse aide registry domain. A checker that trusts a status code
alone could pass it. A status code proves that something answered. It does not
prove who answered. So a link passes here only when all of these hold:

  1. every address and redirect hop is safe to contact,
  2. the final host is governed by policy (.gov, .mil, state.xx.us, or a host
     listed with a reason in link_policy.json),
  3. nothing on the page matches the known wording of parked pages, sale pages or
     injected spam, and no redirect, refresh, full-page frame or plainly written
     script leads off policy, and
  4. the page names the jurisdiction and the subject the data file claims, not only
     in its title. For statutes and rules, a host the state itself controls also
     identifies the jurisdiction. PDFs are searched the same way, or pinned by SHA-256.

What it cannot see: scripts in the page are read but never run, so a redirect that is
disguised or sits in a script file is missed. External style sheets are not loaded, and
only common ways of hiding text are known. Images are not read. A careful copy of an
official page that avoids the known spam wording can pass. A passing link is evidence,
not proof.

Python 3.11+, standard library only.

Usage:
  python scripts/check_links.py --offline-policy-check
  python scripts/check_links.py --json report.json --summary report.md
  python scripts/check_links.py --only NC,TN --strict
  python scripts/check_links.py --changed-from old.json     only links added or changed since old.json
      add --changed-policy-from old-policy.json for links whose policy entry changed
  python scripts/check_links.py --previous last-report.json  list what is new since that run first

Exit codes:
  0  nothing failed
  1  at least one link or data check failed
  2  the checker could not run (bad arguments, policy file or data file)
  3  inconclusive: more than a fifth of the official links could not be verified, so
     a green result would be misleading
"""
from __future__ import annotations

import argparse
import base64
import bisect
import collections
import concurrent.futures
import contextlib
import copy
import dataclasses
import datetime
import functools
import hashlib
import html
import http.client
import io
import ipaddress
import itertools
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import unicodedata
import zlib
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlsplit

VERSION = "1.0.0"
ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA = ROOT / "data" / "jurisdictions_51.json"
DEFAULT_POLICY = ROOT / "scripts" / "link_policy.json"

# An honest identity. It is never swapped for a browser string to get past a
# firewall: a refusal is recorded as a refusal.
USER_AGENT = (
    f"us-healthcare-licensing-directory-link-checker/{VERSION} "
    "(+https://github.com/Rovnorg/us-healthcare-licensing-directory)"
)

MAX_REDIRECTS = 5
MAX_WIRE_BYTES = 3 * 1024 * 1024  # bytes read from the network per page
MAX_DECODED_BYTES = 6 * 1024 * 1024  # bytes after decompression per page
MAX_DOCUMENT_BYTES = 8 * 1024 * 1024  # wire and decoded cap for PDF documents
MAX_GZIP_MEMBERS = 16
MAX_PROXY_HEAD_BYTES = 16 * 1024
MAX_ADDRESSES_TRIED = 3
MAX_PDF_CODES = 200_000  # character codes read from all ToUnicode tables of one PDF
MAX_PDF_TEXT_CHARS = 12_000_000  # text rebuilt from one PDF, all readings together
MAX_PAGE_TEXT = 3_000_000  # characters searched in each part of a page
PARSE_SECONDS = 15.0  # CPU time to parse one page, and to search it
SHORT_PAGE_CHARS = 1500
EMPTY_PAGE_CHARS = 200
EXCERPT_CHARS = 700  # how much of a page that does not match is quoted in the log and the report
CONFIRMATION_DAYS = 180  # how long a person's dated confirmation counts

# Outcome classes.
OK = "ok"
WAF_GATED = "waf_gated"
SOFT_404 = "soft_404"
CONTENT_MISMATCH = "content_mismatch"
HIJACKED = "hijacked_or_parked"
HTTP_ERROR = "http_error"
NETWORK_ERROR = "network_error"
BLOCKED = "blocked_by_policy"
NOT_CHECKED = "not_checked"
OUTCOMES = (HIJACKED, BLOCKED, CONTENT_MISMATCH, SOFT_404, HTTP_ERROR, WAF_GATED, NETWORK_ERROR, NOT_CHECKED, OK)
ALWAYS_FAIL = frozenset({HIJACKED, BLOCKED, CONTENT_MISMATCH, SOFT_404})
ADVICE = {
    HIJACKED: "Do not open it. Remove the link from the data file today, then find the government page. If the "
              "detail names a confirmed_urls entry, the words can also be an official notice on a government page.",
    BLOCKED: "Use the government address, or a page that does not lead to that host. Add the host to "
             "official_hosts only with evidence.",
    CONTENT_MISMATCH: "Open it. Replace the link if the page is wrong. If the page is right, add the "
                      "url_overrides, pinned_documents or confirmed_urls entry that the detail names.",
    SOFT_404: "Find the new official page and replace the link.",
    HTTP_ERROR: "Find the new official page and replace the link.",
    NETWORK_ERROR: "The name is dead, so anyone may be able to register it. Replace the link today.",
}
# What a dated confirmed_urls entry may cover. Two more take a list, separated by ", ":
# "leads_to HOST" for a script, frame, refresh or mention that a person found harmless, and
# "wording PHRASE" for an official notice on a government host that uses words from the
# spam list. A host that is not a government host can change hands, so it gets no "wording".
COVERS = frozenset({"app_shell", "redirect_loop", "http_hop", "no_answer", "hidden_words", "missing_page_words"})

# Hosts that can never pass, whatever link_policy.json says. Subdomains included.
HARD_DENIED_HOSTS = {
    "ncnar.org": (
        "Former North Carolina nurse aide registry domain. A search index shows gambling pages under "
        "it. The state registry is published under ncdhhs.gov."
    ),
}

# The expected state name comes from this table, not from the data file, so an
# edit to the data cannot loosen the check.
STATE_NAMES = {
    "AL": "Alabama", "AK": "Alaska", "AZ": "Arizona", "AR": "Arkansas", "CA": "California",
    "CO": "Colorado", "CT": "Connecticut", "DE": "Delaware", "DC": "District of Columbia",
    "FL": "Florida", "GA": "Georgia", "HI": "Hawaii", "ID": "Idaho", "IL": "Illinois",
    "IN": "Indiana", "IA": "Iowa", "KS": "Kansas", "KY": "Kentucky", "LA": "Louisiana",
    "ME": "Maine", "MD": "Maryland", "MA": "Massachusetts", "MI": "Michigan", "MN": "Minnesota",
    "MS": "Mississippi", "MO": "Missouri", "MT": "Montana", "NE": "Nebraska", "NV": "Nevada",
    "NH": "New Hampshire", "NJ": "New Jersey", "NM": "New Mexico", "NY": "New York",
    "NC": "North Carolina", "ND": "North Dakota", "OH": "Ohio", "OK": "Oklahoma", "OR": "Oregon",
    "PA": "Pennsylvania", "RI": "Rhode Island", "SC": "South Carolina", "SD": "South Dakota",
    "TN": "Tennessee", "TX": "Texas", "UT": "Utah", "VT": "Vermont", "VA": "Virginia",
    "WA": "Washington", "WV": "West Virginia", "WI": "Wisconsin", "WY": "Wyoming",
}
EXTRA_IDENTITY_TERMS = {
    "DC": ("washington, dc", "washington, d.c.", "washington dc", "dc health", "dc board"),
    "HI": ("hawai'i",),
}
# Longer names that contain another state's name. They are removed before the
# shorter name is looked for.
IDENTITY_MASKS = {
    "VA": ("west virginia",),
    "WA": ("washington, dc", "washington, d.c.", "washington dc", "washington d.c."),
}

NURSING_TERMS = ("nursing", "nurse", "nurses")
NURSE_AIDE_TERMS = (
    "nurse aide", "nurse aides", "nurse's aide", "nursing assistant", "nursing assistants",
    "nurse assistant", "nurse assistants", "certified nurse aide", "cna", "cnas",
    "health care worker registry", "healthcare worker registry",
)
MEDICAL_TERMS = ("medical", "medicine", "physician", "physicians", "healing arts")
OSTEOPATHIC_TERMS = ("osteopathic", "osteopathy", "osteopath", "osteopaths")
PA_TERMS = (
    "physician assistant", "physician assistants", "physician's assistant",
    "physician associate", "physician associates",
)
PHARMACY_TERMS = ("pharmacy", "pharmacies", "pharmacist", "pharmacists")

REGISTRY_CHECK_TERMS = (
    "registry", "abuse", "neglect", "misconduct", "exclusion list", "disqualification list", "adverse action",
    "adverse actions", *NURSE_AIDE_TERMS,
)
BACKGROUND_CHECK_TERMS = (
    "background check", "background checks", "criminal history", "criminal record", "criminal records",
    "criminal background", "fingerprint", "fingerprints", "conviction", "convictions", "convicted",
    "background study", "background studies",  # the name in Minnesota law
    "criminal offender record information",  # the name in Massachusetts law
)
CONVICTION_TERMS = ("conviction", "convictions", "convicted", "criminal record", "criminal records", "criminal history",
                    "arrest")

# What a page must be about, by field. Paths are written without list indexes. A
# "{kind}" suffix is the "kind" value stored beside the link in the data file.
FIELD_TERMS = {
    "boards.nursing_bon_url": NURSING_TERMS,
    "boards.cna_registry_url": NURSE_AIDE_TERMS,
    "boards.medical_md_url": MEDICAL_TERMS,
    "boards.osteopathic_do_url": OSTEOPATHIC_TERMS,
    "boards.pa_board_url": PA_TERMS,
    "boards.pharmacy_url": PHARMACY_TERMS,
    "nurse_aide_registry.lookup_url": NURSE_AIDE_TERMS,
    "nurse_aide_registry.guidance_urls": NURSE_AIDE_TERMS,
    "nurse_aide_registry.related_lookups.url": (*NURSING_TERMS, *NURSE_AIDE_TERMS, "credential", "license"),
    "prestart_checks.official_url{abuse_or_misconduct_registry}": REGISTRY_CHECK_TERMS,
    "prestart_checks.official_url{criminal_background}": BACKGROUND_CHECK_TERMS,
    "prestart_checks.official_url{fair_chance_hiring}": CONVICTION_TERMS,
    "np_source_url": NURSING_TERMS,
    "renewal_rules.MD.source_url": MEDICAL_TERMS,
    "renewal_rules.DO.source_url": (*OSTEOPATHIC_TERMS, *MEDICAL_TERMS),
    "renewal_rules.PA.source_url": (*PA_TERMS, *MEDICAL_TERMS),
    "renewal_rules.NP.source_url": NURSING_TERMS,
    "renewal_rules.RN.source_url": NURSING_TERMS,
    "renewal_rules.CRNA.source_url": NURSING_TERMS,
    # The publisher's own pages.
    "rovn_guide_urls.buyer_hub": ("hiring", "credentialing", "licensing"),
    "rovn_guide_urls.cna_registry": NURSE_AIDE_TERMS,
    "rovn_guide_urls.rn_verification": NURSING_TERMS,
    "rovn_guide_urls.physician_and_app": MEDICAL_TERMS,
    "publisher.url": ("r\u014dvn", "rovn"),
}
# When the data file points a narrower field at the same URL as a broader one, it
# is saying that one combined board handles both, so the broader terms are enough.
COMBINED_BOARDS = {
    "boards.cna_registry_url": ("boards.nursing_bon_url",),
    "boards.osteopathic_do_url": ("boards.medical_md_url",),
    "boards.pa_board_url": ("boards.medical_md_url", "boards.osteopathic_do_url"),
    "nurse_aide_registry.lookup_url": ("boards.nursing_bon_url",),
    "nurse_aide_registry.guidance_urls": ("boards.nursing_bon_url",),
}
# Statutes and rules rarely name their own state. For these fields a host that the
# state itself controls, such as mgaleg.maryland.gov, identifies the jurisdiction.
# Board and registry links get no such allowance: the page must name the state.
LEGAL_SOURCE_FIELDS = ("prestart_checks.", "renewal_rules.", "np_source_url")
# Legislatures whose .gov name does not hold the plain name or abbreviation of the state.
LEGISLATURES = {"azleg": "AZ", "legmt": "MT", "ncleg": "NC", "rilegislature": "RI"}

# Page signals ---------------------------------------------------------------

PARKED_PHRASES = (
    "domain is for sale", "domain for sale", "domain may be for sale", "domain name is for sale",
    "domain name may be for sale", "website is for sale", "buy this domain", "purchase this domain",
    "make an offer on this domain", "inquire about this domain", "get this domain",
    "domain has expired", "domain name has expired", "domain expired", "domain name expired",
    "expired domain", "renew this domain", "domain is parked", "domain parked", "parked domain",
    "domain parking", "parked free", "this domain was registered", "domain has been registered",
    "hugedomains", "sedo domain", "account suspended", "account has been suspended",
    "this site has been suspended", "this domain name is available", "this domain is available",
    "domain name may be available", "domain may be available",
    "sponsored listings", "page is parked", "site is parked",
)
# A board may warn that a look-alike name is for sale. A sale page speaks of "this domain".
# A mobile testing site can be parked somewhere too.
PARKED = frozenset(PARKED_PHRASES)
PARKED_MASKS = (
    *(f"{word} domain{name}" for word in ("that", "another", "look-alike", "lookalike", "fake", "former")
      for name in ("", " name")),
    *(f"{word} site is parked" for word in ("mobile", "test", "testing", "clinic")),
)
# What a sale page says right after its own name. Only the name makes these words a proof,
# because a board may also sell a license list.
SALE_OFFERS = ("is for sale", "may be for sale", "is available for purchase")
# What stands before the name when something else is for sale: "the list on <name>", or the look-alike my-<name>.
OTHER_SALE = re.compile(r"(?:\b(?:from|on|at|by|via|through) \S*|[\w-])$")
GAMBLING_PHRASES = (
    "online casino", "online casinos", "casino online", "live casino", "casino bonus", "crypto casino",
    "no deposit bonus", "free spins", "slot online", "online slots", "slot gacor", "situs slot",
    "situs judi", "judi online", "judi bola", "bandar togel", "togel", "agen slot", "pragmatic play",
    "maxwin", "sportsbook", "sportsbooks", "betting sites", "online betting", "online poker",
    "poker online", "baccarat", "sbobet", "bet365", "1xbet", "slot88", "slot777", "gacor", "situs toto",
    "toto macau", "toto slot", "bandar toto", "agen toto", "rtp live", "rtp slot", "link alternatif",
    "deposit pulsa", "kasino", "bahis", "deneme bonusu", "ka\u00e7ak iddaa", "nh\u00e0 c\u00e1i",
    "c\u00e1 c\u01b0\u1ee3c", "n\u1ed5 h\u0169", "t\u00e0i x\u1ec9u", "casino en l\u00ednea",
    "tragamonedas", "apuestas deportivas", "cassino", "apostas esportivas", "casino en ligne",
    "\u043a\u0430\u0437\u0438\u043d\u043e",  # Russian: casino
    "\u0441\u0442\u0430\u0432\u043a\u0438 \u043d\u0430 \u0441\u043f\u043e\u0440\u0442",  # Russian: sports bets
    "\u0e2a\u0e25\u0e47\u0e2d\u0e15", "\u0e1a\u0e32\u0e04\u0e32\u0e23\u0e48\u0e32",  # Thai: slot, baccarat
    "\u0e04\u0e32\u0e2a\u0e34\u0e42\u0e19", "\u0e41\u0e17\u0e07\u0e1a\u0e2d\u0e25",  # Thai: casino, football bets
    "\u8d4c\u573a", "\u8ced\u5834", "\u535a\u5f69", "\u767e\u5bb6\u4e50", "\u767e\u5bb6\u6a02",  # Chinese: casino, gambling, baccarat
    "\u5a31\u4e50\u57ce", "\u5a1b\u6a02\u57ce", "\u30ab\u30b8\u30ce",  # Chinese: casino; Japanese: casino
    "\uce74\uc9c0\ub178", "\ubc14\uce74\ub77c", "\ud1a0\ud1a0\uc0ac\uc774\ud2b8",  # Korean: casino, baccarat, betting site
    "real money slots", "slots for real money", "play slots", "real money casino", "casino games", "casino site",
    "casino sites", "top rated casino", "best casino", "best casinos", "bonus spins", "win real money",
    "gambling site", "gambling sites", "betting tips", "betting odds", "bookmaker odds", "spielautomaten", "echtgeld",
    "gl\u00fccksspiel", "gokkasten", "canl\u0131 bahis", "slot machine gratis", "kasyno", "zak\u0142ady bukmacherskie",
    "kumarhane",
    "casino", "casinos", "betting", "poker", "roulette", "blackjack", "jackpot", "jackpots", "slots", "slot machine",
    "slot machines", "real money", "real cash", "welcome bonus", "wager", "wagers", "gambling", "bookmaker", "bookmakers",
    "parlay", "parlays", "sweepstakes", "scratch card", "scratch cards", "free bet", "free bets",
)
ADULT_PHRASES = (
    "porn", "porno", "pornhub", "xvideos", "xxx videos", "sex cams", "live sex", "sex videos",
    "hentai", "call girls", "onlyfans leaks", "nude cams", "cam girls", "camgirls", "sex chat", "erotic massage", "milf",
    "xxx movies", "adult dating", "hookup tonight", "escorts near", "hot escorts", "vip escorts", "female escorts",
    "naked girls", "naked women", "nude girls", "nude women", "nude photos", "sexy girls",
    "nude", "nudes", "naked", "escorts", "escort service", "escort services", "hookup", "hookups", "erotic",
)
DRUGS = (
    "viagra", "cialis", "levitra", "xanax", "tramadol", "ambien", "oxycodone", "oxycontin", "hydrocodone", "percocet",
    "vicodin", "adderall", "phentermine", "modafinil", "valium", "klonopin", "ativan", "fentanyl", "ozempic",
    "semaglutide", "wegovy", "ivermectin", "tadalafil", "sildenafil", "gabapentin",
)
PHARMA_PHRASES = (
    "generic viagra", "viagra online", "generic cialis", "cialis online", "levitra online", "kamagra", "xanax online",
    "tramadol online", "canadian pharmacy online",
    *(f"{verb} {drug}" for drug in DRUGS for verb in ("buy", "order", "cheap", "purchase")),
    *(f"{verb} {drug} online" for drug in DRUGS for verb in ("order", "purchase")),
    *(f"{drug} {offer}" for drug in DRUGS for offer in ("without prescription", "no prescription", "online overnight")),
    "no prescription needed", "no prescription required", "no script needed",
)
LOAN_PHRASES = (
    "payday loans online", "no credit check", "bad credit loan", "bad credit loans", "bad credit ok", "instant loan",
    "instant loans", "instant loan approval", "same day cash", "same day loan", "same day loans", "quick cash loan",
    "quick cash loans", "fast cash loan", "fast cash loans", "guaranteed approval", "double your bitcoin",
    "double your crypto", "bitcoin doubler", "crypto doubler",
    "payday loan", "payday loans", "title loan", "title loans", "cash advance", "cash advances", "bad credit",
    "loan approval", "fast cash", "quick cash", "forex", "bitcoin", "crypto",
)
ESSAY_PHRASES = (
    "essay writing service", "essay writing services", "write my essay", "write my paper", "write my nursing",
    "nursing essay writing", "pay someone to write",
)
# These prove something only in a title or main heading, or when several different ones
# appear together. A state portal menu may link to its gaming commission.
WEAK_PHRASES = frozenset({
    "casino", "casinos", "betting", "poker", "roulette", "blackjack", "jackpot", "jackpots", "slots", "slot machine",
    "slot machines", "real money", "real cash", "welcome bonus", "wager", "wagers", "gambling", "bookmaker", "bookmakers",
    "parlay", "parlays", "sweepstakes", "scratch card", "scratch cards", "free bet", "free bets",
    "nude", "nudes", "naked", "escorts", "escort service", "escort services", "hookup", "hookups", "erotic",
    "payday loan", "payday loans", "title loan", "title loans", "cash advance", "cash advances", "bad credit",
    "loan approval", "fast cash", "quick cash", "forex", "bitcoin", "crypto",
})
WEAK_PHRASES_TOGETHER = 4
# Ordinary uses of those words on official pages.
WEAK_MASKS = (
    "problem gambling", "compulsive gambling", "responsible gambling", "gambling disorder", "gambling addiction",
    "gambling help", "time slots", "appointment slots", "test slots", "testing slots", "exam slots", "available slots",
    "open slots", "interview slots", "naked eye",
)
# Pharmacy boards print these in naloxone notices and in warnings about rogue sellers, and
# practice rules say who may order a medicine. They count only beside an offer to sell.
SUPPORTING_PHRASES = frozenset({
    "no prescription needed", "no prescription required", "no script needed",
    *(f"{verb} {drug}" for drug in DRUGS for verb in ("order", "purchase")),
})
# No official page has a use for these, so a single one anywhere is enough.
DECISIVE_PHRASES = frozenset({
    "slot gacor", "gacor", "situs slot", "situs judi", "judi online", "judi bola", "bandar togel", "togel", "agen slot",
    "maxwin", "sbobet", "1xbet", "slot88", "slot777", "situs toto", "toto macau", "toto slot", "bandar toto", "agen toto",
    "rtp slot", "deposit pulsa", "deneme bonusu", "ka\u00e7ak iddaa", "pornhub", "xvideos",
})
SPAM_GROUPS = (("gambling", GAMBLING_PHRASES), ("adult", ADULT_PHRASES), ("pharma spam", PHARMA_PHRASES),
               ("loan spam", LOAN_PHRASES), ("essay spam", ESSAY_PHRASES))
SPAM_REPEATS = 3  # one phrase this often is enough, however long the page is
# Looked for in link targets, where hyphens, dots and slashes stand for spaces.
LINK_PHRASES = tuple(p for g in (*(phrases for _, phrases in SPAM_GROUPS), PARKED_PHRASES)
                     for p in g if p not in WEAK_PHRASES | SUPPORTING_PHRASES)
SPAM_LINKS = 2
PARKING_HOSTS = (
    "sedoparking.com", "parkingcrew.net", "bodis.com", "parklogic.com", "above.com", "afternic.com",
    "hugedomains.com", "dan.com", "sedo.com", "domainmarket.com", "parking.godaddy.com",
)
# Parking scripts on hosts that serve normal pages too, so the path has to match.
PARKING_PATHS = ("google.com/adsense/domains/", "wsimg.com/parking-lander/")

SOFT_404_HEADLINES = re.compile(
    r"^\W*404\W*$|^\W*404\b\W*(?:error|not found|page|file)|\berror\W{0,3}404\b|\b404 (?:error|not found)\b"
    r"|\b(?:page|file|document|site|resource|content) (?:was |is |could |can )?(?:not |cannot )(?:be )?found\b"
    r"|\bpage (?:cannot|can't|could not) be (?:found|displayed)\b"
    r"|\bpage (?:no longer exists|does not exist|doesn't exist|unavailable|not available)\b"
    r"|^\W*not found\W*$|^\W*page not found\b|\bcan(?:'t|not) find (?:that|the|this) page\b"
)
SOFT_404_BODY = re.compile(
    r"\bpage you(?:'re| are)? (?:requested|looking for|were looking for|tried to reach)"
    r".{0,60}\b(?:not be found|cannot be found|not found|no longer|does not exist|doesn't exist|removed|moved|unavailable)\b"
    r"|\b(?:404 error|error 404|http 404)\b"
)
# SharePoint sends this with HTTP 200 when its own server fails. It often clears at once.
SERVER_FAULT = re.compile(r"\bsorry, something went wrong\b.{0,20}\ban unexpected error has occurred\b", re.I)
SOFT_404_PATH = re.compile(r"(?:^|/)(?:404|page-?not-?found(?:error)?|not-?found|error-?404)(?:\.[a-z]{2,5})?/?$", re.I)

# (vendor, phrase). Phrases are matched in the title, visible text and noscript text.
WAF_HEADLINES = (
    ("Cloudflare", re.compile(r"^just a moment\b|^attention required! \| cloudflare")),
    ("Imperva", re.compile(r"^pardon our interruption\b")),
    ("Sucuri", re.compile(r"^sucuri website firewall\b")),
)
WAF_TEXT = (
    ("Cloudflare", "enable javascript and cookies to continue"),
    ("Cloudflare", "checking your browser before accessing"),
    ("Cloudflare", "performing security verification"),
    ("Incapsula", "incapsula incident id"),
    ("Imperva", "additional security check is required"),
    ("F5", "the requested url was rejected. please consult with your administrator"),
    ("F5", "please enable javascript to view the page content"),
    ("Akamai", "errors.edgesuite.net"),
    ("PerimeterX", "press & hold to confirm you are"),
    ("generic", "verify you are human"),
    ("generic", "verifying you are human"),
    ("generic", "please enable js and disable any ad blocker"),
)
# Script or iframe sources that mark a challenge, but only on a page with almost
# no text, because the same vendors also inject scripts into normal pages.
WAF_RESOURCES = (
    ("Cloudflare", "/cdn-cgi/challenge-platform/"),
    ("Incapsula", "_incapsula_resource"),
    ("AWS WAF", "awswaf.com"),
    ("DataDome", "captcha-delivery.com"),
    ("F5", "/tspd/"),
)
# A CAPTCHA widget counts only when the page shows almost nothing else and does not
# name what it should. Real lookup forms carry the same widgets.
CAPTCHA_RESOURCES = ("google.com/recaptcha", "recaptcha.net/recaptcha", "hcaptcha.com", "challenges.cloudflare.com/turnstile")
# Services that ordinary pages open on request: translation, site search, a quick exit from
# an abuse page, a share button. Nobody can take these names over, so a script that goes to
# one of these paths is noted and does not fail.
HELPER_PLACES = {
    "translate.google.com": ("/",), "www.google.com": ("/search", "/maps"), "www.weather.com": ("/",), "weather.com": ("/",),
    "www.microsoft.com": ("/",), "support.microsoft.com": ("/",), "www.facebook.com": ("/sharer", "/share"),
    "twitter.com": ("/intent", "/share"), "x.com": ("/intent", "/share"), "www.linkedin.com": ("/sharing", "/shareArticle"),
}
# Challenge services that work by redirecting the visitor to their own host.
WAF_HOSTS = {"perfdrive.com": "Radware", "captcha-delivery.com": "DataDome"}
WAF_STATUSES_EXCLUDED = frozenset({404, 410})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
SLOW_REFRESH = 10  # seconds. A page that stays this long is a page the visitor reads


class ConfigError(Exception):
    """The checker cannot run: bad policy, data file or arguments."""


class CheckError(Exception):
    """A single link stopped with a known outcome."""

    def __init__(self, outcome, detail, *, retryable=False, permanent=False, cause=""):
        super().__init__(detail)
        self.outcome = outcome
        self.detail = detail
        self.retryable = retryable
        self.permanent = permanent
        self.cause = cause  # what a confirmed_urls entry would have to cover


def network_error(detail, *, retryable=True, permanent=False, cause=""):
    return CheckError(NETWORK_ERROR, detail, retryable=retryable, permanent=permanent, cause=cause)


def blocked(detail, cause=""):
    return CheckError(BLOCKED, detail, cause=cause)


# --- URL and address safety ---------------------------------------------------

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_TLD = re.compile(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})\Z")
_INTERNAL_SUFFIXES = frozenset({
    "localhost", "local", "localdomain", "internal", "intranet", "private", "corp", "home", "lan",
    "arpa", "test", "invalid", "example", "onion", "alt",
})
_PATH_SAFE = "/%:@!$&'()*+,;=-._~"


@dataclasses.dataclass(frozen=True)
class Target:
    host: str
    path: str  # path and query, percent-encoded, ready for the request line

    @property
    def url(self):
        return f"https://{self.host}{self.path}"


def vet_host(host):
    """Return the lower-case host, or raise if it is not a public DNS name."""
    host = (host or "").lower()
    if not host or len(host) > 253:
        raise blocked("the host is missing or too long")
    if ":" in host or "%" in host:
        raise blocked("IP literals are refused")
    labels = host.split(".")
    if len(labels) < 2:
        raise blocked(f"single-label host refused: {host}")
    if labels[-1] in _INTERNAL_SUFFIXES:
        raise blocked(f"internal-only host refused: {host}")
    # inet_aton accepts forms such as 127.1, 0x7f.1 and 0177.0.0.1. A public name
    # never ends in a label with digits, so the last test stops all of them.
    if not all(_LABEL.match(label) for label in labels) or not _TLD.match(labels[-1]):
        raise blocked(f"malformed host refused: {host!r}")
    return host


def vet_url(url):
    """Parse a URL and refuse anything except plain https to a public DNS name."""
    if not isinstance(url, str) or not url:
        raise blocked("not a URL string")
    # Checked on the raw text: urlsplit silently drops tabs and newlines.
    if any(ord(c) <= 0x20 or 0x7F <= ord(c) <= 0x9F or c == "\\" for c in url):
        raise blocked("whitespace, control characters or backslashes in the URL")
    try:
        parts = urlsplit(url)
        port = parts.port
        hostname = parts.hostname
    except ValueError as exc:
        raise blocked(f"malformed URL: {exc}") from None
    if parts.scheme != "https":
        raise blocked(f"only https is allowed, got {parts.scheme or 'no scheme'!r}")
    if not parts.netloc.isascii():
        raise blocked("non-ASCII host refused")
    if "@" in parts.netloc:
        raise blocked("userinfo in the URL is refused")
    if "[" in parts.netloc:
        raise blocked("IP literals are refused")
    if port not in (None, 443):
        raise blocked(f"port {port} is refused")
    host = vet_host(hostname)
    path = quote(parts.path or "/", safe=_PATH_SAFE)
    if not path.startswith("/"):
        raise blocked("malformed path")
    if parts.query:
        path += "?" + quote(parts.query, safe=_PATH_SAFE + "?")
    return Target(host, path)


# Kept explicit because the ipaddress tables differ between Python releases.
_REFUSED_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "168.63.129.16/32",  # the Azure host agent: a public-looking address that is local to the runner
    "2001::/23",  # IETF protocol assignments, including Teredo
    "2001:db8::/32", "2002::/16", "3fff::/20",
))
_GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def vet_address(raw):
    """Return the canonical address string, or raise if it is not public unicast.

    IPv4-mapped, IPv4-compatible, 6to4 and Teredo forms are refused outright: no
    public site needs them and each one can smuggle an internal IPv4 address. A
    NAT64 address is judged by the IPv4 address inside it.
    """
    text = str(raw)
    refusal = f"resolves to a non-public address ({text})"
    if "%" in text:  # a scoped address, for example fe80::1%eth0
        raise blocked(refusal)
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise blocked(f"the resolver returned something that is not an address: {text!r}") from None
    judged = address
    if address.version == 6:
        if address in _NAT64:
            judged = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        elif address not in _GLOBAL_UNICAST_V6:
            raise blocked(refusal)
    if (
        not judged.is_global or judged.is_private or judged.is_loopback or judged.is_link_local
        or judged.is_multicast or judged.is_reserved or judged.is_unspecified
        or any(judged in net for net in _REFUSED_NETWORKS if net.version == judged.version)
    ):
        raise blocked(refusal)
    return str(address)


def system_resolver(host):
    """Return every address for host. This is the only DNS lookup in direct mode."""
    return [info[4][0] for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)]


def resolve_public(host, resolver):
    """Resolve once and refuse the host if ANY answer is not public."""
    try:
        answers = resolver(host)
    except socket.gaierror as exc:
        missing = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
        if exc.errno in missing:
            # A dead name is not a transient fault: it is what a domain looks like
            # just before somebody else registers it.
            raise network_error(f"the domain name does not resolve: {host}", permanent=True) from None
        raise network_error(f"DNS lookup failed for {host}: {exc}") from None
    except (OSError, UnicodeError) as exc:
        raise network_error(f"DNS lookup failed for {host}: {exc}") from None
    addresses = list(dict.fromkeys(vet_address(a) for a in answers))
    if not addresses:
        raise network_error(f"the domain name does not resolve: {host}", permanent=True)
    # IPv4 first: hosted CI runners usually have no IPv6 route.
    return sorted(addresses, key=lambda a: ":" in a)


# --- Transport ----------------------------------------------------------------

class Deadline:
    def __init__(self, seconds, op_timeout):
        self.end = time.monotonic() + seconds
        self.op_timeout = op_timeout

    def remaining(self):
        """Seconds allowed for the next blocking call. Raises when time is up."""
        left = self.end - time.monotonic()
        if left <= 0:
            raise TimeoutError("the request deadline passed")
        return min(left, self.op_timeout)


class _DeadlineReader(io.RawIOBase):
    """Applies one overall deadline, so a server cannot drip bytes indefinitely."""

    def __init__(self, sock, deadline):
        super().__init__()
        self._sock = sock
        self._deadline = deadline

    def readable(self):
        return True

    def readinto(self, buffer):
        self._sock.settimeout(self._deadline.remaining())
        return self._sock.recv_into(buffer)


class _ResponseSource:
    """The one method http.client.HTTPResponse needs from a socket."""

    def __init__(self, sock, deadline):
        self._reader = _DeadlineReader(sock, deadline)

    def makefile(self, _mode):
        return io.BufferedReader(self._reader)


def connect_address(address, port, timeout):
    """Connect to a literal address. No name is looked up here."""
    sock = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((address, port))
    except BaseException:
        sock.close()
        raise
    return sock


def make_tls_wrapper(context=None):
    if context is None:
        context = ssl.create_default_context()  # verifies the chain and the host name
        context.set_alpn_protocols(["http/1.1"])

    def wrap(sock, host, timeout):
        sock.settimeout(timeout)
        return context.wrap_socket(sock, server_hostname=host)

    return wrap


class DirectTransport:
    """Resolve once, vet every answer, then connect to a vetted address.

    The socket is opened to the address that was checked, never to the name, so a
    second DNS answer (DNS rebinding) has nothing to act on. TLS still uses the
    name for SNI and certificate checks.
    """

    uses_proxy = False
    description = (
        "direct: DNS is resolved once per hop, every address is checked, and the socket is opened "
        "to the checked address"
    )

    def __init__(self, resolver=system_resolver, connector=connect_address, tls=None):
        self._resolver = resolver
        self._connector = connector
        self._tls = tls or make_tls_wrapper()

    def open(self, host, deadline):
        last = None
        for address in resolve_public(host, self._resolver)[:MAX_ADDRESSES_TRIED]:
            try:
                raw = self._connector(address, 443, deadline.remaining())
            except OSError as exc:
                last = exc
                continue
            return _tls_or_close(self._tls, raw, host, deadline)
        raise last or OSError("no address could be reached")


class ProxyTransport:
    """CONNECT by host name through the proxy in HTTPS_PROXY.

    The proxy does the DNS lookup, so the address checks and address pinning
    cannot run here. Every other check still does.
    """

    uses_proxy = True
    description = (
        "proxy: HTTPS_PROXY is set, so the proxy resolves DNS and this run could NOT check or pin "
        "addresses. URL, host policy, redirect, TLS and content checks still applied"
    )

    def __init__(self, proxy_url, connector=None, tls=None):
        try:
            parts = urlsplit(proxy_url)
            port = parts.port or 80
        except ValueError:
            raise ConfigError("HTTPS_PROXY is not a valid URL") from None
        if parts.scheme != "http" or not parts.hostname:
            raise ConfigError("HTTPS_PROXY must be an http:// proxy URL")
        self._address = (parts.hostname, port)
        self._auth = None
        if parts.username is not None:
            pair = f"{unquote(parts.username)}:{unquote(parts.password or '')}"
            self._auth = base64.b64encode(pair.encode()).decode("ascii")
        self._connector = connector or (lambda address, timeout: socket.create_connection(address, timeout))
        self._tls = tls or make_tls_wrapper()

    def open(self, host, deadline):
        raw = self._connector(self._address, deadline.remaining())
        try:
            request = f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nUser-Agent: {USER_AGENT}\r\n"
            if self._auth:
                request += f"Proxy-Authorization: Basic {self._auth}\r\n"
            raw.settimeout(deadline.remaining())
            raw.sendall(request.encode("ascii") + b"\r\n")
            head = bytearray()
            while not head.endswith(b"\r\n\r\n"):
                raw.settimeout(deadline.remaining())
                byte = raw.recv(1)  # one at a time, so no TLS bytes are swallowed
                if not byte:
                    raise network_error("the proxy closed the connection during CONNECT")
                head += byte
                if len(head) > MAX_PROXY_HEAD_BYTES:
                    raise network_error("the proxy sent an oversized CONNECT reply", retryable=False)
            match = re.match(rb"HTTP/1\.[01] (\d{3})", head)
            status = int(match.group(1)) if match else 0
            if not 200 <= status < 300:
                # The proxy refused, not the site. Never count this as a site WAF.
                raise network_error(
                    f"the proxy refused the tunnel (status {status or 'unreadable'})",
                    retryable=status not in (403, 407),
                )
        except BaseException:
            raw.close()
            raise
        return _tls_or_close(self._tls, raw, host, deadline)


def _tls_or_close(tls, raw, host, deadline):
    try:
        return tls(raw, host, deadline.remaining())
    except BaseException:
        raw.close()
        raise


def transport_from_environment(environ=os.environ):
    proxy = environ.get("HTTPS_PROXY") or environ.get("https_proxy")
    return ProxyTransport(proxy) if proxy else DirectTransport()


# --- Response body ------------------------------------------------------------

class BodyDecoder:
    """Decodes identity or gzip, holding wire and decoded sizes under separate caps."""

    def __init__(self, encoding, max_wire=MAX_WIRE_BYTES, max_decoded=MAX_DECODED_BYTES):
        encoding = (encoding or "").strip().lower()
        if encoding not in ("", "identity", "gzip", "x-gzip"):
            raise ValueError(f"unsupported Content-Encoding {encoding[:40]!r}")
        self.compressed = encoding.endswith("gzip")
        self._max_wire = max_wire
        self._max_decoded = max_decoded
        self._member = None
        self._between = b""
        self._ended = False
        self.members = 0
        self.wire_bytes = 0
        self.output = bytearray()
        self.over_limit = False
        self.truncated = False

    def feed(self, data):
        """Accept network bytes. Returns False once nothing more should be read."""
        room = self._max_wire - self.wire_bytes
        self.wire_bytes += len(data)
        if self.compressed:
            self._feed_gzip(data[:room])
        else:
            self.output += data[: min(room, self._max_decoded - len(self.output))]
            self.over_limit = self.wire_bytes > self._max_decoded
        if self.wire_bytes > self._max_wire:
            self.over_limit = True
        return not self.over_limit

    def _feed_gzip(self, data):
        while data and not self._ended:
            if self._member is None:
                data = self._between + data
                self._between = b""
                if self.members:
                    # After a complete member only another member counts. Zero
                    # padding and trailing junk are ignored, as gzip tools do.
                    if len(data) < 2 and data[:1] == b"\x1f":
                        self._between = data
                        return
                    if data[:2] != b"\x1f\x8b":
                        self._ended = True
                        return
                if self.members >= MAX_GZIP_MEMBERS:
                    self.over_limit = True
                    return
                self._member = zlib.decompressobj(wbits=31)
            room = self._max_decoded - len(self.output)
            if room <= 0:  # max_length=0 would mean "no limit", so never pass it
                self.over_limit = True
                return
            self.output += self._member.decompress(data, room)
            if self._member.eof:
                self.members += 1
                data = self._member.unused_data
                self._member = None
            else:
                data = self._member.unconsumed_tail

    def finish(self):
        if self._member is not None and not self._member.eof:
            if len(self.output) >= self._max_decoded:
                self.over_limit = True
            elif not self.over_limit:
                self.truncated = True
        return bytes(self.output)


@dataclasses.dataclass
class Response:
    status: int
    headers: http.client.HTTPMessage
    body: bytes = b""
    problem: str | None = None  # why the body cannot be fully verified
    partial: bool = False  # a document that was read only up to the size cap

    @property
    def kind(self):
        """The media type, or text/html when the server does not say."""
        return self.headers.get_content_type() if self.headers.get("Content-Type") else "text/html"

    @property
    def is_page(self):
        return self.kind in ("text/html", "application/xhtml+xml", "text/plain")


def read_response(sock, deadline):
    response = http.client.HTTPResponse(_ResponseSource(sock, deadline), method="GET")
    try:
        response.begin()
        result = Response(response.status, response.headers)
        if response.status in REDIRECT_STATUSES and response.headers.get("Location"):
            return result
        encodings = ",".join(response.headers.get_all("Content-Encoding") or [""])
        limits = (MAX_WIRE_BYTES, MAX_DECODED_BYTES) if result.is_page else (MAX_DOCUMENT_BYTES, MAX_DOCUMENT_BYTES)
        try:
            decoder = BodyDecoder(encodings, *limits)
        except ValueError as exc:
            result.problem = str(exc)
            return result
        try:
            while True:
                chunk = response.read(16384)
                if not chunk or not decoder.feed(chunk):
                    break
        except http.client.IncompleteRead:
            raise network_error("the response body was cut short") from None
        except zlib.error:
            result.problem = "the gzip stream is corrupt"
        result.body = decoder.finish()
        if decoder.over_limit and not result.is_page and not decoder.compressed:
            result.partial = True  # a long statute: judged on what was read, and said so
        elif decoder.over_limit:
            result.problem = (
                f"the page exceeds the size limits ({limits[0]} bytes on the wire, "
                f"{limits[1]} decoded, {MAX_GZIP_MEMBERS} gzip members)"
            )
        elif result.problem is None:
            if response.length:  # Content-Length promised more than arrived
                raise network_error("the response body was cut short")
            if decoder.truncated:
                raise network_error("the gzip stream was cut short")
        return result
    finally:
        response.close()


def fetch(transport, target, *, total_timeout, op_timeout):
    """One request to one vetted target. No redirects are followed here."""
    deadline = Deadline(total_timeout, op_timeout)
    try:
        with contextlib.closing(transport.open(target.host, deadline)) as sock:
            request = (
                f"GET {target.path} HTTP/1.1\r\n"
                f"Host: {target.host}\r\n"
                f"User-Agent: {USER_AGENT}\r\n"
                "Accept: text/html, application/xhtml+xml, */*;q=0.1\r\n"
                "Accept-Language: en-US, en;q=0.5\r\n"
                "Accept-Encoding: gzip, identity\r\n"
                "Connection: close\r\n\r\n"
            )
            sock.settimeout(deadline.remaining())
            sock.sendall(request.encode("ascii"))
            return read_response(sock, deadline)
    except CheckError:
        raise
    except TimeoutError:
        raise network_error("timed out", cause="no_answer") from None
    except ssl.SSLCertVerificationError as exc:
        raise network_error(
            f"TLS certificate not trusted: {getattr(exc, 'verify_message', '') or exc}", retryable=False
        ) from None
    except (OSError, http.client.HTTPException) as exc:
        reason = str(exc) or type(exc).__name__
        raise network_error(f"{type(exc).__name__}: {reason[:200]}", cause="no_answer") from None


# --- HTML ---------------------------------------------------------------------

class TooMuch(Exception):
    """The page needs more work than one link is worth, so it stays unverified."""


def check_time(end):
    """Stop when this thread has used its CPU time for one page."""
    if time.thread_time() > end:
        raise TooMuch("the page took too long to parse")


_VOID = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr", "basefont", "bgsound", "frame", "keygen",
})
_INLINE = frozenset({
    "a", "abbr", "acronym", "b", "bdi", "bdo", "big", "cite", "code", "data", "del", "dfn", "em",
    "font", "i", "ins", "kbd", "label", "mark", "q", "s", "samp", "small", "span", "strike", "strong",
    "sub", "sup", "time", "tt", "u", "var", "wbr",
})
# How a browser ends elements that the page leaves open, from the tree building rules of the
# HTML standard. Otherwise one hidden row or paragraph that is never closed would hide the
# rest of the page, or a stray end tag would show what a browser hides.
_HEADINGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})
_BLOCKS = _HEADINGS | frozenset(
    "address article aside blockquote center details dialog dir div dl fieldset figcaption figure footer form header hgroup hr "
    "main menu nav ol p pre search section summary table ul li dt dd".split())
_FORMATTING = frozenset({"a", "b", "big", "code", "em", "font", "i", "s", "small", "strike", "strong", "tt", "u"})
_TABLE_PARTS = frozenset({"table", "tbody", "thead", "tfoot", "tr"})
_ONLY_IN_TABLE = _TABLE_PARTS - {"table"} | {"td", "th", "caption", "colgroup", "col"}  # ignored anywhere else
_IN_TABLE = _ONLY_IN_TABLE | {"table", "script", "style", "template"}
_TABLE_SCOPE = frozenset({"table", "template"})
_SCOPE = _TABLE_SCOPE | {"td", "th", "caption", "object", "marquee", "applet", "select"}
_CELLS = _SCOPE - {"table", "select"}
_LIST_SCOPE = _SCOPE | {"ol", "ul"}
_ITEM_SCOPE = _SCOPE | (_BLOCKS - {"address", "div", "p", "li", "dt", "dd"})
_ENDS_P = (frozenset({"p"}), _SCOPE | {"button"})
_CLOSES = {  # start tag: pairs of (the open elements it ends, the elements that shield them)
    **dict.fromkeys(_BLOCKS, (_ENDS_P,)),
    "li": ((frozenset({"li"}), _ITEM_SCOPE), _ENDS_P),
    **dict.fromkeys(("dt", "dd"), ((frozenset({"dt", "dd"}), _ITEM_SCOPE), _ENDS_P)),
    **dict.fromkeys(("td", "th"), ((frozenset({"td", "th", "caption"}), _TABLE_SCOPE),)),
    "tr": ((frozenset({"tr", "td", "th", "caption"}), _TABLE_SCOPE),),
    **dict.fromkeys(("tbody", "thead", "tfoot"), ((_IN_TABLE - _TABLE_SCOPE, _TABLE_SCOPE),)),
    "button": ((frozenset({"button"}), _SCOPE),),
    "table": (_ENDS_P, (frozenset({"table"}), _CELLS | _BLOCKS - {"table"})),
    "option": ((frozenset({"option"}), frozenset({"select", "optgroup"})),),
    "optgroup": ((frozenset({"option", "optgroup"}), frozenset({"select"})),),
}
_NOT_RENDERED = frozenset({"script", "style", "template", "noframes", "noembed", "iframe", "textarea"})
_FOREIGN = frozenset({"svg", "math"})
_ENDS_FOREIGN = _HEADINGS | _FORMATTING - {"a", "font"} | frozenset(
    "blockquote body br center dd div dl dt embed hr img li menu meta ol p pre span sub sup table ul var".split())
# Fallback text that a browser shows only when it cannot show the element.
_FALLBACK = frozenset({"datalist", "video", "audio", "object", "canvas"})
_RAW_TEXT = frozenset({"script", "style", "iframe", "noembed", "noframes", "noscript", "xmp"})  # no tags inside, only text
_JOIN = "\x01"  # an inline tag boundary: words may or may not be joined across it
_GAP = re.compile(r"\s")
_NOT_LATIN = re.compile(r"[^\W\d_a-zA-Z\u00aa-\u02af\u1e00-\u1eff]")
_EMPTY_COMMENT = re.compile(r"<!---?>")
_QUOTED = re.compile(r"\"[^\"]*\"?|'[^']*'?")
_SOURCE = re.compile(r"\bsrc\s*=\s*[\"']?([^\"'\s<>]{1,2000})", re.I)
_META_REFRESH = re.compile(r"\s*(\d+|(?=\.))[\d.]*\s*[;,]?\s*(?:url\s*=\s*)?(['\"]?)(.*)", re.I | re.S)


def browser_markup(markup):
    """Undo two readings of HTMLParser that differ from a browser and could hide the rest of a page.

    "<!-->" is a whole comment, and outside SVG "<![CDATA[" ends at the next ">".
    """
    return _EMPTY_COMMENT.sub("", markup).replace("<![", "<?[")


def parse_refresh(value):
    """(seconds, address) from a Refresh header or a meta refresh, or None."""
    match = _META_REFRESH.match(value or "")
    if not match:
        return None
    address = match.group(3)
    if match.group(2):
        address = address.split(match.group(2), 1)[0]
    return int(match.group(1)[:9] or 0), address.strip()


def resolve(address, base):
    """The full address, read the way a browser reads it, or "" when it cannot be read."""
    address = re.sub(r"[\t\r\n]", "", address).lstrip("".join(map(chr, range(33))))
    address = re.sub(r"^((?:https?:)?)[\\/]{2,}", r"\1//", address, flags=re.I)
    with contextlib.suppress(ValueError):
        return urljoin(base, address)
    return ""


def link_host(address, base="https://page.invalid/"):
    """The host an address on a page points to, or "" when it cannot be read."""
    with contextlib.suppress(ValueError):
        host = unquote(urlsplit(resolve(address, base).replace("\\", "/")).hostname or "")
        if not host.isascii():  # browsers fold full-width letters and dots, and drop invisible characters
            host = re.sub("[\u00ad\u200b-\u200d\u2060\ufeff]", "", unicodedata.normalize("NFKC", host)).replace("\u3002", ".")
        return host.lower().rstrip(".")
    return ""


def data_text(address):
    """The text inside a data: address, or ""."""
    head, comma, body = address.lstrip()[5:].partition(",")
    if not comma or address.lstrip()[:5].lower() != "data:":
        return ""
    raw = unquote(body, "latin-1").encode("latin-1", "replace")
    if head.lower().rstrip().endswith("base64"):
        try:
            raw = base64.b64decode(raw + b"==")
        except ValueError:
            return ""
    return raw.decode("utf-8", "replace")


# Styles. Only what the page itself carries is read: style attributes and <style> blocks.
# Sizes are judged for a window of 1280 by 800 pixels.
WINDOW_WIDTH, WINDOW_HEIGHT = 1280, 800
TALL_PIXELS = 600
MAX_STYLE_RULES = 50_000
_UNITS = {
    "": 1, "px": 1, "pt": 4 / 3, "pc": 16, "in": 96, "cm": 37.8, "mm": 3.78, "em": 16, "rem": 16, "ex": 8, "ch": 8,
    **{f"{kind}{unit}": size / 100 for kind in ("", "d", "s", "l")
       for unit, size in (("vw", WINDOW_WIDTH), ("vi", WINDOW_WIDTH), ("vmax", WINDOW_WIDTH), ("vh", WINDOW_HEIGHT),
                          ("vb", WINDOW_HEIGHT), ("vmin", WINDOW_HEIGHT))},
}
_STYLE_NAMES = frozenset({
    "display", "visibility", "content-visibility", "opacity", "font-size", "color", "background-clip",
    "-webkit-background-clip", "position", "top", "right", "bottom", "left", "inset", "margin", "margin-top",
    "margin-left", "padding", "padding-top", "padding-bottom", "text-indent", "clip", "clip-path", "transform", "scale",
    "translate", "overflow", "overflow-x", "overflow-y", "width", "height", "max-width", "max-height", "min-width", "min-height",
})
_LENGTH = re.compile(r"([-+]?(?:\d++\.?\d*+|\.\d++)(?:e[-+]?\d++)?)([a-z%]*)")
_WINDOW_HEIGHT_UNIT = re.compile(r"(?<![\d.])(?:[5-9]\d|\d{3,})(?:\.\d+)?[dsl]?v(?:h|b|max)\b")
_COMMENT = re.compile(r"/\*.*?(?:\*/|\Z)", re.S)  # an open comment runs to the end, so this is linear
_CSS_TEXT = re.compile(r"/\*.*?(?:\*/|\Z)|\"(?:[^\"\\\n]++|\\.)*+\"?|'(?:[^'\\\n]++|\\.)*+'?", re.S)
_CSS_ESCAPE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})\s?|(.))", re.S)
_CSS_CONTENT = re.compile(r"\bcontent\s*:\s*(?:\"([^\"]*)|'([^']*))", re.I)
# Comments, and elements whose text a browser never reads as markup, are stepped over first.
_STYLE_BLOCK = re.compile(
    r"<!--.*?(?:--!?>|\Z)|<(script|title|textarea|template|noscript|xmp|iframe|noembed|noframes)\b.*?(?:</\1|\Z)"
    r"|<style\b([^<>]*)>(.*?)(?:</style|\Z)", re.S | re.I)
_STYLE_ATTRIBUTE = re.compile(r"(?<![-\w])(media|type)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'>]+))", re.I)
_WIDTH_LIMIT = re.compile(r"\(\s*(min|max)-(?:device-)?width\s*:\s*([^()\s]+)\s*\)")
_COMPOUND = re.compile(r"([a-zA-Z][\w-]*|\*)?((?:[.#][\w-]+|\[[^\]\s]+\])*)")
_COMPOUND_PART = re.compile(r"([.#])([\w-]+)|\[([\w-]+)(?:([~|^$*]?)=([^\]]*))?\]")


def pixels(value):
    """A length in pixels, or None for a percentage, a keyword or a formula."""
    match = _LENGTH.fullmatch(value[:100])
    return float(match[1]) * _UNITS[match[2]] if match and match[2] in _UNITS else None


def percent(value):
    match = _LENGTH.fullmatch(value[:100])
    return float(match[1]) if match and match[2] == "%" else None


def css_text(text):
    """CSS without comments and escapes. Marks inside strings are blanked, so they cannot end a rule."""
    text = _CSS_TEXT.sub(lambda m: "" if m[0][0] == "/" else re.sub(r"[{};:]", " ", m[0]), text)

    def character(match):
        code = int(match[1], 16) if match[1] else ord(match[2])
        letter = chr(code) if 0 < code < 0x110000 else "_"
        return letter if letter.isalnum() or letter in "-_" else "_"

    return _CSS_ESCAPE.sub(character, text) if "\\" in text else text


def declarations(text):
    """{property: (value, is important)} for the properties that decide what a visitor sees."""
    found = {}

    def put(name, value, important):
        if important or not found.get(name, ("", False))[1]:  # an important value yields only to another
            found[name] = (value, important)

    for part in text.split(";"):
        name, _, value = part.partition(":")
        name = name.strip().lower()
        if name not in _STYLE_NAMES:
            continue
        value, mark, _ = " ".join(value.lower().split()).partition("!")
        value = re.sub(r"\s*,\s*", ",", value.strip())
        if name in ("margin", "padding", "inset"):
            sizes = value.split() or [""]
            for side, choice in (("top", 0), ("right", 1), ("bottom", 2), ("left", 3)):
                while choice >= len(sizes):  # a missing side copies the one opposite, then the first
                    choice = max(0, choice - 2)
                put(side if name == "inset" else f"{name}-{side}", sizes[choice], bool(mark))
        else:
            put(name, value, bool(mark))
    return found


def _on_screen(query):
    """True when a media query holds for a wide window on a computer screen."""
    for option in query.lower().split(","):
        limits = _WIDTH_LIMIT.findall(option)
        words = set(_WIDTH_LIMIT.sub(" ", option).split()) - {"only", "and"}
        if words <= {"screen", "all"} and all(
                size is not None and (size <= WINDOW_WIDTH if edge == "min" else size >= WINDOW_WIDTH)
                for edge, size in ((edge, pixels(size)) for edge, size in limits)):
            return True
    return False


def style_rules(css):
    """Yield (selectors, declarations) for every rule in css_text that applies to a wide window."""
    blocks = []  # open blocks: (selectors, or None when the block does not apply, and their declarations)
    start = 0

    def close():
        selectors, body = blocks.pop()
        return selectors, ";".join(body)

    for token in re.finditer(r"[{};]|\Z", css):
        text = css[start : token.start()].strip()
        start = token.end()
        if token[0] == "{":
            outer = blocks[-1][0] if blocks else ()
            if text.startswith("@"):
                name = re.match(r"@([\w-]*)", text)[1].lower()
                applies = name == "layer" or (name == "supports" and not re.search(r"\bnot\b", text, re.I)) or (
                    name == "media" and _on_screen(text[6:]))
                selectors = outer if applies else None
            elif outer is None:
                selectors = None
            else:
                selectors = [s.strip() for s in text.split(",")]
                if outer:
                    selectors = [s.replace("&", o) if "&" in s else f"{o} {s}" for o in outer[:20] for s in selectors[:20]]
                    selectors = [s for s in selectors if len(s) < 1000]
            blocks.append((selectors, []))
            continue
        if blocks and text:
            blocks[-1][1].append(text)
        if token[0] == "}" and blocks:
            yield close()
    while blocks:  # a browser closes what the page left open
        yield close()


@functools.lru_cache(maxsize=4096)
def parse_compound(text):
    """(tag, id, classes, attribute tests), or None for anything this reader does not know."""
    match = _COMPOUND.fullmatch(text)
    if not match or not text:
        return None
    names, classes, tests = [], [], []
    for mark, name, attribute, operator, value in _COMPOUND_PART.findall(match[2]):
        if mark:
            (names if mark == "#" else classes).append(name)
        else:
            tests.append((attribute.lower(), operator if value else "?", value.strip("\"'")))
    return (match[1] or "*").lower(), names, classes, tests


class Styles:
    """The rules in a page's own <style> blocks. Rules with pseudo-classes or sibling signs are not read."""

    def __init__(self, end):
        self._end = end
        self._rules = collections.defaultdict(list)  # by the id, class, attribute or tag the element itself needs
        self._size = 0
        self.generated = []  # text that a rule adds to the page

    def read(self, markup):
        if not re.search("<style", markup, re.I):
            return
        for block in _STYLE_BLOCK.finditer(markup):
            if block[3] is None:
                continue
            about = {name.lower(): a or b or c for name, a, b, c in reversed(_STYLE_ATTRIBUTE.findall(block[2]))}
            if about.get("type", "text/css").strip().lower() not in ("text/css", "") or not _on_screen(about.get("media", "")):
                continue
            css = css_text(block[3])
            self.generated += [" ", *((a or b)[:500] + " " for a, b in _CSS_CONTENT.findall(css))]
            for number, (selectors, body) in enumerate(style_rules(css)):
                if number % 500 == 0:
                    check_time(self._end)
                body = declarations(body) if selectors else None
                for selector in selectors if body else ():
                    self._add(selector, body)

    def _add(self, selector, body):
        parts = re.sub(r"\s*>\s*", " > ", selector).split()
        compounds = [part if part == ">" else parse_compound(part) for part in parts]
        if not compounds or None in compounds or compounds[0] == ">" or compounds[-1] == ">":
            return
        self._size += 1
        if self._size > MAX_STYLE_RULES:
            raise TooMuch("the page carries too many style rules")
        tag, names, classes, tests = compounds[-1]
        key = f"#{names[0]}" if names else f".{classes[0]}" if classes else f"[{tests[0][0]}" if tests else tag
        plain = [c for c in compounds if c != ">"]
        weight = (sum(len(c[1]) for c in plain), sum(len(c[2]) + len(c[3]) for c in plain), sum(c[0] != "*" for c in plain),
                  self._size)
        self._rules[key].append((weight, compounds, body))

    def of(self, element, ancestors, tick):
        """The winning value of every property for this element."""
        inline = element.attributes.get("style")
        if not inline and not self._rules:
            return {}
        inline = declarations(css_text(inline)) if inline else {}
        matched = []
        if self._rules:
            keys = ["*", element.tag, *(f"[{name}" for name in element.attributes), f"#{element.id}",
                    *(f".{name}" for name in element.classes)]
            for key in keys:
                rules = self._rules.get(key, ())
                tick(len(rules))
                matched += [(weight, body) for weight, compounds, body in rules
                            if self._matches(compounds, element, ancestors, tick)]
            matched.sort(key=lambda rule: rule[0])
        style = {}
        for important in (False, True):
            for body in (*(body for _, body in matched), inline):
                style.update((name, value) for name, (value, mark) in body.items() if mark == important)
        return style

    @staticmethod
    def _matches(compounds, element, ancestors, tick):
        if not element.fits(compounds[-1]):
            return False
        level = len(ancestors) - 1
        direct = False
        for part in reversed(compounds[:-1]):
            if part == ">":
                direct = True
                continue
            while level >= 0 and not ancestors[level].fits(part):
                if direct:
                    return False
                level -= 1
                tick(1)
            if level < 0:
                return False
            level -= 1
            direct = False
        return True


_CLIPPED = re.compile(r"rect\([01](?:px)?[,)01]")
_CLIPPED_PATH = re.compile(r"inset\((?:100|[5-9]\d)%|(?:circle|ellipse)\(0|polygon\((?:0(?:px|%)?[,) ]*)+\Z")


def shown_size(style, side):
    """The width or height in pixels (a percentage counts as itself), or None when the page does not set it."""
    sizes = {name: pixels(value) if percent(value) is None else percent(value)
             for name in ("min-", "max-", "") if (value := style.get(name + side))}
    limits = [size for name in ("", "max-") if (size := sizes.get(name)) is not None]
    return max(min(limits), sizes.get("min-") or 0) if limits else None


def removes(style):
    """True when these values take an element, and everything in it, off the page."""
    opacity = style.get("opacity", "")
    opacity = pixels(opacity) if percent(opacity) is None else percent(opacity) / 100
    return style.get("display") == "none" or (opacity is not None and opacity < 0.1)


def hides(style):
    """True when these values put the text of an element out of a visitor's sight."""
    def get(name):
        return style.get(name, "")

    def moved(*names):
        """How far the element is moved, in pixels. A percentage counts against it only from -100%."""
        total = 0.0
        for name in names:
            share = percent(get(name))
            if share is None:
                total += pixels(get(name)) or 0
            elif share > 0 or share <= -100:
                total += share * WINDOW_WIDTH / 100
        return total

    if removes(style) or get("content-visibility") == "hidden":
        return True
    if min(moved("left", "margin-left"), moved("top", "margin-top"), moved("text-indent")) <= -100 or (
            moved("left", "margin-left") >= 3000 or min(moved("right"), moved("bottom")) <= -1000):
        return True
    for name, values in (*re.findall(r"([a-z0-9]+)\(([^()]*)\)", get("transform")[:500]),
                         ("scale", get("scale").replace(" ", ",")), ("translate", get("translate").replace(" ", ","))):
        sizes = [size for size in map(pixels, values.split(",")) if size is not None]
        if name.startswith("scale") and any(abs(size) < 0.05 for size in sizes) or (
                name == "matrix" and sizes[:2] == [0, 0]) or (
                name.startswith("translate") and (any(size <= -WINDOW_WIDTH or size >= 3000 for size in sizes) or any(
                    (percent(value) or 0) <= -100 for value in values.split(",")))) or (
                name in ("rotatex", "rotatey") and values in ("90deg", "-90deg", "270deg", "-270deg")):
            return True
    if _CLIPPED.match(get("clip").replace(" ", "")) or _CLIPPED_PATH.match(get("clip-path")):
        return True
    if get("color") == "transparent" and "text" not in get("background-clip") + get("-webkit-background-clip"):
        return True
    if re.search("hidden|clip|auto|scroll", " ".join(map(get, ("overflow", "overflow-x", "overflow-y")))):
        width, height = shown_size(style, "width"), shown_size(style, "height")
        # Padding keeps a box of no height open. Responsive video boxes are made this way.
        padded = any((pixels(get(name)) or percent(get(name)) or 0) > 1 for name in ("padding-top", "padding-bottom"))
        return (width is not None and width <= 1) or (height is not None and height <= 1 and not padded)
    return False


_NO_ATTRIBUTES = {}


class Element:
    """One open tag, with what it passes on to the elements inside it."""

    __slots__ = ("tag", "attributes", "id", "classes", "starts_hiding", "absent", "gone", "unseen", "tiny", "not_rendered",
                 "foreign", "noscript", "heading", "lifted", "boxed", "full", "video")

    def __init__(self, tag, attributes, parent):
        self.tag = tag
        self.attributes = attributes or _NO_ATTRIBUTES
        self.id = re.sub(r"[^\w-]", "_", attributes.get("id", "")) if attributes else ""
        self.classes = re.sub(r"[^\w\s-]", "_", attributes.get("class", "")).split() if attributes else ()
        # Ways to be out of sight. An element inside can undo unseen and tiny for itself, and a frame
        # inside can still be on screen unless the element is absent.
        self.absent, self.gone, self.unseen, self.tiny = (
            parent.absent, parent.gone, parent.unseen, parent.tiny) if parent else (False, False, False, False)
        self.not_rendered = bool(parent and parent.not_rendered)
        self.foreign = bool(parent and parent.foreign)
        self.noscript = bool(parent and parent.noscript)
        self.heading = bool(parent and parent.heading)
        self.lifted = bool(parent and parent.lifted)  # laid over the page and not part of its flow
        self.boxed = bool(parent and parent.boxed)  # held by a positioned element that is part of the flow
        self.video = bool(parent and parent.video)  # inside a box of no height that padding keeps open, as for a video
        self.full = parent is None or parent.full  # until apply: percentage heights are shares of the window

    @property
    def hidden(self):
        return self.gone or self.unseen or self.tiny

    def fits(self, compound):
        tag, names, classes, tests = compound
        if tag not in ("*", self.tag) or any(name != self.id for name in names) or any(
                name not in self.classes for name in classes):
            return False
        for name, operator, wanted in tests:
            value = self.attributes.get(name)
            if value is None or not {
                "?": True, "": value == wanted, "~": wanted in value.split(), "^": value.startswith(wanted),
                "$": value.endswith(wanted), "*": wanted in value, "|": f"{value}-".startswith(f"{wanted}-"),
            }[operator]:
                return False
        return True

    def apply(self, style):
        """Take over what the winning style values say about sight and place. True when it lies over the page."""
        if self.tag in ("html", "body"):
            # A page that hides all of itself waits for a script. Nothing else can be on show meanwhile.
            style = {name: value for name, value in style.items() if name not in ("display", "opacity")}
        if "display" not in style and ("hidden" in self.attributes or "popover" in self.attributes or (
                self.tag == "dialog" and "open" not in self.attributes)):
            style["display"] = "none"
        self.starts_hiding = False
        if not style:
            self.full = False
            return False
        self.starts_hiding = hides(style)
        self.absent = self.absent or removes(style)
        self.gone = self.gone or self.starts_hiding
        if style.get("visibility") in ("hidden", "collapse", "visible"):
            self.unseen = style["visibility"] != "visible"
        size = style.get("font-size", "")
        letters = pixels(size) if percent(size) is None else percent(size) * 0.16
        # A share of the parent's size cannot make tiny text readable again.
        if letters is not None and (letters < 3 or not re.fullmatch(r"[\d.]+(?:em|ex|ch|%)", size)):
            self.tiny = letters < 3
        position = style.get("position", "")
        if position == "fixed":
            self.lifted, self.boxed, self.full = True, False, True
        elif position == "absolute" and not self.boxed:
            self.lifted = self.full = True
        elif position in ("relative", "sticky") and not self.lifted:
            self.boxed = True
        if position in ("relative", "sticky", "absolute", "fixed") and percent(style.get("height", "")) != 100:
            self.video = 0 < (percent(style.get("padding-bottom", "")) or percent(style.get("padding-top", "")) or 0) <= 100
        heights = [style.get(name, "") for name in ("height", "min-height")]
        window = any(map(_WINDOW_HEIGHT_UNIT.search, heights))
        stretched = position in ("fixed", "absolute") and all(
            style.get(side) and 0 in (pixels(style[side]), percent(style[side])) for side in ("top", "bottom"))
        self.full = window or any((pixels(height) or 0) > TALL_PIXELS for height in heights) or (
            self.full and (stretched or any((percent(height) or 0) >= 50 for height in heights)))
        return position == "fixed" or window or (self.full and self.lifted)


# Script redirects. Scripts are read and never run, so only plainly written ones are found.
_CHOSEN_EVENTS = re.compile(
    r"on(?:click|dblclick|auxclick|mousedown|mouseup|pointerdown|pointerup|key|touch|drag|drop|submit|change|input|select"
    r"|contextmenu|copy|cut|paste|reset)")
_SCRIPT_WORDS = re.compile(r"location|navigat|submit|click|_self|_top|_parent|http-equiv|iframe", re.I)
_SCRIPT_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|([\\/]))")
_SCRIPT_GLUE = re.compile(r"['\"`]\s*+\+\s*+['\"`]")
_LOCATION = (r"(?<![-\w])location['\"`]?\s*+\]?\s*+(?:=(?![=>])|(?:\.|\[\s*+['\"`])\s*+(?:(href|host|hostname)\s*+(?:['\"`]\s*+\])?"
             r"\s*+=(?![=>])|(?:replace|assign)\s*+(?:['\"`]\s*+\])?\s*+\())")
_SCRIPT_REDIRECT = re.compile(rf"(?:{_LOCATION}|\bnavigation\s*+\.\s*+navigate\s*+\()[\s(]*+['\"`]([^'\"`<>\s]{{1,500}})", re.I)
_SCRIPT_MOVES = re.compile(
    rf"{_LOCATION}|\bObject\s*+\.\s*+assign\s*+\(\s*+(?:\w+\s*+\.\s*+)?location\b|\bnavigation\s*+\.\s*+navigate\s*+\("
    r"|\.\s*+(?:submit|click)\s*+\(\s*+\)|\bopen\s*+\([^()]{0,1000}['\"`]_(?:self|top|parent)['\"`]|http-equiv", re.I)
_SCRIPT_NAMES = re.compile(r"(?<![\w-])([\w-]{1,100})['\"`]?\s*+[\])]*+\s*+\.\s*+(?:submit|click)\s*+\(\s*+\)")
_SCRIPT_COVER = re.compile(r"position\W{1,5}fixed|\d[dsl]?vh\b|\binset\b", re.I)
# An address that is only compared, searched for, loaded as a resource or printed as a link leads nobody away.
_SCRIPT_ADDRESS = re.compile(
    r"([!=]==?\s*+|\.\s*+(?:replace|indexOf|lastIndexOf|includes|startsWith|search|match|split)\s*+\(\s*+|\.\s*+src\s*+=\s*+"
    r"|(?<![.\w])(?:href|src|action)\s*+=\s*+\\?)?(?:['\"`]|\burl\s*+=\s*+)((?:https?:)?[\\/]{2}[^'\"`\s<>]{1,500})", re.I)
_SCRIPT_RESOURCE = re.compile(r"\.(?:js|css|png|jpe?g|gif|svg|webp|ico|woff2?|json|xml|mp4|pdf)(?:[?#]|\Z)", re.I)


def script_targets(script, named):
    """[(why, address)] for the places a script plainly sends the visitor to. named holds links and forms by id."""
    if not _SCRIPT_WORDS.search(script):
        return []

    def character(match):
        if match[4]:
            return match[4]
        code = int(match[1] or match[2] or match[3], 16)
        return chr(code) if code < 0x110000 else " "

    found = []
    script = _SCRIPT_GLUE.sub("", _SCRIPT_ESCAPE.sub(character, script))
    # Read with and without comments, because a comment mark inside a string would hide what follows.
    for text in dict.fromkeys((script, _COMMENT.sub("", script))):
        found += [("a script redirects to", ("//" if part in ("host", "hostname") else "") + address)
                  for part, address in _SCRIPT_REDIRECT.findall(text)]
        covers = re.search("iframe", text, re.I) and _SCRIPT_COVER.search(text)
        if covers or _SCRIPT_MOVES.search(text):
            found += [("a script that moves the visitor names", address) for before, address in _SCRIPT_ADDRESS.findall(text)
                      if covers or not (before or _SCRIPT_RESOURCE.search(address))]
        found += [("a script opens", named[name]) for name in _SCRIPT_NAMES.findall(text) if name in named]
    return list(dict.fromkeys(found))


class PageParser(HTMLParser):
    """Collects the title, headings, visible text, hidden text, links, scripts and frames."""

    def __init__(self, end, url="https://page.invalid/", depth=0):
        super().__init__(convert_charrefs=True)
        self._end = end
        self._work = 0
        self._url = url
        self._depth = depth
        self._styles = Styles(end)
        self._stack = []
        self._root = Element("", None, None)
        self._script = None  # the pieces of the script that is open now
        self._open = collections.Counter()
        # Hiding tags such as <b> that ended without </b>. A browser opens them again in what follows.
        self._reopened = collections.Counter()
        self._title = None
        self._in_title = False
        self._title_done = False
        self._frameset = False
        self._shown = 0  # characters of visible text so far
        self._base = None
        self.visible = []
        self.hidden = []  # searched for spam, never counted as evidence
        self.noscript = []
        self.headings = []
        self.resources = []
        self.links = []
        self.scripts = []  # inline script text and load handlers, each a list of pieces, never run
        self.named = {}  # links and forms by id, name and number, for scripts that open them
        self._forms = 0
        self.frames = []  # (address, lies over the page, fills its box)
        self.tall_frames = []  # long frames further down the page
        self.refresh = None

    @property
    def base(self):
        return resolve(self._base or "", self._url) or self._url

    def tick(self, amount):
        self._work += amount
        if self._work > 500:
            self._work = 0
            check_time(self._end)

    def read(self, markup):
        markup = browser_markup(markup)
        self._styles.read(markup)
        self.hidden += self._styles.generated
        for start in range(0, len(markup), 65536):
            check_time(self._end)
            self.feed(markup[start : start + 65536])
            # One tag with a million attributes would take a gigabyte. Long quoted values are fine.
            if len(self.rawdata) > 65536 and not self.cdata_elem and re.match("<[a-zA-Z]", self.rawdata) and (
                    len(_QUOTED.sub("", self.rawdata)) > 65536):
                raise TooMuch("the page holds a tag that is too long")
        self.close()

    def handle_starttag(self, tag, attrs):
        if self._in_title and tag != "title":
            return  # markup inside a title is text to a browser, never structure
        self.tick(1)
        attributes = {}
        for name, value in attrs:
            attributes.setdefault(name, value or "")  # the first duplicate wins, as in browsers
        if tag in _ENDS_FOREIGN:
            while self._stack and self._stack[-1].foreign:
                self._pop_to(-1)
        in_table = tag in _ONLY_IN_TABLE and not (self._stack and self._stack[-1].foreign)
        if in_table and self._find({"table"}, {"template"}) is None:
            return
        for ended, shields in _CLOSES.get(tag, ()):
            while any(map(self._open.__getitem__, ended)) and (at := self._find(ended, shields)) is not None:
                self._pop_to(at)
        if tag in ("a", "select") and self._open[tag]:  # neither can hold another one
            self.handle_endtag(tag)
            if tag == "select":
                return
        if tag in _HEADINGS and self._stack and self._stack[-1].tag in _HEADINGS:
            self._pop_to(-1)
        if in_table and (at := self._find(_TABLE_PARTS, ())) is not None:
            self._pop_to(at + 1, 0)
        parent = self._holder(tag)
        element = Element(tag, attributes, parent)
        style = self._styles.of(element, self._stack, self.tick)
        if tag in ("iframe", "object", "embed"):
            for side in ("width", "height"):
                style.setdefault(side, attributes.get(side, "").strip())
        over = element.apply(style)
        if tag == "frameset" and not self._open["body"] and not self._shown:
            self._frameset = True  # from here on a browser shows the frames and nothing else
        if tag in ("script", "iframe", "frame") and attributes.get("src"):
            self.resources.append(attributes["src"][:2000])
        if attributes and not parent.noscript and not parent.not_rendered:
            self._attributes(tag, attributes)
            if tag in ("iframe", "frame", "object", "embed") and not element.absent and not element.unseen:
                self._frame(tag, attributes, style, over, element)
        if tag == "script":
            # Data blocks such as application/ld+json are not scripts.
            runs = re.search(r"script|module|^\s*$", attributes.get("type", ""), re.I)
            self._script = [data_text(attributes.get("src", ""))]
            if runs and not parent.noscript and not parent.not_rendered:
                self.scripts.append(self._script)
        self._boundary(tag)
        if tag in _VOID or tag == "head":  # the first tag of the body ends the head, whatever </head> says
            return
        if tag == "form" and (self._open[tag] or (self._stack and self._stack[-1].tag in _TABLE_PARTS)):
            return  # a browser ignores it or closes it at once
        if tag == "title" and not element.foreign and not self._title_done and not element.not_rendered:
            self._in_title = True
            self._title = []
        element.gone = element.gone or tag in _FALLBACK
        element.absent = element.absent or (tag in _FALLBACK and tag != "object")
        element.not_rendered = element.not_rendered or (tag in _NOT_RENDERED and "shadowrootmode" not in attributes)
        element.foreign = (element.foreign or tag in _FOREIGN) and tag != "foreignobject"
        element.noscript = element.noscript or tag == "noscript"
        element.heading = element.heading or tag == "h1"
        self._stack.append(element)
        self._open[tag] += 1
        if len(self._stack) > 20_000:
            raise TooMuch("the page nests its tags too deeply")
        if tag in _RAW_TEXT:
            self.set_cdata_mode(tag)

    def set_cdata_mode(self, *args, **options):
        """Read on to the end tag as text. Inside SVG a browser reads tags as usual."""
        if not (self._stack and self._stack[-1].foreign):
            super().set_cdata_mode(*args, **options)

    def _find(self, tags, shields):
        """The place of the innermost open element with one of the tags, or None when a shield comes first."""
        for at in range(len(self._stack) - 1, -1, -1):
            name = self._stack[at].tag
            if name in tags:
                return at
            if name in shields:
                break
            self.tick(1)
        return None

    def _pop_to(self, at, ended=1):
        """End the open elements from this place on. The first one ended by itself, the others with it."""
        popped = self._stack[at:]
        del self._stack[at:]
        cell = False
        for number, element in enumerate(popped):
            self._open[element.tag] -= 1
            cell = cell or element.tag in _CELLS
            if number >= ended and element.starts_hiding and element.tag in _FORMATTING and not cell:
                self._reopened[element.tag] += 1

    def _holder(self, tag=""):
        """The element that new content goes into. A browser moves stray content in front of its table."""
        top = self._stack[-1] if self._stack else self._root
        if top.tag in _TABLE_PARTS and tag not in _IN_TABLE and not top.foreign:
            at = self._find({"table"}, ())
            return self._stack[at - 1] if at else self._root
        return top

    def _attributes(self, tag, attributes):
        """What an element says or does through its attributes."""
        if tag == "base" and self._base is None and "href" in attributes:
            self._base = attributes["href"][:2000]
        elif tag == "meta" and attributes.get("http-equiv", "").strip().lower() == "refresh":
            found = parse_refresh(attributes.get("content"))
            # Browsers follow the one with the shortest delay, and the last of equal ones.
            if found and (self.refresh is None or found[0] <= self.refresh[0]):
                self.refresh = found[0], found[1] and resolve(found[1], self.base)
        elif tag == "meta" and re.search(
                "description|title|keywords", attributes.get("name", "") + attributes.get("property", ""), re.I):
            self.hidden += (" ", attributes.get("content", ""), " ")
        address = attributes.get("action" if tag == "form" else "href", "")[:2000]
        if tag in ("a", "area", "form") and address:
            if tag != "form":
                self.links.append(address)
            else:
                self.named.setdefault(str(self._forms), address)
            for name in ("id", "name"):
                if attributes.get(name):
                    self.named.setdefault(attributes[name], address)
        self._forms += tag == "form"
        for name in ("alt", "title", "aria-label", "placeholder"):
            if attributes.get(name):
                self.hidden += (" ", attributes[name], " ")
        if tag == "input" and attributes.get("type", "").lower() in ("button", "submit", "reset"):
            self.hidden += (" ", attributes.get("value", ""), " ")
        self.scripts += ([value] for name, value in attributes.items()
                         if name.startswith("on") and value and not _CHOSEN_EVENTS.match(name))

    def _frame(self, tag, attributes, style, over, element):
        """Note another page shown inside this one, and whether it lies over the text."""
        size = style.get("height", "")
        # Some values that hide text do nothing to a frame.
        idle = {"color", "text-indent", "content-visibility", "overflow", "overflow-x", "overflow-y"}
        if style.get("position", "static") == "static":
            idle |= {"left", "right", "top", "bottom", "clip"}
        if tag != "frame" and (hides({name: value for name, value in style.items() if name not in idle}) or any(
                (shown := shown_size(style, side)) is not None and shown <= 1 for side in ("width", "height"))):
            return
        address = attributes.get("data" if tag == "object" else "src") or attributes.get("data-src", "")
        over = over or self._frameset or element.full and self._shown < EMPTY_PAGE_CHARS
        box = percent(size) == 100 and not element.video
        script = re.match(r"\s*javascript:(.*)", address, re.I | re.S)
        if script:
            self.scripts.append([unquote(script[1])])
        inside = attributes.get("srcdoc") or data_text(address)
        if inside and tag != "frame":
            self._embedded(inside, over, box)
        elif address and not script:
            address = resolve(address[:2000], self.base)
            self.frames.append((address, over, box))
            if element.full and not over:
                self.tall_frames.append(address)

    def _embedded(self, markup, over, box):
        """Read a page that is written inside this one."""
        if self._depth >= 3:
            raise TooMuch("the page nests frames too deeply")
        inner = PageParser(self._end, self.base, self._depth + 1)
        inner.read(markup)
        self.hidden += (" ", inner.title, " ", *inner.visible, " ", *inner.hidden, " ")
        self.links += inner.links
        self.resources += inner.resources
        self.scripts += inner.scripts
        self.frames += [(address, over and (lies_over or fills), box and (lies_over or fills))
                        for address, lies_over, fills in inner.frames]
        if inner.refresh and inner.refresh[1]:
            self.frames.append((inner.refresh[1], over, box))

    def handle_startendtag(self, tag, attrs):
        foreign = (self._stack[-1].foreign if self._stack else False) or tag in _FOREIGN
        self.handle_starttag(tag, attrs)  # outside SVG a browser ignores the slash
        if foreign and tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if self._in_title:
            if tag != "title":
                return
            self._in_title = False
            self._title_done = True
        while tag == "p" and self._stack and self._stack[-1].foreign:
            self._pop_to(-1)
        if tag in _HEADINGS and not self._open[tag]:  # </h2> ends an <h1> too
            tag = next((name for name in _HEADINGS if self._open[name]), tag)
        if not self._open[tag] or tag in ("body", "html"):  # what follows </body> is still in the body
            self._reopened[tag] = max(0, self._reopened[tag] - 1)
            return
        at = self._find({tag}, _TABLE_SCOPE - {tag} if tag in _IN_TABLE else _LIST_SCOPE if tag == "li" else _SCOPE)
        if at is None:
            return
        self._boundary(tag)
        if tag not in _INLINE or all(element.tag in _INLINE for element in self._stack[at:]):
            self._pop_to(at)
        elif tag in _FORMATTING:  # </b> or </span> never ends a block that was opened inside it
            del self._stack[at]
            self._open[tag] -= 1
            for element in self._stack[at:]:
                element.absent = False  # a frame in that block is on screen from here on

    def _boundary(self, tag):
        mark = _JOIN if tag in _INLINE else " "
        for bucket in (self.visible, self.hidden, self.noscript, self.headings):
            if bucket and bucket[-1] is not mark:
                bucket.append(mark)

    def handle_data(self, data):
        if self._in_title:
            self._title.append(data)
            return
        element = self._holder()
        if element.tag == "script" and self._script is not None:
            self._script.append(data)
        elif element.tag == "textarea":
            self.hidden.append(data)
        if element.not_rendered or element.tag == "title":
            return
        if element.noscript:
            self.resources += _SOURCE.findall(data)
            self.noscript.append(html.unescape(re.sub(r"<[^<>]*>", " ", data)))
        elif element.hidden or self._frameset or any(self._reopened.values()) or (
                element.foreign and not (self._open["text"] or self._open["math"])) or (
                bool(self._open["select"]) != bool(self._open["option"])):
            self.hidden.append(data)
        else:
            self.visible.append(data)
            self._shown += len(data.strip())
            if element.heading:
                self.headings.append(data)

    @property
    def title(self):
        return "".join(self._title or [])


_NORMALIZE = {c: None for c in (
    0xAD, 0x61C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x3164, 0xFEFF, 0xFFA0,
    *range(0x300, 0x370),  # marks that found no letter to combine with, as in crossed-out text
    *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2070), *range(0xFE00, 0xFE10),
)}
_NORMALIZE |= dict.fromkeys((0x2018, 0x2019, 0x02BB, 0x02BC), "'")
_NORMALIZE |= dict.fromkeys(range(0x2010, 0x2016), "-")
# Cyrillic and Greek letters that look like Latin ones, in that order.
_NORMALIZE |= str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04bb\u051b\u051d\u04cf"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0423\u0425\u0406\u0408\u0405"
    "\u03bf\u03b1\u03bd\u03c1\u03b9\u03ba\u03c5\u03c7\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
    "aeopcyxijsdhqwl" "ABEKMHOPCTYXIJS" "oavpikuxABEZHIKMNOPTYX")
_NORMALIZE |= str.maketrans(  # small capitals
    "\u1d00\u0299\u1d04\u1d05\u1d07\ua730\u0262\u029c\u026a\u1d0a\u1d0b\u029f\u1d0d\u0274\u1d0f\u1d18\u0280\ua731\u1d1b"
    "\u1d1c\u1d20\u1d21\u028f\u1d22", "abcdefghijklmnoprstuvwyz")


def clean(text):
    """Collapse whitespace, unify quotes and dashes, drop characters that hide word breaks."""
    # U+FDFA alone becomes 18 characters, so it is dropped before it can multiply a page.
    text = unicodedata.normalize("NFKC", text.replace("\ufdfa", " ")).translate(_NORMALIZE)
    if not text.isprintable():
        text = "".join(c if c.isprintable() else " " for c in text)
    return " ".join(text.split())


def clean_long(text, limit=None):
    """(clean text, whether some was left out). One call to clean() on a long text would hold up every
    other thread for seconds, and some characters become many, so the work is done in pieces."""
    pieces, size, start = [], 0, 0
    while start < len(text) and (limit is None or size <= limit):
        gap = _GAP.search(text, start + 50_000, start + 60_000)
        end = gap.end() if gap else start + 60_000
        pieces += (clean(text[start:end]), " " if gap else "")
        size += len(pieces[-2]) + 1
        start = end
    text_left = start < len(text)
    joined = "".join(pieces).strip()
    return joined[:limit], text_left or len(joined[:limit]) < len(joined)


class Text:
    """Text searched two ways, because inline tags may or may not separate words."""

    def __init__(self, parts, squeeze=False, limit=None):
        raw = "".join(parts)
        self.tight, cut = clean_long(raw.replace(_JOIN, ""), limit)
        spaced, cut_again = clean_long(raw.replace(_JOIN, " "), limit) if _JOIN in raw else (self.tight, cut)
        self.cut = cut or cut_again
        self.cased = (self.tight, spaced)
        self.forms = (self.tight.casefold(), spaced.casefold())
        # PDFs place glyphs, not words, so spaces inside words are common there.
        self.squeezed = self.forms[0].replace(" ", "") if squeeze else ""

    @functools.cached_property
    def words(self):
        """Every word in the text. A phrase is looked for only when all of its words are here."""
        return set().union(*(re.findall(r"\w+", form) for form in dict.fromkeys(self.forms)))

    def count(self, term, masks=(), limit=1000):
        """How often the term is used, up to limit. Masks are longer phrases that do not count."""
        term = _folded(term)
        best = 0
        if self.words.issuperset(_words(term)):
            for form in dict.fromkeys(self.forms):
                for mask in masks:
                    form = form.replace(mask, " ")
                best = max(best, _occurrences(form, term, limit))
        squeezed = term.replace(" ", "")
        if self.squeezed and len(squeezed) >= 8:  # shorter words would match by accident
            form = self.squeezed
            for mask in masks:
                form = form.replace(mask.replace(" ", ""), " ")
            best = max(best, form.count(squeezed))
        return best

    def mentions(self, terms):
        """How often any of the terms is used. Terms side by side, as in "nurse aide registry", are one mention."""
        choice = "|".join(re.escape(_folded(term)) for term in sorted(terms, key=len, reverse=True))
        pattern = re.compile(rf"(?<!\w)(?:{choice})(?!\w)(?:\W++(?:{choice})(?!\w))*+")
        return max(sum(1 for _ in itertools.islice(pattern.finditer(form), 1000)) for form in dict.fromkeys(self.forms))

    def contains(self, needle):
        return any(needle in form for form in self.forms)

    def __len__(self):
        return len(self.tight)


@functools.lru_cache(maxsize=2048)
def _folded(term):
    return clean(term).casefold()


def _separated(term):
    """Thai, Chinese, Japanese and Korean do not put spaces between words."""
    return term[0] < "\u0e00"


@functools.lru_cache(maxsize=2048)
def _words(term):
    return frozenset(re.findall(r"\w+", term)) if _separated(term) else frozenset()


def _occurrences(form, term, limit):
    """Count the term as whole words. str.find is many times faster than a pattern on a long page."""
    count, start = 0, form.find(term)
    while start >= 0 and count < limit:
        end = start + len(term)
        count += not (_separated(term) and re.search(r"\w", form[max(0, start - 1) : start] + form[end : end + 1]))
        start = form.find(term, end)
    return count


class Content:
    """What Page and Document share. A document has no scripts, links or frames."""

    resources = links = frames = tall_frames = script_targets = ()
    refresh = None
    base = "https://page.invalid/"
    problem = None  # why the text cannot be judged
    locked = False
    end = float("inf")  # the CPU time of this thread at which work on the page stops

    @property
    def complete(self):
        return self.problem is None


class Page(Content):
    def __init__(self, markup, parse_seconds=PARSE_SECONDS, url="https://page.invalid/"):
        # CPU time of this thread, so a busy neighbour cannot use up the allowance.
        self.end = time.thread_time() + parse_seconds
        parser = PageParser(self.end, url)
        self.script_targets = []
        try:
            parser.read(markup)
            for script in parser.scripts:
                check_time(self.end)
                self.script_targets += script_targets("".join(script), parser.named)
        except TooMuch as exc:
            self.problem = str(exc)
        self.title = clean(parser.title[:5000])[:300]
        self.titles = Text([self.title])
        self.visible = Text(parser.visible, limit=MAX_PAGE_TEXT)
        self.hidden = Text(parser.hidden, limit=MAX_PAGE_TEXT)
        self.noscript = Text(parser.noscript, limit=MAX_PAGE_TEXT)
        self.heading = Text(parser.headings, limit=MAX_PAGE_TEXT)
        self.headline = Text([self.title, " | ", self.heading.tight[:1000]])
        if self.problem is None and any(text.cut for text in (self.visible, self.hidden, self.noscript)):
            self.problem = f"the page holds more than {MAX_PAGE_TEXT} characters of text"
        self.resources = [r.lower() for r in parser.resources]
        self.links, self.frames, self.tall_frames = parser.links, parser.frames, parser.tall_frames
        self.refresh, self.base = parser.refresh, parser.base


class Document(Content):
    """The text of a PDF or a plain text file, with the same interface as Page."""

    def __init__(self, text, titles=(), squeeze=True, complete=True, seconds=PARSE_SECONDS):
        self.end = time.thread_time() + seconds
        titles = [t for t in map(clean, titles) if t]
        self.problem = None if complete else "the document took too long to read"
        self.title = titles[0][:300] if titles else ""
        self.visible = Text([text], squeeze)
        self.hidden = self.noscript = self.heading = Text([])
        self.headline = self.titles = Text([" | ".join(titles)[:5000]], squeeze)


_PDF_STREAM = re.compile(rb"(?<!end)stream\r?\n")
_PDF_TITLE = re.compile(rb"/Title\s*(\((?:[^()\\]|\\.|\([^()]*+\))*+\)|<[0-9A-Fa-f\s]*+>)", re.S)
# The closing bracket is optional: an open string is consumed once instead of being
# tried again from every bracket inside it, which took quadratic time.
_PDF_TOKEN = re.compile(
    rb"(?P<text>\((?:[^()\\]|\\.|\([^()]*+\))*+\)?|<[0-9A-Fa-f\s]*+>)"
    rb"|(?P<kern>-\d{3,})|(?P<move>\bT[dDm*]|\bET\b|['\"])", re.S)
_PDF_ESCAPE = re.compile(rb"\\([0-7]{1,3}|\r\n|.)", re.S)
_PDF_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b" ", b"f": b" ", b"\n": b"", b"\r": b"", b"\r\n": b""}
_PDF_CMAP_ITEM = re.compile(rb"<([0-9A-Fa-f\s]*+)>|(\[)|(\])")


def _pdf_string(token):
    """(bytes, was_hex) for a PDF string in either notation."""
    if token[:1] == b"<":
        digits = re.sub(rb"\s", b"", token[1:-1])
        return bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode()), True

    def unescape(match):
        code = match.group(1)
        if code[:1].isdigit():
            return bytes([int(code, 8) & 0xFF])
        return _PDF_ESCAPES.get(code, code)

    return _PDF_ESCAPE.sub(unescape, token[1:].removesuffix(b")")), False


def _ascii85(data, room):
    """Undo ASCII85Decode, which many report tools wrap around a compressed stream."""
    data = bytes(data).partition(b"~>")[0].strip().removeprefix(b"<~")
    if data.count(b"z") * 4 > room:  # one "z" stands for four bytes
        return b""
    try:
        return base64.a85decode(data, ignorechars=b"\0\t\n\f\r ")
    except ValueError:
        return b""


def _pdf_label(token):
    raw, _ = _pdf_string(token)
    return raw[2:].decode("utf-16-be", "replace") if raw[:2] == b"\xfe\xff" else raw.decode("cp1252", "replace")


def _pdf_target(raw):
    """The text for one code. Real tables map a code to a letter or a short ligature."""
    return unicodedata.normalize("NFKC", raw[:16].decode("utf-16-be", "replace"))[:8]


def _pdf_cmap(data, room):
    """({(code width, code): text}, room left) from a ToUnicode table.

    room is the number of codes that may still be read. It counts work, not entries,
    because a table may map the same range again and again.
    """
    table = {}
    for block in data.split(b"beginbf")[1:]:
        values, group = [], None  # hex strings, or lists of them inside [ ]
        for item in _PDF_CMAP_ITEM.finditer(block.partition(b"endbf")[0]):
            if item.group(2):
                group = []
            elif item.group(3):
                values.append(group or [])
                group = None
            else:
                (values if group is None else group).append(_pdf_string(b"<" + item.group(1) + b">")[0])
        step = 2 if block.startswith(b"char") else 3
        for start in range(0, len(values) - step + 1, step):
            low, high, target = values[start], values[start + step - 2], values[start + step - 1]
            if not isinstance(low, bytes) or not isinstance(high, bytes) or max(len(low), len(high)) > 4:
                continue
            first = int.from_bytes(low, "big")
            count = max(0, min(int.from_bytes(high, "big") - first + 1, room))
            room -= count
            text = _pdf_target(target) if isinstance(target, bytes) else ""
            for offset in range(count):
                if isinstance(target, list):
                    if offset >= len(target):
                        break
                    text = _pdf_target(target[offset])
                elif offset and text:
                    text = text[:-1] + chr(min(ord(text[-1]) + 1, 0x10FFFF))
                table[len(low), first + offset] = text
    return table, room


def read_pdf(data, seconds=PARSE_SECONDS, max_decoded=MAX_DECODED_BYTES):
    """Pull searchable text from a PDF without a PDF library.

    This is an evidence search, not a renderer. Content streams are inflated under
    a hard cap. Strings are read as plain text and again through every ToUnicode
    table in the file, because working out which font uses which table would need a
    full PDF parser. The wrong table gives noise. Noise does not spell a state name.
    """
    end = time.thread_time() + seconds
    room = max_decoded
    codes = MAX_PDF_CODES
    complete = True
    # An encrypted file yields only noise. It needs a person and a pinned_documents entry.
    encrypted = b"/Encrypt" in data
    contents, tables, titled = [], [], [] if encrypted else [data]
    view = memoryview(data)
    stop = 0
    for match in () if encrypted else _PDF_STREAM.finditer(data):
        if room <= 0 or time.thread_time() > end:
            complete = False
            break
        if match.start() < stop:  # inside the previous stream
            continue
        header = data[max(0, match.start() - 2048) : match.start()]
        header = header[header.rfind(b" obj") + 1 :]
        stop = data.find(b"endstream", match.end())
        stop = len(data) if stop < 0 else stop
        if b"/Image" in header or b"/Length1" in header or b"/FontFile" in header:
            continue
        stream, wrapped = view[match.end() : stop], b"/ASCII85Decode" in header or b"/A85" in header
        if wrapped:
            stream = _ascii85(stream, room)
        if b"/FlateDecode" in header or b"/Fl " in header:
            try:
                stream = zlib.decompressobj().decompress(stream, room)
            except zlib.error:
                continue
        elif b"/Filter" in header and not wrapped:
            continue
        else:
            stream = bytes(stream[:room])
        room -= len(stream)
        if b"beginbfchar" in stream or b"beginbfrange" in stream:
            if len(tables) < 40:
                table, codes = _pdf_cmap(stream, codes)
                tables.append(table)
        elif b"/ObjStm" in header:
            titled.append(stream)
        elif b"Tj" in stream or b"TJ" in stream:
            contents.append(stream)

    pieces = []  # bytes to decode, or a plain space
    for stream in contents:
        if time.thread_time() > end:
            complete = False
            break
        for token in _PDF_TOKEN.finditer(stream):
            pieces.append(_pdf_string(token["text"])[0] if token["text"] else " ")
        pieces.append(" ")
    texts = ["".join(p if isinstance(p, str) else p.decode("cp1252", "replace") for p in pieces)]
    left = MAX_PDF_TEXT_CHARS - len(texts[0])
    for table in tables:
        if left <= 0 or time.thread_time() > end:
            break
        width = max((key[0] for key in table), default=1)
        reading = []
        for p in pieces:
            reading.append((p if isinstance(p, str) else "".join(
                table.get((width, int.from_bytes(p[i : i + width], "big")), "") for i in range(0, len(p), width)))[:left])
            left -= len(reading[-1])
        texts.append("".join(reading))
    complete = complete and left > 0 and time.thread_time() <= end
    titles = [_pdf_label(m.group(1)) for blob in titled for m in list(_PDF_TITLE.finditer(blob))[:200]]
    document = Document(" \n ".join(texts), titles, complete=complete)
    document.locked = encrypted
    return document


# Labels as browsers read them, with the Python codec for each.
_CHARSETS = {
    label: codec for codec, labels in {
        "utf-8": "utf-8 utf8 unicode-1-1-utf-8", "utf-16-le": "utf-16 utf-16le", "utf-16-be": "utf-16be",
        "cp1252": "windows-1252 cp1252 x-cp1252 iso-8859-1 iso8859-1 iso_8859-1 iso88591 latin1 l1 us-ascii ascii",
        "cp1250": "windows-1250 cp1250 x-cp1250", "iso8859-2": "iso-8859-2 iso8859-2 latin2 l2",
        "cp1251": "windows-1251 cp1251 x-cp1251", "iso8859-5": "iso-8859-5 iso8859-5 cyrillic",
        "koi8-r": "koi8-r koi8 koi koi8_r", "koi8-u": "koi8-u koi8-ru", "cp1253": "windows-1253 cp1253",
        "iso8859-7": "iso-8859-7 iso8859-7 greek", "cp1254": "windows-1254 cp1254 iso-8859-9 iso8859-9 latin5 l5",
        "cp1255": "windows-1255 cp1255", "iso8859-8": "iso-8859-8 iso8859-8 iso-8859-8-i hebrew",
        "cp1256": "windows-1256 cp1256", "iso8859-6": "iso-8859-6 iso8859-6 arabic", "cp1257": "windows-1257 cp1257",
        "cp1258": "windows-1258 cp1258", "cp874": "windows-874 tis-620 iso-8859-11 iso8859-11 dos-874",
        "iso8859-15": "iso-8859-15 iso8859-15 latin9 l9", "mac-roman": "macintosh mac x-mac-roman",
        "gb18030": "gb18030 gbk gb2312 gb_2312 gb_2312-80 x-gbk chinese", "big5hkscs": "big5 big5-hkscs cn-big5 x-x-big5",
        "cp932": "shift_jis shift-jis sjis x-sjis ms_kanji windows-31j ms932", "euc_jp": "euc-jp x-euc-jp",
        "iso2022_jp": "iso-2022-jp", "cp949": "euc-kr euckr ks_c_5601-1987 ksc5601 ksc_5601 korean windows-949",
    }.items() for label in labels.split()
}
_CHARSET_IN_PAGE = re.compile(rb"<(?:meta\b[^<>]*?|\?xml\b[^<>]*?en)c(?:harset|oding)\s*=\s*[\"']?\s*([\w.:-]+)", re.I)


def decode_body(body, headers):
    """(text, problem). Read with a listed character set, so a page cannot select an unusual one."""
    for mark, codec in ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
        if body.startswith(mark):
            return body[len(mark) :].decode(codec, "replace"), None
    label = (headers.get_content_charset() or "").strip(" \"'")
    codec = _CHARSETS.get(label)
    inside = _CHARSET_IN_PAGE.search(body[:1024])
    if codec is None and inside:
        label = inside[1].decode("ascii").lower()
        codec = _CHARSETS.get(label)
        if codec and codec.startswith("utf-16"):  # a page that could be read this far is not UTF-16
            codec = "utf-8"
    if codec:
        return body.decode(codec, "replace"), None
    if label:
        return body.decode("cp1252", "replace"), f"the character set {label[:40]!r} is not one this checker reads"
    try:
        return body.decode("utf-8"), None
    except UnicodeDecodeError:
        # Western text has a few letters outside ASCII. A text full of them is something else.
        foreign = len(body) - len(body.translate(None, bytes(range(128, 256))))
        return body.decode("cp1252", "replace"), (
            "the page does not say which character set it uses" if foreign * 5 > len(body) else None)


def host_matches(host, suffixes):
    return any(host == s or host.endswith("." + s) for s in suffixes)


def find_own_name_for_sale(page, final_host):
    """The words that offer the page's own host name, or None. A subdomain is sold with the name it
    belongs to, so for a.b.org the page is searched for a.b.org and for b.org."""
    labels = canonical_host(final_host).split(".")
    names = [".".join(labels[at:]) for at in range(len(labels) - 1)]
    for phrase in (f"{name} {offer}" for name in names for offer in SALE_OFFERS):
        for form in dict.fromkeys((*page.headline.forms, *page.visible.forms, *page.hidden.forms)):
            at = form.find(phrase)
            while at >= 0:
                check_time(page.end)
                end = at + len(phrase)
                if not (OTHER_SALE.search(form[max(0, at - 80) : at]) or re.match(r"\w", form[end : end + 1])):
                    return phrase
                at = form.find(phrase, end)
    return next((f"buy {name}" for name in names if page.headline.count(f"buy {name}", limit=1)), None)


def find_reject_signal(page, final_host=""):
    """(why, cause) when the page looks parked, for sale or injected with spam, or None.

    The cause is what a confirmed_urls entry would have to cover. It is empty unless the
    words could be an official notice on a government host.
    """
    if host_matches(final_host, PARKING_HOSTS):
        return f"the link ends at a domain parking service ({final_host})", ""
    for source_host in {link_host(source, page.base) for source in set(page.resources)}:
        if host_matches(source_host, PARKING_HOSTS):
            return f"the page loads a domain parking service ({source_host})", ""
    for path in PARKING_PATHS:
        if any(path in source for source in page.resources):
            return f"the page loads a domain parking service ({path})", ""
    offer = find_own_name_for_sale(page, final_host)
    if offer:
        return f"parked or for sale: the page says {offer!r}", ""
    short = len(page.visible) < SHORT_PAGE_CHARS
    official = is_government(final_host)

    def uses(phrase, *places):
        """How often the page uses the phrase. Ordinary phrases that contain it do not count."""
        check_time(page.end)
        masks = WEAK_MASKS if phrase in WEAK_PHRASES else PARKED_MASKS if phrase in PARKED else ()
        return sum(place.count(phrase, masks, SPAM_REPEATS) for place in places)

    def verdict(label, where, phrases):
        cause = ""
        if official and DECISIVE_PHRASES.isdisjoint(phrases):
            # The entry has to name every phrase, so a phrase that is new later is not covered.
            everything = [p for _, group in SPAM_GROUPS for p in group if uses(p, page.headline, page.visible, page.hidden)]
            everything += [p for p in PARKED_PHRASES if uses(p, page.headline, page.visible, page.hidden)]
            if DECISIVE_PHRASES.isdisjoint(everything):
                cause = "wording " + ", ".join(sorted({*everything, *phrases}))
        return f"{label}: {where} {', '.join(map(repr, phrases[:4]))}", cause

    parked = [p for p in PARKED_PHRASES if uses(p, page.headline)]
    if parked:
        return verdict("parked or for sale", "title or heading says", parked)
    parked = [p for p in PARKED_PHRASES if uses(p, page.visible, page.hidden)]
    if len(parked) >= 2 or (parked and short):
        return verdict("parked or for sale", "page says", parked)

    for label, phrases in SPAM_GROUPS:
        headline = [p for p in phrases if p not in SUPPORTING_PHRASES and uses(p, page.headline)]
        if headline:
            return verdict(label, "title or heading says", headline)
        counts = {p: n for p in phrases if (n := uses(p, page.visible, page.hidden))}
        weak = {p.removesuffix("s"): p for p in counts if p in WEAK_PHRASES}  # "casino" and "casinos" are one word
        strong = {p: n for p, n in counts.items() if p not in WEAK_PHRASES | SUPPORTING_PHRASES}
        if strong:
            strong |= {p: n for p, n in counts.items() if p in SUPPORTING_PHRASES}
        if len(strong) >= 2 or sum(strong.values()) >= SPAM_REPEATS or (strong and short) or (
                not DECISIVE_PHRASES.isdisjoint(strong)):
            return verdict(label, "page says", list(strong))
        if len(weak) >= WEAK_PHRASES_TOGETHER:
            return verdict(label, "page says", list(weak.values()))
    spam = find_spam_links(page, final_host)
    return spam and verdict(*spam)


def find_spam_links(page, final_host):
    """Links with harmless words whose targets are spam. The site's own links do not count."""
    addresses = list(dict.fromkeys(page.links))
    words = [re.sub(r"[\W_]+", " ", unquote(address)).casefold() for address in addresses]
    everything = "\n".join(words)
    starts = list(itertools.accumulate((len(text) + 1 for text in words), initial=0))
    hits, phrases = {}, []
    for phrase in map(_folded, LINK_PHRASES):
        check_time(page.end)
        at = everything.find(phrase)
        while at >= 0:
            end = at + len(phrase)
            if not (_separated(phrase) and re.search(r"\w", everything[max(0, at - 1) : at] + everything[end : end + 1])):
                line = bisect.bisect_right(starts, at) - 1
                host = link_host(addresses[line], page.base)
                if host and not host_matches(host, (canonical_host(final_host), "page.invalid")):
                    hits[line] = host
                    phrases.append(phrase)
                    if phrase in DECISIVE_PHRASES or len(hits) >= SPAM_LINKS:
                        return "spam links", f"{len(hits)} link targets, the first at {next(iter(hits.values()))}, use", list(
                            dict.fromkeys(phrases))
                end = starts[line + 1]  # one phrase in one link is enough
            at = everything.find(phrase, end)
    return None


def foreign_script_share(text):
    """The share of letters that are not Latin, after look-alike letters were folded."""
    letters = sum(map(str.isalpha, text))
    return sum(1 for _ in _NOT_LATIN.finditer(text)) / letters if letters else 0.0


def find_waf(status, headers, page, named=False):
    """Name the vendor if this is a refusal or a challenge. It is never solved.

    named means that the page shows its state and subject, which a challenge page does not.
    """
    if status in WAF_STATUSES_EXCLUDED:
        return None
    if headers.get("cf-mitigated"):
        return "Cloudflare"
    if headers.get("x-amzn-waf-action"):
        return "AWS WAF"
    if page is not None:
        title = page.title.casefold()
        for vendor, pattern in WAF_HEADLINES:
            if pattern.search(title):
                return vendor
        # Real pages can use these words, so they count only on a short page.
        if len(page.visible) < SHORT_PAGE_CHARS and not named:
            for vendor, phrase in WAF_TEXT:
                if page.visible.contains(phrase) or page.noscript.contains(phrase):
                    return vendor
        if len(page.visible) < 200:
            for vendor, marker in WAF_RESOURCES:
                if any(marker in source for source in page.resources):
                    return vendor
    return "unidentified" if status in (403, 429) else None


def find_soft_404(page, final_path, named=False):
    """(why, cause) when the page says that it is missing, or None. The cause is empty unless the
    words are only in the text of a page that names its state and subject, as in a notice about a move."""
    if SOFT_404_PATH.search(final_path.split("?", 1)[0]):
        return f"the link ends at an error page ({final_path[:80]})", ""
    for label, text in (("title", page.title.casefold()), ("heading", page.heading.tight.casefold()[:300])):
        # A title such as "Page not found | Nebraska DHHS" is split on separators.
        for piece in (text, *re.split(r"\s[|:\u00bb-]\s", text)):
            if SOFT_404_HEADLINES.search(piece):
                return f"HTTP 200 but the {label} says {piece[:80]!r}", ""
    if len(page.visible) < SHORT_PAGE_CHARS and SOFT_404_BODY.search(page.visible.forms[1]):
        return "HTTP 200 but the page says the content is missing", "missing_page_words" if named else ""
    return None


# --- Policy -------------------------------------------------------------------

def canonical_host(host):
    return host.removeprefix("www.")


def is_government(host):
    return bool(host_owner(host)) or host.endswith((".gov", ".mil"))


def settles(covers, cause):
    """True when a confirmed_urls entry names everything that is in the way."""
    kind, _, names = cause.partition(" ")
    covered, _, confirmed = covers.partition(" ")
    return bool(cause) and kind == covered and set(names.split(", ")) <= set(confirmed.split(", "))


def is_fresh(day):
    """A person's confirmation counts for a limited time. One day ahead allows for time zones."""
    age = datetime.datetime.now(datetime.UTC).date() - datetime.date.fromisoformat(day)
    return -1 <= age.days <= CONFIRMATION_DAYS


class Policy:
    """scripts/link_policy.json, validated strictly so that a typo cannot loosen it."""

    SECTIONS = ("official_hosts", "publisher_hosts", "denied_hosts", "waf_gated_urls", "url_overrides",
                "pinned_documents", "confirmed_urls")

    def __init__(self, raw):
        if not isinstance(raw, dict):
            raise ConfigError("the policy must be a JSON object")
        unknown = set(raw) - set(self.SECTIONS) - {"about"}
        if unknown:
            raise ConfigError(f"unknown policy sections: {', '.join(sorted(unknown))}")
        self.official = self._hosts(raw, "official_hosts", {"states", "evidence", "confirmed"})
        self.publisher = self._hosts(raw, "publisher_hosts", {"fields", "max_connections"})
        self.denied = dict(HARD_DENIED_HOSTS)
        self.denied.update({h: e["reason"] for h, e in self._hosts(raw, "denied_hosts", set()).items()})
        self.waf = self._urls(raw, "waf_gated_urls", {"declared_on"})
        self.overrides = self._urls(raw, "url_overrides", {"identity_any", "terms_any"})
        self.documents = self._urls(raw, "pinned_documents", {"sha256", "confirmed_on"})
        self.confirmed = self._urls(raw, "confirmed_urls", {"covers", "confirmed_on"})

        for host, entry in self.official.items():
            states = entry["states"]
            if not isinstance(states, list) or not states or not set(states) <= set(STATE_NAMES):
                raise ConfigError(f"official_hosts {host}: states must be a list of known abbreviations")
            evidence = entry["evidence"]
            if not isinstance(evidence, list) or not evidence or not all(
                str(link).startswith("https://") for link in evidence
            ):
                raise ConfigError(f"official_hosts {host}: evidence must be a list of https URLs")
            sources = [link_host(link) for link in evidence]
            if not any(map(is_government, sources)) or any(host_matches(source, (host,)) for source in sources):
                raise ConfigError(f"official_hosts {host}: evidence needs a government page and never the host itself")
            if not isinstance(entry["confirmed"], bool):
                raise ConfigError(f"official_hosts {host}: confirmed must be true or false")
        for host, entry in self.publisher.items():
            if not isinstance(entry["fields"], list) or not entry["fields"] or "boards" in entry["fields"]:
                raise ConfigError(f"publisher_hosts {host}: fields must be a list and can never include boards")
            if not isinstance(entry["max_connections"], int) or not 1 <= entry["max_connections"] <= 8:
                raise ConfigError(f"publisher_hosts {host}: max_connections must be 1 to 8")
        for section, key, entries in (("waf_gated_urls", "declared_on", self.waf),
                                      ("pinned_documents", "confirmed_on", self.documents),
                                      ("confirmed_urls", "confirmed_on", self.confirmed)):
            for url, entry in entries.items():
                try:
                    datetime.date.fromisoformat(entry[key])
                except (TypeError, ValueError):
                    raise ConfigError(f"{section} {url}: {key} must be a YYYY-MM-DD date") from None
        for url, entry in self.documents.items():
            if not re.fullmatch(r"[0-9a-f]{64}", str(entry["sha256"])):
                raise ConfigError(f"pinned_documents {url}: sha256 must be 64 lower-case hex digits")
        for url, entry in self.overrides.items():
            for key in ("identity_any", "terms_any"):
                terms = entry[key]
                if not isinstance(terms, list) or not terms or not all(
                    isinstance(t, str) and len(clean(t)) >= 4 for t in terms
                ):
                    raise ConfigError(f"url_overrides {url}: {key} needs terms of at least 4 characters")
            if {_folded(t) for t in entry["identity_any"]} & {_folded(t) for t in entry["terms_any"]}:
                raise ConfigError(f"url_overrides {url}: one term cannot prove both the identity and the subject")
        for url, entry in self.confirmed.items():
            kind, _, names = str(entry["covers"]).partition(" ")
            if kind == "wording":
                known = {p for _, group in SPAM_GROUPS for p in group} | PARKED
                if not is_government(link_host(url)) or not set(names.split(", ")) <= known - DECISIVE_PHRASES:
                    raise ConfigError(f"confirmed_urls {url}: 'wording PHRASE' needs a government host and the phrases "
                                      "that a report names")
            elif entry["covers"] not in COVERS and not (
                    kind == "leads_to" and re.fullmatch(r"[a-z0-9.-]+(?:, [a-z0-9.-]+)*", names)):
                raise ConfigError(f"confirmed_urls {url}: covers must be 'leads_to HOST', 'wording PHRASE' or one of "
                                  f"{', '.join(sorted(COVERS))}")
        for section in (self.official, self.publisher):
            for host in section:
                if self.denial(host):
                    raise ConfigError(f"{host} is on the denylist and cannot also be allowed")

    @staticmethod
    def _entries(raw, section, key, extra):
        entries = raw.get(section, [])
        if not isinstance(entries, list):
            raise ConfigError(f"{section} must be a list")
        seen = set()
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {key, "reason"} | extra:
                raise ConfigError(f"{section}: each entry needs exactly {', '.join(sorted({key, 'reason'} | extra))}")
            if not isinstance(entry["reason"], str) or len(entry["reason"].strip()) < 10:
                raise ConfigError(f"{section} {entry[key]}: a reason is required")
            if entry[key] in seen:
                raise ConfigError(f"{section}: {entry[key]} is listed twice")
            seen.add(entry[key])
            yield entry[key], entry

    def _hosts(self, raw, section, extra):
        result = {}
        for host, entry in self._entries(raw, section, "host", extra):
            try:
                if vet_host(host) != host or canonical_host(host) != host:
                    raise ConfigError(f"{section} {host}: write the host in lower case without www.")
            except CheckError as exc:
                raise ConfigError(f"{section} {host}: {exc.detail}") from None
            result[host] = entry
        return result

    def _urls(self, raw, section, extra):
        result = {}
        for url, entry in self._entries(raw, section, "url", extra):
            try:
                vet_url(url)
            except CheckError as exc:
                raise ConfigError(f"{section} {url}: {exc.detail}") from None
            result[url] = entry
        return result

    @classmethod
    def load(cls, path):
        try:
            return cls(load_json(path))
        except OSError as exc:
            raise ConfigError(f"cannot read the policy file: {exc}") from None

    def denial(self, host):
        for name, reason in self.denied.items():
            if host_matches(host, (name,)):
                return reason
        return None

    def host_problem(self, host, references):
        """Why this host may not serve these fields, or None when it may."""
        reason = self.denial(host)
        if reason:
            return f"{host} is on the denylist: {reason}"
        states = {r.state for r in references if r.state}
        owner = host_owner(host)
        if owner and states - {owner}:
            return f"{host} belongs to {owner} but is used for {', '.join(sorted(states - {owner}))}"
        if is_government(host):
            return None
        name = canonical_host(host)
        if name in self.official:
            wrong = states - set(self.official[name]["states"])
            if wrong:
                return f"{host} is allowlisted, but not for {', '.join(sorted(wrong))}"
            return None
        if name in self.publisher:
            fields = self.publisher[name]["fields"]
            wrong = sorted({r.field for r in references if r.state and r.field.split(".")[0] not in fields})
            if wrong:
                return f"{host} is the publisher's own site and is not official evidence for {', '.join(wrong)}"
            return None
        return (
            f"{host} is not a .gov, .mil or state.xx.us host and is not allowlisted. Prefer the "
            "government address, or add the host to official_hosts with a reason and evidence"
        )

    def is_publisher(self, url):
        with contextlib.suppress(CheckError):
            return canonical_host(vet_url(url).host) in self.publisher
        return False


# --- Data file ----------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Reference:
    state: str | None
    field: str  # path inside the jurisdiction, for example boards.cna_registry_url
    kind: str = ""  # the "kind" value stored beside the link, if there is one

    @property
    def topic(self):
        """The FIELD_TERMS key: the path without list indexes, plus the kind."""
        path = re.sub(r"\.\d+(?=\.|\Z)", "", self.field)
        return f"{path}{{{self.kind}}}" if self.kind else path

    def __str__(self):
        return f"{self.state or '(top level)'} {self.field}"


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}: the first value would be silently ignored")
        result[key] = value
    return result


def _no_constants(name):
    raise ValueError(f"{name} is not JSON")


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys,
                          parse_constant=_no_constants)
    except ValueError as exc:
        raise ConfigError(f"{Path(path).name} is not valid JSON: {exc}") from None


_URL_IN_PROSE = re.compile(r"\bhttps?://[^\s<>\"'`]+", re.I)


def _leaves(value, path=(), kind=""):
    """Yield (path, kind, value) for every scalar in a JSON tree."""
    if isinstance(value, dict):
        kind = value["kind"] if isinstance(value.get("kind"), str) else ""
        for key, child in value.items():
            yield from _leaves(child, (*path, str(key)), kind)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _leaves(child, (*path, str(index)), kind)
    else:
        yield path, kind, value


def _is_url_field(path):
    """True for x_url, url, and direct members of x_urls. Nothing below an x_url object."""
    return path[-1:] == ("url",) or path[-1:] != () and path[-1].endswith("_url") or (
        len(path) > 1 and path[-2].endswith("_urls"))


def _urls_in(path, value):
    """URLs in one JSON value. A URL field is always treated as a URL, however odd."""
    if not isinstance(value, str):
        return []
    if _is_url_field(path) or re.match(r"[a-z][a-z0-9+.-]*://\S*\Z", value, re.I):
        return [value]
    return [match.rstrip(".,;:!?)]}") for match in _URL_IN_PROSE.findall(value)]


def collect_links(data, only=frozenset()):
    """Return ({url: [Reference, ...]}, [data problems])."""
    links = collections.OrderedDict()
    problems = []
    rows = data.get("jurisdictions") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise ConfigError("the data file needs a top-level 'jurisdictions' list")

    def add(state, path, kind, value):
        reference = Reference(state, ".".join(path), kind)
        if _is_url_field(path) and value is not None and not isinstance(value, str):
            problems.append(f"{reference}: expected a URL string or null, got {type(value).__name__}")
        for url in _urls_in(path, value):
            links.setdefault(url, []).append(reference)

    seen = collections.Counter()
    for index, row in enumerate(rows):
        state = row.get("state_abbr") if isinstance(row, dict) else None
        if state not in STATE_NAMES:
            problems.append(f"jurisdictions[{index}]: unknown state_abbr {state!r}")
            continue
        seen[state] += 1
        if row.get("state_name") != STATE_NAMES[state]:
            problems.append(f"{state}: state_name is {row.get('state_name')!r}, expected {STATE_NAMES[state]!r}")
        boards = row.get("boards")
        for field in ("nursing_bon_url", "cna_registry_url", "medical_md_url"):
            if not isinstance(boards, dict) or not isinstance(boards.get(field), str):
                problems.append(f"{state} boards.{field}: a URL is required")
        if only and state not in only:
            continue
        for path, kind, value in _leaves(row):
            add(state, path, kind, value)
    problems += [f"{state}: listed {count} times" for state, count in seen.items() if count > 1]
    missing = sorted(set(STATE_NAMES) - set(seen))
    if missing:
        problems.append(f"missing jurisdictions: {', '.join(missing)}")
    if not only:
        for path, kind, value in _leaves({k: v for k, v in data.items() if k != "jurisdictions"}):
            add(None, path, kind, value)
    return links, problems


def changed_links(links, old):
    """The links that are new, or that now stand for a state or subject they did not before."""
    def uses(references):
        return {(r.state, r.topic) for r in references}

    return {url: refs for url, refs in links.items() if uses(refs) - uses(old.get(url, ()))}


def links_with_new_policy(links, raw, old):
    """The links whose own address or host has a policy entry that was added, changed or removed."""
    urls, hosts = set(), set()
    for section in Policy.SECTIONS:
        key, names = ("host", hosts) if section.endswith("_hosts") else ("url", urls)
        now, before = ({entry[key]: entry for entry in policy.get(section, [])} for policy in (raw, old))
        names.update(name for name in now.keys() | before.keys() if now.get(name) != before.get(name))
    return {url: refs for url, refs in links.items() if url in urls or host_matches(link_host(url), hosts)}


def links_to_check(links, args):
    """Every link, or with --changed-from only what differs from the older files."""
    if not args.changed_from:
        return links
    try:
        found = changed_links(links, collect_links(load_json(args.changed_from), args.only)[0])
        if args.changed_policy_from:
            found |= links_with_new_policy(links, load_json(args.policy), load_json(args.changed_policy_from))
        return {url: refs for url, refs in links.items() if url in found}
    except (ConfigError, OSError, AttributeError, KeyError, TypeError) as exc:
        # A pull request that repairs a broken file must be able to pass.
        names = " or ".join(path.name for path in (args.changed_from, args.changed_policy_from) if path)
        print(f"note: {names} cannot be compared with, so all links are checked: {console_safe(exc)}", file=sys.stderr)
        return links


# --- Content evidence -----------------------------------------------------------

def required_terms(references):
    """{state: {field: terms or None}}, folding combined boards into the broader field."""
    by_state = collections.defaultdict(set)
    for reference in references:
        by_state[reference.state].add(reference.topic)
    return {
        state: {
            topic: FIELD_TERMS.get(topic)
            for topic in sorted(topics)
            if not any(broader in topics for broader in COMBINED_BOARDS.get(topic, ()))
        }
        for state, topics in by_state.items()
    }


def host_owner(host):
    """The state that controls a government host, judged by its registered name."""
    labels = host.split(".")
    if labels[-1] == "us" and len(labels) >= 3 and labels[-3] == "state":
        return labels[-2].upper() if labels[-2].upper() in STATE_NAMES else None
    if labels[-1] != "gov" or labels[-2] == "va":  # va.gov is the federal Department of Veterans Affairs
        return None
    if labels[-2].upper() in STATE_NAMES:
        return labels[-2].upper()
    if labels[-2] in LEGISLATURES:
        return LEGISLATURES[labels[-2]]
    names = {name.casefold().replace(" ", ""): state for state, name in STATE_NAMES.items()}
    return names.get(labels[-2])


def _find_term(page, terms, minimum, masks=()):
    """(where a term is used or None, whether a visitor can see it in the page itself)."""
    for term in terms:
        if page.heading.count(term, masks):
            return f"{term!r} in the main heading", True
    counts = {term: page.visible.count(term, masks) for term in terms}
    best = max(counts, key=counts.get)
    if counts[best] >= minimum:
        return f"{best!r} in the text ({counts[best]})", True
    if sum(map(bool, counts.values())) >= 2 and page.visible.mentions(terms) >= minimum:
        return f"{best!r} and similar words in the text", True
    for term in terms:
        if page.titles.count(term, masks):
            return f"{term!r} in the title", bool(counts[best])
    return None, False


def _find_identity(page, state, topics, host):
    terms = (STATE_NAMES[state].casefold(), *EXTRA_IDENTITY_TERMS.get(state, ()))
    hit, seen = _find_term(page, terms, 1, IDENTITY_MASKS.get(state, ()))
    if hit:
        return hit, seen
    # An abbreviation counts only in an official-looking phrase, matched with its
    # case: "MD" and "PA" mean something else on these pages.
    pattern = re.compile(rf"(?<!\w)(?:{state} (?:State )?(?:Board|Department|Dept)|{state}\.gov)(?!\w)")
    seen = any(map(pattern.search, page.visible.cased))
    if seen or pattern.search(page.title):
        return f"{state!r} with an agency name", seen
    if host_owner(host) == state and all(topic.startswith(LEGAL_SOURCE_FIELDS) for topic in topics):
        return f"legal text on a host the state controls ({host})", False
    return None, False


def verify_content(page, references, host="", override=None):
    """Return (evidence found, evidence missing). A pass needs nothing missing.

    A title outlives the page it was written for, so it is not enough alone. On a
    government host the text has to show the state or the subject, elsewhere both.
    """
    found, missing = [], []

    def record(label, hit, failure):
        (found if hit else missing).append(f"{label}: {hit or failure}")

    if override:
        for label, key in (("identity", "identity_any"), ("subject", "terms_any")):
            record(label, _find_term(page, override[key], 1)[0], "none of " + ", ".join(override[key]))
        return found, missing
    for state, topics in required_terms(references).items():
        identity, shown = None, False
        if state is not None:
            identity, shown = _find_identity(page, state, topics, host)
            record(f"{state} identity", identity, f"{STATE_NAMES[state]} is not named")
        for topic, wanted in topics.items():
            label = f"{state or 'top level'} {topic}"
            if wanted is None:
                missing.append(f"{topic}: no expected terms are defined, add them to FIELD_TERMS or url_overrides")
                continue
            subject, seen = _find_term(page, wanted, 2)
            record(label, subject, f"no term such as {wanted[0]!r}")
            if state is None:
                enough = seen
            else:
                enough = shown or seen if is_government(host) else shown and seen
            if subject and (identity or state is None) and not enough:
                missing.append(f"{label}: named only in the title, not in text a visitor can see")
    return found, missing


def named_out_of_sight(page, references, host, override):
    """True when the words are all there once hidden text, labels and the title are read as well."""
    whole = copy.copy(page)
    whole.visible = Text([page.title, " ", page.visible.cased[1], " ", page.hidden.cased[1]])
    whole.heading = whole.titles = Text([])
    return not verify_content(whole, references, host, override)[1]


# --- Checking -----------------------------------------------------------------

@dataclasses.dataclass
class Result:
    url: str
    references: list
    outcome: str
    detail: str
    status: int | None = None
    final_url: str | None = None
    redirects: list = dataclasses.field(default_factory=list)
    title: str = ""
    excerpt: str = ""  # the first words a visitor sees, kept for a mismatch or an error page
    evidence: list = dataclasses.field(default_factory=list)
    attempts: int = 0
    seconds: float = 0.0
    permanent: bool = False
    publisher: bool = False
    waf_declared: bool = False
    cause: str = ""  # what a confirmed_urls entry would have to cover
    confirmed_on: str = ""  # the date of the confirmed_urls entry that settles this outcome
    sha256: str | None = None  # documents only
    notes: list = dataclasses.field(default_factory=list)  # harmless, but worth a look

    @property
    def needs_declaration(self):
        return self.outcome == WAF_GATED and not self.waf_declared

    @property
    def covered(self):
        """A person's dated entry stands in for the check."""
        return bool(self.confirmed_on) or (self.outcome == WAF_GATED and self.waf_declared)

    @property
    def unverified(self):
        """Nothing proved the link right or wrong."""
        return not (self.outcome == OK or self.covered or self.fails())

    def fails(self, strict=False):
        if self.outcome == OK:
            return False
        if strict:
            return True
        if self.confirmed_on:
            return False
        if self.outcome in ALWAYS_FAIL:
            return True
        if self.outcome == HTTP_ERROR:
            return self.status in (404, 410)
        return self.outcome == NETWORK_ERROR and self.permanent

    def as_json(self, strict):
        return {
            "url": self.url,
            "outcome": self.outcome,
            "fails": self.fails(strict),
            "detail": self.detail,
            "status": self.status,
            "final_url": self.final_url,
            "redirects": self.redirects,
            "title": self.title,
            "excerpt": self.excerpt,
            "evidence": self.evidence,
            "document_sha256": self.sha256,
            "waf_declared": self.waf_declared,
            "needs_declaration": self.needs_declaration,
            "confirmed_on": self.confirmed_on,
            "notes": self.notes,
            "attempts": self.attempts,
            "seconds": round(self.seconds, 2),
            "references": [{"state": r.state, "field": r.field} for r in self.references],
        }


class HostGate:
    """Limits connections per host and spaces out their start times."""

    def __init__(self, interval=0.2, default_limit=2, limits=None):
        self._interval = interval
        self._default = default_limit
        self._limits = limits or {}
        self._lock = threading.Lock()
        self._hosts = {}

    @contextlib.contextmanager
    def slot(self, host):
        name = canonical_host(host)
        with self._lock:
            state = self._hosts.setdefault(
                name, {"slots": threading.BoundedSemaphore(self._limits.get(name, self._default)), "next": 0.0}
            )
        with state["slots"]:
            with self._lock:
                now = time.monotonic()
                wait = max(0.0, state["next"] - now)
                state["next"] = now + wait + self._interval
            if wait:
                time.sleep(wait)
            yield


class Checker:
    def __init__(self, policy, transport, *, hop_timeout=15.0, op_timeout=8.0, url_timeout=25.0,
                 gate=None, retry_delay=1.0, run_deadline=None):
        self.policy = policy
        self.transport = transport
        self.hop_timeout = hop_timeout
        self.op_timeout = op_timeout
        self.url_timeout = url_timeout
        self.retry_delay = retry_delay
        self.run_deadline = run_deadline
        self.gate = gate or HostGate(
            limits={host: entry["max_connections"] for host, entry in policy.publisher.items()}
        )

    def check(self, url, references):
        started = time.monotonic()
        result = None
        for attempt in (1, 2):
            result = Result(url, references, CONTENT_MISMATCH, "not checked", attempts=attempt)
            try:
                if self.run_deadline is not None and time.monotonic() > self.run_deadline:
                    raise CheckError(NOT_CHECKED, "the run time budget was used up")
                self._follow(result)
                if not (result.outcome == CONTENT_MISMATCH and SERVER_FAULT.search(result.excerpt)):
                    break  # a page that reports a server fault gets a second look, then fails like any other
            except CheckError as exc:
                result.outcome, result.detail, result.permanent = exc.outcome, exc.detail, exc.permanent
                result.cause = exc.cause
                if not exc.retryable:
                    break
            except TooMuch as exc:
                result.outcome, result.detail = CONTENT_MISMATCH, f"cannot be verified: {exc}"
                break
            except Exception as exc:  # a checker bug must never look like a pass
                result.outcome = CONTENT_MISMATCH
                result.detail = f"internal checker error, so the page is unverified: {type(exc).__name__}: {exc}"
                break
            if attempt == 1:
                time.sleep(self.retry_delay)
        result.seconds = time.monotonic() - started
        result.publisher = self.policy.is_publisher(url)
        result.waf_declared = url in self.policy.waf and is_fresh(self.policy.waf[url]["declared_on"])
        entry = self.policy.confirmed.get(url)
        if entry and settles(entry["covers"], result.cause) and is_fresh(entry["confirmed_on"]):
            result.confirmed_on = entry["confirmed_on"]
            result.detail += f". A person opened the link and confirmed it on {result.confirmed_on}"
        elif result.cause and result.fails():
            result.detail += (f". If a person opens it and the page is right, add a confirmed_urls entry "
                              f"that covers {result.cause!r}")
        return result

    def _follow(self, result):
        """Request the link, vetting every hop, then judge the page it ends on."""
        url = result.url
        result.notes, result.excerpt = [], ""  # a second attempt starts over
        seen = set()
        time_left = self.url_timeout
        while True:
            target = vet_url(url)
            reason = self.policy.denial(target.host)
            if reason:
                raise blocked(f"{target.host} is on the denylist: {reason}")
            for host, vendor in WAF_HOSTS.items():
                if host_matches(target.host, (host,)):
                    raise CheckError(WAF_GATED, f"sent to a challenge page ({vendor}), which was not contacted")
            problem = self.policy.host_problem(target.host, result.references)
            # Behind a proxy no address can be checked, so there every hop has to be on policy.
            if problem and (not seen or self.transport.uses_proxy):
                raise blocked(problem)
            if target.url in seen:
                raise blocked("redirect loop (the site may insist on cookies, which are not kept)",
                              cause="" if problem else "redirect_loop")
            seen.add(target.url)
            result.final_url = target.url
            with self.gate.slot(target.host):
                hop_started = time.monotonic()
                response = fetch(
                    self.transport, target,
                    total_timeout=min(self.hop_timeout, time_left), op_timeout=self.op_timeout,
                )
            time_left = max(0.0, time_left - (time.monotonic() - hop_started))
            result.status = response.status
            if response.status in REDIRECT_STATUSES and response.headers.get("Location"):
                location = response.headers["Location"]
            else:
                if problem and not response.is_page:  # nothing from a stranger's document is worth parsing
                    raise blocked(f"the link ends off policy: {problem}")
                page = self._parse(response, target.url)
                forward = self._refresh(response, page, target) if response.status == 200 else None
                # The page is on screen until the refresh happens, and a script can cancel it. So a
                # slow refresh, or a page that would fail by itself, is judged here.
                if forward is None or forward[0] > SLOW_REFRESH or problem or response.problem or (page and (
                        find_reject_signal(page, target.host) or self._leads_to(page, target, result.references)[0])):
                    self._judge(result, target, response, page, problem, forward)
                    return
                if page and len(page.visible) >= EMPTY_PAGE_CHARS:
                    result.notes.append(
                        f"visitors first see a page titled {page.title!r}, which forwards after {forward[0]} seconds")
                location = forward[1]
            if len(result.redirects) >= MAX_REDIRECTS:
                raise blocked(f"more than {MAX_REDIRECTS} redirects")
            url = self._next_hop(target, location)
            result.redirects.append(url)

    @staticmethod
    def _next_hop(target, location):
        # http.client decodes headers as latin-1. Browsers read the bytes as UTF-8.
        with contextlib.suppress(UnicodeError):
            location = location.encode("latin-1").decode("utf-8")
        location = location.strip(" \t\r\n").replace(" ", "%20")
        if any(ord(c) < 0x20 for c in location):  # urljoin would silently drop some of these
            raise blocked("control characters in the redirect target")
        try:
            url = urljoin(target.url, location)
            scheme = urlsplit(url).scheme
        except ValueError:
            raise blocked("the redirect target is malformed") from None
        if scheme == "http":
            raise blocked(f"the redirect drops from https to http ({url[:200]})",
                          cause="http_hop" if link_host(url) == target.host else "")
        return url

    @staticmethod
    def _refresh(response, page, target):
        """(seconds, address) of the refresh a browser would follow, or None. A reload of the page does not count."""
        found = parse_refresh(", ".join(response.headers.get_all("Refresh") or ()))
        if found:
            found = found[0], found[1] and resolve(found[1], target.url)
        if page and page.refresh and (found is None or page.refresh[0] <= found[0]):
            found = page.refresh
        if not found or not found[1]:
            return None
        with contextlib.suppress(CheckError):
            if vet_url(found[1]).url == target.url:
                return None
        return found

    def _leads_to(self, page, target, references, forward=None):
        """({host: why}, notes) for the hosts off policy that the page puts in front of the visitor.

        Scripts are read, not run, so a click handler can be reported here as well.
        """
        shown = len(page.visible)
        places = list(page.script_targets)
        if forward:
            places.append(("a refresh leads to", forward[1]))
        places += [("a frame shows", address) for address, over, box in page.frames
                   if over or shown < EMPTY_PAGE_CHARS or (box and shown < SHORT_PAGE_CHARS)]
        found, notes = {}, []

        def off_policy(address):
            check_time(page.end)
            host = link_host(address, page.base)
            own = host_matches(host, (canonical_host(target.host),))
            return host if host and not own and self.policy.host_problem(host, references) else ""

        for why, address in dict.fromkeys(places):
            host = off_policy(address)
            if host and why.startswith("a script") and self._is_helper(address, page.base, host):
                notes.append(f"{why} {host}")
            elif host == "localhost" and why.startswith("a script"):
                # A leftover from testing. It names the visitor's own computer, never another site.
                notes.append(f"{why} localhost")
            elif host:
                found.setdefault(host, f"{why} {host}, which is off policy")
        notes += [f"a large frame shows {host}, which is not a listed host" for host in map(off_policy, page.tall_frames) if host]
        links = list(dict.fromkeys(page.links))
        everything = clean(unquote(" ".join(links))).casefold().replace("\u3002", ".") if self.policy.denied else ""
        for name in self.policy.denied:
            if page.visible.contains(name) or (name in everything and any(
                    host_matches(link_host(address, page.base), (name,)) for address in links)):
                found.setdefault(name, f"the page sends readers to {name}, which is on the denylist")
        return found, list(dict.fromkeys(notes))

    def _is_helper(self, address, base, host):
        parts = urlsplit(resolve(address, base))
        paths = HELPER_PLACES.get(host)
        if paths is None or not (parts.path in ("", "/") or parts.path.startswith(paths)):
            return False
        # A translation or search service can be handed the address of any page.
        names = re.findall(r"(?:[\w-]+\.)+[a-z]{2,}", unquote(parts.query).lower())
        return not any(self.policy.host_problem(name, []) for name in names)

    @staticmethod
    def _parse(response, url):
        if response.is_page:
            text, problem = decode_body(response.body, response.headers)
            page = Document(text, squeeze=False) if response.kind == "text/plain" else Page(text, url=url)
            response.problem = response.problem or problem or page.problem
            return page
        if b"%PDF-" in response.body[:1024]:
            document = read_pdf(response.body)
            response.partial = response.partial or not document.complete
            return document
        response.problem = response.problem or f"the response is {response.kind}, which cannot be read as a page"
        return None

    def _judge(self, result, target, response, page, problem, forward=None):
        result.title = page.title if page else ""
        override = self.policy.overrides.get(result.url)

        def settle(outcome, detail, cause=""):
            result.outcome, result.detail, result.cause = outcome, detail, cause

        signal = find_reject_signal(page, target.host) if page else None
        if signal:
            return settle(HIJACKED, *signal)
        if problem:
            return settle(BLOCKED, f"the link ends off policy: {problem}")
        found, missing = [], ["the page was not read"]
        if page and response.status == 200:
            found, missing = verify_content(page, result.references, target.host, override)
        vendor = find_waf(response.status, response.headers, page, not missing)
        if vendor:
            return settle(WAF_GATED, f"refused by a firewall or challenge page ({vendor}), HTTP {response.status}")
        if response.status != 200:
            # Some sites answer 404 to a program and 200 to a person. The words and the server help to tell.
            result.excerpt = clean(page.visible.cased[1])[:EXCERPT_CHARS] if page else ""
            server = console_safe(response.headers.get("server") or "not named")[:40]
            return settle(HTTP_ERROR, f"HTTP {response.status}, server {server}")
        if not response.is_page:
            result.sha256 = hashlib.sha256(response.body).hexdigest()
            pin = self.policy.documents.get(result.url)
            if pin:
                if pin["sha256"] != result.sha256:
                    return settle(CONTENT_MISMATCH, "the document changed since a person confirmed it, so confirm it again")
                result.evidence = [f"matches the document confirmed on {pin['confirmed_on']}"]
                return settle(OK, "host policy and pinned document confirmed")
        if response.problem:
            return settle(CONTENT_MISMATCH, f"cannot be verified: {response.problem}")
        missing_page = find_soft_404(page, target.path, not missing)
        if missing_page:
            return settle(SOFT_404, *missing_page)
        elsewhere, notes = self._leads_to(page, target, result.references, forward)
        result.notes += notes
        if elsewhere:
            return settle(BLOCKED, "; ".join(list(elsewhere.values())[:3]), cause="leads_to " + ", ".join(sorted(elsewhere)))
        foreign = foreign_script_share(page.visible.tight) if response.is_page else 0
        if foreign > 0.5:
            return settle(CONTENT_MISMATCH, f"{foreign:.0%} of the letters on the page are not Latin")
        result.evidence = found
        if missing:
            result.excerpt = clean(page.visible.cased[1])[:EXCERPT_CHARS]
            hint = cause = ""
            if not response.is_page:
                text = "The PDF is locked, so its text could not be read" if page.locked else (
                    f"Text found in the document: {len(page.visible)} characters")
                hint = f". {text}. If a person confirms it, add it to pinned_documents with SHA-256 {result.sha256}"
            elif len(page.visible) < EMPTY_PAGE_CHARS and any(
                    name in source for name in CAPTCHA_RESOURCES for source in page.resources):
                return settle(WAF_GATED, "a CAPTCHA with almost nothing else on the page, HTTP 200")
            elif named_out_of_sight(page, result.references, target.host, override):
                hint, cause = ". The words are there, but in hidden text, a label or the title", "hidden_words"
            elif len(page.visible) < EMPTY_PAGE_CHARS:
                hint, cause = f". Only {len(page.visible)} characters of text arrived without JavaScript", "app_shell"
                if page.title:
                    hint += ". A url_overrides entry can ask for words the page does send"
            return settle(CONTENT_MISMATCH, "; ".join(missing) + hint, cause)
        note = " (judged on the first part of a long document)" if response.partial else ""
        return settle(OK, "host policy, subject and jurisdiction confirmed" + note)


def check_offline(policy, links):
    """Host policy only. Nothing is contacted, so nothing here is evidence of content."""
    results = []
    for url, references in links.items():
        try:
            target = vet_url(url)
            problem = policy.host_problem(target.host, references)
            if problem:
                raise blocked(problem)
            results.append(Result(url, references, OK, "host policy only, not contacted"))
        except CheckError as exc:
            results.append(Result(url, references, exc.outcome, exc.detail))
    return results


def round_robin(links):
    """Spread hosts out, so one host with many links cannot occupy every worker."""
    turn = collections.Counter()
    order = []
    for url in links:
        host = url.split("/", 3)[2].lower() if url.count("/") >= 2 else url
        order.append((turn[host], url))
        turn[host] += 1
    return [url for _, url in sorted(order, key=lambda pair: pair[0])]


def check_live(checker, links, workers, progress=lambda result: None):
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        pending = {pool.submit(checker.check, url, links[url]): url for url in round_robin(links)}
        for future in concurrent.futures.as_completed(pending):
            result = future.result()
            results[pending[future]] = result
            progress(result)
    return [results[url] for url in links]


# --- Reporting ----------------------------------------------------------------

def policy_warnings(policy, links, results, partial):
    """What a person should look at although nothing failed. A stale exception is a standing risk."""
    warnings = []
    for result in results:
        for hop in result.redirects[:-1] if result.outcome == OK else ():
            if policy.host_problem(link_host(hop), result.references):
                warnings.append(f"{result.url} passes, but visitors are sent through {link_host(hop)}, which is not a listed host")
        warnings += [f"{result.url}: {note}" for note in result.notes]
    if partial:
        return warnings
    for name, section, key in (("waf_gated_urls", policy.waf, "declared_on"),
                               ("confirmed_urls", policy.confirmed, "confirmed_on")):
        warnings += [f"{name}: {url} is dated {entry[key]}, which is in the future or more than {CONFIRMATION_DAYS} "
                     "days ago, so it no longer counts. Open the link again"
                     for url, entry in section.items() if not is_fresh(entry[key])]
    warnings += [f"official_hosts: no government page was seen giving the name {host}. Follow the link from the "
                 "agency's page, then set confirmed to true" for host, entry in policy.official.items() if not entry["confirmed"]]
    used = {canonical_host(link_host(url)) for url in (*links, *(r.final_url or "" for r in results))}
    warnings += [f"official_hosts: {host} is not used by the data file" for host in policy.official if host not in used]
    for name, section in (("waf_gated_urls", policy.waf), ("url_overrides", policy.overrides),
                          ("pinned_documents", policy.documents), ("confirmed_urls", policy.confirmed)):
        warnings += [f"{name}: {url} is not in the data file" for url in section if url not in links]
    for result in results:
        if result.waf_declared and result.outcome == OK and result.status:
            warnings.append(f"waf_gated_urls: {result.url} now passes, so the declaration can be removed")
    return warnings


def changes_since(previous, results):
    """What is different from an earlier report, so a red run points at something new."""
    before = {row["url"]: row for row in previous.get("results", [])}
    for result in results:
        old = before.get(result.url, {})
        if result.outcome != OK:
            if old.get("outcome") != result.outcome:
                yield f"{result.outcome}: {result.url} (before: {old.get('outcome', 'not in that report')})"
        elif old.get("outcome") == OK and old.get("title") != result.title and not is_government(link_host(result.url)):
            yield f"title changed: {result.url} says {result.title!r} (before: {old.get('title')!r})"


def build_report(*, mode, transport, data_path, results, problems, warnings, strict, only, seconds, previous=None):
    failing = [r for r in results if r.fails(strict)]
    official = [r for r in results if not r.publisher]
    unverified = sum(r.unverified for r in official)
    # More than a fifth unverified is not a green run, whatever the rest says.
    inconclusive = mode == "live" and unverified * 5 > len(official)
    exit_code = 1 if failing or problems else 3 if inconclusive else 0
    return {
        "checker_version": VERSION,
        "mode": mode,
        "content_verified": mode == "live",
        "transport": transport.description if transport else "none: offline policy check",
        "addresses_vetted": transport is not None and not transport.uses_proxy,
        "started_utc": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seconds": round(seconds, 1),
        "data_file": Path(data_path).name,
        "data_sha256": hashlib.sha256(Path(data_path).read_bytes()).hexdigest(),
        "only": sorted(only),
        "strict": strict,
        "exit_code": exit_code,
        "inconclusive": inconclusive,
        "links": len(results),
        "references": sum(len(r.references) for r in results),
        "failing": len(failing),
        "official_links": {"checked": len(official), "confirmed": sum(r.outcome == OK for r in official),
                           "covered_by_a_dated_entry": sum(r.covered for r in official), "not_confirmed": unverified},
        "new_since_previous": None if previous is None else list(changes_since(previous, results)),
        "totals": {outcome: sum(r.outcome == outcome for r in results) for outcome in OUTCOMES},
        "needs_waf_declaration": [r.url for r in results if r.needs_declaration],
        "data_problems": problems,
        "policy_warnings": warnings,
        "results": [r.as_json(strict) for r in results],
    }


def console_safe(text):
    """Page titles are untrusted. Keep them from forming CI workflow commands."""
    return clean(str(text)).replace("::", ": :").replace("##[", "# #[")


def markdown_safe(text, limit=160):
    text = clean(str(text))
    text = text if len(text) <= limit else text[: limit - 3] + "..."
    text = html.escape(text, quote=False)
    return re.sub(r"([\\`*_{}\[\]()#|~!@])", r"\\\1", text).replace(
        "://", ":&#47;&#47;").replace("www.", "www&#46;")


def render_markdown(report):
    lines = ["# Link check", ""]
    if report["mode"] == "offline":
        lines += ["Offline policy check. No link was contacted, so this says nothing about page content.", ""]
    else:
        lines += [f"Transport: {markdown_safe(report['transport'], 400)}.", ""]
    official = report["official_links"]
    verdict = {0: "No failures" if official["not_confirmed"] else "passed", 1: "FAILED",
               3: "INCONCLUSIVE: too many official links could not be verified"}
    lines += [
        f"Result: **{verdict[report['exit_code']]}**. " + (
            f"{official['confirmed']} of {official['checked']} official links confirmed, "
            f"{official['covered_by_a_dated_entry']} covered by a dated entry, {official['not_confirmed']} not confirmed. "
            if report["content_verified"] else "")
        + f"{report['links']} unique links from "
        f"{report['references']} fields, {report['failing']} failing, {report['seconds']} seconds, "
        f"{report['started_utc']}.",
        "", "| Outcome | Links |", "| --- | ---: |",
        *(f"| {outcome} | {count} |" for outcome, count in report["totals"].items()), "",
    ]
    if report["new_since_previous"] is not None:
        lines += ["## New since the last run", "",
                  *(f"- {markdown_safe(c, 300)}" for c in report["new_since_previous"] or ["Nothing changed."]), ""]
    if report["data_problems"]:
        lines += ["## Data file problems", "", *(f"- {markdown_safe(p, 300)}" for p in report["data_problems"]), ""]
    failing = [r for r in report["results"] if r["fails"]]
    others = [r for r in report["results"] if not r["fails"] and r["outcome"] != OK]
    for heading, rows in (("Failing", failing), ("Reported, not failing", others)):
        if not rows:
            continue
        lines += [f"## {heading}", "", "| Outcome | Used by | Link | Ends at | Detail | Title |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for row in sorted(rows, key=lambda r: (OUTCOMES.index(r["outcome"]), r["url"])):
            names = [f"{r['state'] or 'top level'} {r['field']}" for r in row["references"]]
            used = "; ".join(names[:4]) + (f"; and {len(names) - 4} more" if len(names) > 4 else "")
            moved = row["final_url"] if row["final_url"] and row["final_url"] != row["url"] else ""
            cells = (row["outcome"], used, row["url"], moved, row["detail"], row["title"])
            lines.append("| " + " | ".join(markdown_safe(c, 300) for c in cells) + " |")
        lines.append("")
        if rows is failing:
            lines += ["What to do, in `data/jurisdictions_51.json`:", "",
                      *(f"- {markdown_safe(o)}: {ADVICE[o]}" for o in OUTCOMES if o in ADVICE and any(r["outcome"] == o for r in rows)), ""]
    if report["needs_waf_declaration"]:
        lines += [
            "## Undeclared firewall refusals", "",
            "Open each link in a browser. If the page is right, add it to `waf_gated_urls` in "
            "`scripts/link_policy.json` with the date and a reason.", "",
            *(f"- {markdown_safe(url, 300)}" for url in report["needs_waf_declaration"]), "",
        ]
    if report["policy_warnings"]:
        lines += ["## Look at these", "", *(f"- {markdown_safe(w, 300)}" for w in report["policy_warnings"]), ""]
    return "\n".join(lines)


def write_output(path, text):
    if path == "-":
        print(text)
    else:
        Path(path).write_text(text + "\n", encoding="utf-8")


def parse_arguments(argv):
    parser = argparse.ArgumentParser(description="Check that every link in the directory shows the official page it claims.")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--offline-policy-check", action="store_true",
                        help="check host policy and data shape without any network access")
    parser.add_argument("--only", action="append", default=[], metavar="STATE",
                        help="limit to these jurisdictions, for example NC or NC,TN")
    parser.add_argument("--changed-from", type=Path, metavar="PATH",
                        help="check only links that this older data file does not have, or uses for something else")
    parser.add_argument("--changed-policy-from", type=Path, metavar="PATH",
                        help="with --changed-from: also check links whose entry differs from this older policy file")
    parser.add_argument("--previous", type=Path, metavar="PATH", help="an earlier --json report, to list what is new")
    parser.add_argument("--strict", action="store_true", help="fail on every outcome except ok")
    parser.add_argument("--json", metavar="PATH", help="write the full report as JSON ('-' for stdout)")
    parser.add_argument("--summary", metavar="PATH", help="write a Markdown summary ('-' for stdout)")
    parser.add_argument("--workers", type=int, default=24)
    parser.add_argument("--timeout", type=float, default=15.0, help="seconds allowed for one request")
    parser.add_argument("--budget", type=float, default=240.0, help="seconds after which no new link is started")
    args = parser.parse_args(argv)
    if args.changed_policy_from and not args.changed_from:
        parser.error("--changed-policy-from needs --changed-from")
    args.only = frozenset(s.strip().upper() for value in args.only for s in value.split(",") if s.strip())
    unknown = args.only - set(STATE_NAMES)
    if unknown:
        parser.error(f"unknown jurisdiction: {', '.join(sorted(unknown))}")
    if args.json == args.summary == "-":
        parser.error("only one report can go to stdout")
    if not 1 <= args.workers <= 64 or not 1 <= args.timeout <= 120 or not 1 <= args.budget <= 3600:
        parser.error("--workers must be 1 to 64, --timeout 1 to 120, --budget 1 to 3600")
    return args


def main(argv=None, transport=None):
    args = parse_arguments(argv)
    started = time.monotonic()
    # Keep stdout clean when a report is written to it.
    log = sys.stderr if "-" in (args.json, args.summary) else sys.stdout
    try:
        policy = Policy.load(args.policy)
        everything, problems = collect_links(load_json(args.data), args.only)
        links = links_to_check(everything, args)
        previous = load_json(args.previous) if args.previous else None
        if args.offline_policy_check:
            mode, transport = "offline", None
            results = check_offline(policy, links)
        else:
            mode = "live"
            transport = transport or transport_from_environment()
            print(f"Transport: {transport.description}", file=log)
            checker = Checker(policy, transport, hop_timeout=args.timeout, op_timeout=min(8.0, args.timeout),
                              run_deadline=started + args.budget)
            results = check_live(checker, links, args.workers)
    except (ConfigError, OSError) as exc:
        print(f"Cannot run: {console_safe(exc)}", file=sys.stderr)
        return 2
    report = build_report(
        mode=mode, transport=transport, data_path=args.data, results=results, problems=problems,
        warnings=policy_warnings(policy, links, results, args.only or links is not everything), strict=args.strict,
        only=args.only, seconds=time.monotonic() - started, previous=previous,
    )
    for problem in problems:
        print(f"DATA {console_safe(problem)}", file=log)
    for result in results:
        if result.outcome != OK:
            flag = "FAIL" if result.fails(args.strict) else "note"
            users = ", ".join(str(r) for r in result.references[:3])
            print(f"{flag} {result.outcome} {console_safe(result.url)} [{users}] {console_safe(result.detail)}", file=log)
            if result.excerpt or (result.title and result.outcome == HTTP_ERROR):
                print(f"     title: {console_safe(result.title)} | text: {console_safe(result.excerpt)}", file=log)
    for url in report["needs_waf_declaration"]:
        print(f"note needs a waf_gated_urls declaration: {console_safe(url)}", file=log)
    for warning in report["policy_warnings"]:
        print(f"note {console_safe(warning)}", file=log)
    totals = ", ".join(f"{count} {outcome}" for outcome, count in report["totals"].items() if count)
    print(f"{mode}: {report['links']} links, {report['failing']} failing ({totals or 'none'})", file=log)
    if report["inconclusive"]:
        print("INCONCLUSIVE: too many official links could not be verified in this run", file=log)
    if args.json:
        write_output(args.json, json.dumps(report, indent=2, ensure_ascii=False))
    if args.summary:
        write_output(args.summary, render_markdown(report))
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
