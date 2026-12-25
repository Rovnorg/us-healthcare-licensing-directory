#!/usr/bin/env python3
"""Content-verified link checker for the licensing directory.

Why this exists: www.ncnar.org, an old North Carolina nurse aide registry domain,
kept answering HTTP 200 after it stopped belonging to the state. A status code
proves that something answered. It does not prove who answered. So a link passes
here only when all of these hold:

  1. every address and redirect hop is safe to contact,
  2. the final host is governed by policy (.gov, .mil, state.xx.us, or a host
     listed with a reason in link_policy.json),
  3. nothing on the page looks parked, for sale, or injected with spam, and
  4. the page names the jurisdiction and the subject the data file claims. For
     statutes and rules, a host the state itself controls also identifies the
     jurisdiction. PDFs are searched the same way, or pinned by SHA-256.

Python 3.11+, standard library only.

Usage:
  python scripts/check_links.py --offline-policy-check
  python scripts/check_links.py --json report.json --summary report.md
  python scripts/check_links.py --only NC,TN --strict

Exit codes:
  0  nothing failed
  1  at least one link or data check failed
  2  the checker could not run (bad arguments, policy file or data file)
  3  inconclusive: most official links could not be verified, so a green result
     would be misleading
"""
from __future__ import annotations

import argparse
import base64
import collections
import concurrent.futures
import contextlib
import dataclasses
import datetime
import functools
import hashlib
import html
import http.client
import io
import ipaddress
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
PARSE_SECONDS = 15.0
SHORT_PAGE_CHARS = 1500

# Outcome classes.
OK = "ok"
WAF_GATED = "waf_gated"
SOFT_404 = "soft_404"
CONTENT_MISMATCH = "content_mismatch"
HIJACKED = "hijacked_or_parked"
HTTP_ERROR = "http_error"
NETWORK_ERROR = "network_error"
BLOCKED = "blocked_by_policy"
OUTCOMES = (HIJACKED, BLOCKED, CONTENT_MISMATCH, SOFT_404, HTTP_ERROR, WAF_GATED, NETWORK_ERROR, OK)
ALWAYS_FAIL = frozenset({HIJACKED, BLOCKED, CONTENT_MISMATCH, SOFT_404})

# Hosts that can never pass, whatever link_policy.json says. Subdomains included.
HARD_DENIED_HOSTS = {
    "ncnar.org": (
        "Former North Carolina nurse aide registry domain. It answered HTTP 200 while serving "
        "unrelated content. The state registry is published under ncdhhs.gov."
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
)
CONVICTION_TERMS = ("conviction", "convictions", "convicted", "criminal record", "criminal history", "arrest")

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
    "prestart_checks.official_url{fingerprint_background}": BACKGROUND_CHECK_TERMS,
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

# Page signals ---------------------------------------------------------------

PARKED_PHRASES = (
    "domain is for sale", "domain for sale", "domain may be for sale", "domain name is for sale",
    "domain name may be for sale", "website is for sale", "buy this domain", "purchase this domain",
    "make an offer on this domain", "inquire about this domain", "get this domain",
    "domain has expired", "domain name has expired", "domain expired", "domain name expired",
    "expired domain", "renew this domain", "domain is parked", "domain parked", "parked domain",
    "domain parking", "parked free", "this domain was registered", "domain has been registered",
    "hugedomains", "sedo domain", "account suspended", "account has been suspended",
    "this site has been suspended",
)
GAMBLING_PHRASES = (
    "online casino", "online casinos", "casino online", "live casino", "casino bonus", "crypto casino",
    "no deposit bonus", "free spins", "slot online", "online slots", "slot gacor", "situs slot",
    "situs judi", "judi online", "judi bola", "bandar togel", "togel", "agen slot", "pragmatic play",
    "maxwin", "sportsbook", "sportsbooks", "betting sites", "online betting", "online poker",
    "poker online", "baccarat", "sbobet", "casino", "betting",
)
ADULT_PHRASES = (
    "porn", "porno", "pornhub", "xvideos", "xxx videos", "sex cams", "live sex", "sex videos",
    "hentai", "escort service", "escort services", "call girls", "onlyfans leaks",
)
PHARMA_PHRASES = (
    "buy viagra", "cheap viagra", "generic viagra", "viagra online", "order viagra", "buy cialis",
    "cheap cialis", "generic cialis", "cialis online", "order cialis", "levitra online", "kamagra",
    "buy xanax", "xanax online", "buy tramadol", "tramadol online", "buy ambien", "buy oxycodone",
    "buy adderall", "buy ivermectin", "buy ozempic", "canadian pharmacy online",
    "no prescription needed", "no prescription required",
)
# Single words that prove something only in a title or main heading. A state
# portal menu may link to its gaming commission.
HEADLINE_ONLY_PHRASES = frozenset({"casino", "betting"})
SPAM_GROUPS = (("gambling", GAMBLING_PHRASES), ("adult", ADULT_PHRASES), ("pharma spam", PHARMA_PHRASES))
PARKING_HOSTS = (
    "sedoparking.com", "parkingcrew.net", "bodis.com", "parklogic.com", "above.com", "afternic.com",
    "hugedomains.com", "dan.com", "sedo.com", "domainmarket.com", "parking.godaddy.com",
)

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
)
# Challenge services that work by redirecting the visitor to their own host.
WAF_HOSTS = {"perfdrive.com": "Radware", "captcha-delivery.com": "DataDome"}
WAF_STATUSES_EXCLUDED = frozenset({404, 410})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class ConfigError(Exception):
    """The checker cannot run: bad policy, data file or arguments."""


class CheckError(Exception):
    """A single link stopped with a known outcome."""

    def __init__(self, outcome, detail, *, retryable=False, permanent=False):
        super().__init__(detail)
        self.outcome = outcome
        self.detail = detail
        self.retryable = retryable
        self.permanent = permanent


def network_error(detail, *, retryable=True, permanent=False):
    return CheckError(NETWORK_ERROR, detail, retryable=retryable, permanent=permanent)


def blocked(detail):
    return CheckError(BLOCKED, detail)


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
        raise network_error("timed out") from None
    except ssl.SSLCertVerificationError as exc:
        raise network_error(
            f"TLS certificate not trusted: {getattr(exc, 'verify_message', '') or exc}", retryable=False
        ) from None
    except (OSError, http.client.HTTPException) as exc:
        reason = str(exc) or type(exc).__name__
        raise network_error(f"{type(exc).__name__}: {reason[:200]}") from None


# --- HTML ---------------------------------------------------------------------

_VOID = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr", "basefont", "bgsound", "frame", "keygen",
})
_INLINE = frozenset({
    "a", "abbr", "acronym", "b", "bdi", "bdo", "big", "cite", "code", "data", "del", "dfn", "em",
    "font", "i", "ins", "kbd", "label", "mark", "q", "s", "samp", "small", "span", "strike", "strong",
    "sub", "sup", "time", "tt", "u", "var", "wbr",
})
_IMPLIED_CLOSE = frozenset({"p", "li", "dt", "dd", "tr", "td", "th", "option", "optgroup"})
_NOT_RENDERED = frozenset({"script", "style", "template", "noframes", "noembed", "iframe", "textarea"})
_FOREIGN = frozenset({"svg", "math"})
_HIDDEN_STYLE = re.compile(
    r"display:none|visibility:hidden|font-size:0(?:px|em|rem|pt|%)?(?:;|!|$)|(?:left|top|text-indent):-\d{3,}"
)
_META_REFRESH = re.compile(r"\s*(\d+)(?:\.\d*)?\s*[;,]?\s*(?:url\s*=\s*)?(['\"]?)(.*)", re.I | re.S)
_JOIN = "\x01"  # an inline tag boundary: words may or may not be joined across it


class PageParser(HTMLParser):
    """Collects the title, headings, visible text, hidden text and embedded sources."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._stack = []  # (tag, hidden, not_rendered, foreign, noscript, heading)
        self._open = collections.Counter()
        self._title = None
        self._in_title = False
        self._title_done = False
        self.visible = []
        self.hidden = []
        self.noscript = []
        self.headings = []
        self.resources = []
        self.refresh = None

    def _state(self):
        return self._stack[-1][1:] if self._stack else (False, False, False, False, False)

    def handle_starttag(self, tag, attrs):
        if self._in_title and tag != "title":
            return  # markup inside a title is text to a browser, never structure
        attributes = {}
        for name, value in attrs:
            attributes.setdefault(name, value or "")  # the first duplicate wins, as in browsers
        if tag in _IMPLIED_CLOSE and self._stack and self._stack[-1][0] == tag:
            self._pop()
        hidden, not_rendered, foreign, noscript, heading = self._state()
        if tag in ("script", "iframe", "frame") and attributes.get("src"):
            self.resources.append(attributes["src"][:2000])
        if (
            tag == "meta" and self.refresh is None and not noscript and not not_rendered
            and attributes.get("http-equiv", "").strip().lower() == "refresh"
        ):
            match = _META_REFRESH.match(attributes.get("content", ""))
            if match:
                address = match.group(3)
                if match.group(2):
                    address = address.split(match.group(2), 1)[0]
                self.refresh = (int(match.group(1)[:9]), address.strip())
        self._boundary(tag)
        if tag in _VOID:
            return
        if tag == "title" and not foreign and not self._title_done and not not_rendered:
            self._in_title = True
            self._title = []
        style = re.sub(r"\s+", "", attributes.get("style", "").lower())
        self._stack.append((
            tag,
            hidden or "hidden" in attributes or bool(_HIDDEN_STYLE.search(style)),
            not_rendered or tag in _NOT_RENDERED,
            foreign or tag in _FOREIGN,
            noscript or tag == "noscript",
            heading or tag == "h1",
        ))
        self._open[tag] += 1

    def handle_startendtag(self, tag, attrs):
        foreign = self._state()[2] or tag in _FOREIGN
        self.handle_starttag(tag, attrs)
        if foreign and tag not in _VOID:
            self.handle_endtag(tag)
        elif tag in ("script", "style"):
            # A browser ignores the slash and treats what follows as script text.
            self.set_cdata_mode(tag)

    def handle_endtag(self, tag):
        if self._in_title:
            if tag != "title":
                return
            self._in_title = False
            self._title_done = True
        if not self._open[tag]:
            return
        self._boundary(tag)
        while self._pop() != tag:
            pass

    def _pop(self):
        tag = self._stack.pop()[0]
        self._open[tag] -= 1
        return tag

    def _boundary(self, tag):
        mark = _JOIN if tag in _INLINE else " "
        for bucket in (self.visible, self.hidden, self.noscript, self.headings):
            if bucket and bucket[-1] is not mark:
                bucket.append(mark)

    def handle_data(self, data):
        if self._in_title:
            self._title.append(data)
            return
        hidden, not_rendered, foreign, noscript, heading = self._state()
        if not_rendered or (self._stack and self._stack[-1][0] == "title"):
            return
        if noscript:
            self.noscript.append(data)
        elif hidden:
            self.hidden.append(data)
        else:
            self.visible.append(data)
            if heading:
                self.headings.append(data)

    @property
    def title(self):
        return "".join(self._title or [])


_NORMALIZE = {c: None for c in (
    0xAD, 0x34F, 0x61C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x3164, 0xFEFF, 0xFFA0,
    *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2070), *range(0xFE00, 0xFE10),
)}
_NORMALIZE |= dict.fromkeys((0x2018, 0x2019, 0x02BB, 0x02BC), "'")
_NORMALIZE |= dict.fromkeys(range(0x2010, 0x2016), "-")


def clean(text):
    """Collapse whitespace, unify quotes and dashes, drop characters that hide word breaks."""
    text = unicodedata.normalize("NFKC", text).translate(_NORMALIZE)
    if not text.isprintable():
        text = "".join(c if c.isprintable() else " " for c in text)
    return " ".join(text.split())


class Text:
    """Text searched two ways, because inline tags may or may not separate words."""

    def __init__(self, parts, squeeze=False):
        raw = "".join(parts)
        self.tight = clean(raw.replace(_JOIN, ""))
        spaced = clean(raw.replace(_JOIN, " ")) if _JOIN in raw else self.tight
        self.forms = (self.tight.casefold(), spaced.casefold())
        self.cased = (self.tight, spaced)
        # PDFs place glyphs, not words, so spaces inside words are common there.
        self.squeezed = self.forms[0].replace(" ", "") if squeeze else ""

    def count(self, term, masks=()):
        term = term.casefold()
        best = 0
        for form in dict.fromkeys(self.forms):
            if term in form:  # a plain search first, because almost every phrase is absent
                for mask in masks:
                    form = form.replace(mask, " ")
                best = max(best, sum(1 for _ in _phrase(term).finditer(form)))
        squeezed = term.replace(" ", "")
        if self.squeezed and len(squeezed) >= 8:  # shorter words would match by accident
            form = self.squeezed
            for mask in masks:
                form = form.replace(mask.replace(" ", ""), " ")
            best = max(best, form.count(squeezed))
        return best

    def contains(self, needle):
        return any(needle in form for form in self.forms)

    def __len__(self):
        return len(self.tight)


@functools.lru_cache(maxsize=1024)
def _phrase(term):
    return re.compile(rf"(?<!\w){re.escape(term)}(?!\w)")


class Page:
    def __init__(self, markup, parse_seconds=PARSE_SECONDS):
        parser = PageParser()
        # CPU time of this thread, so a busy neighbour cannot use up the allowance.
        end = time.thread_time() + parse_seconds
        self.complete = True
        for start in range(0, len(markup), 65536):
            if time.thread_time() > end:
                self.complete = False
                break
            parser.feed(markup[start : start + 65536])
        else:
            parser.close()
        self.title = clean(parser.title)[:300]
        self.visible = Text(parser.visible)
        self.hidden = Text(parser.hidden)
        self.noscript = Text(parser.noscript)
        self.heading = Text(parser.headings)
        self.headline = Text([self.title, " | ", self.heading.tight[:1000]])
        self.resources = [r.lower() for r in parser.resources]
        self.refresh = parser.refresh


class Document:
    """The text of a PDF or a plain text file, with the same interface as Page."""

    def __init__(self, text, titles=(), squeeze=True, complete=True):
        titles = [t for t in map(clean, titles) if t]
        self.complete = complete
        self.title = titles[0][:300] if titles else ""
        self.visible = Text([text], squeeze)
        self.hidden = self.noscript = self.heading = Text([])
        self.headline = Text([" | ".join(titles)[:5000]], squeeze)
        self.resources = []
        self.refresh = None


_PDF_STREAM = re.compile(rb"(?<!end)stream\r?\n")
_PDF_TITLE = re.compile(rb"/Title\s*(\((?:[^()\\]|\\.|\([^()]*+\))*+\)|<[0-9A-Fa-f\s]*+>)", re.S)
_PDF_TOKEN = re.compile(
    rb"(?P<text>\((?:[^()\\]|\\.|\([^()]*+\))*+\)|<[0-9A-Fa-f\s]*+>)"
    rb"|(?P<kern>-\d{3,})|(?P<move>\bT[dDm*]|\bET\b|['\"])", re.S)
_PDF_ESCAPE = re.compile(rb"\\([0-7]{1,3}|\r\n|.)", re.S)
_PDF_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b" ", b"f": b" ", b"\n": b"", b"\r": b"", b"\r\n": b""}
_PDF_CMAP_BLOCK = re.compile(rb"beginbf(char|range)(.*?)endbf", re.S)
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

    return _PDF_ESCAPE.sub(unescape, token[1:-1]), False


def _pdf_label(token):
    raw, _ = _pdf_string(token)
    return raw[2:].decode("utf-16-be", "replace") if raw[:2] == b"\xfe\xff" else raw.decode("cp1252", "replace")


def _pdf_cmap(data):
    """{(code width, code): text} from a ToUnicode table."""
    table = {}
    for block in _PDF_CMAP_BLOCK.finditer(data):
        values, group = [], None  # hex strings, or lists of them inside [ ]
        for item in _PDF_CMAP_ITEM.finditer(block.group(2)):
            if item.group(2):
                group = []
            elif item.group(3):
                values.append(group or [])
                group = None
            else:
                (values if group is None else group).append(_pdf_string(b"<" + item.group(1) + b">")[0])
        step = 2 if block.group(1) == b"char" else 3
        for start in range(0, len(values) - step + 1, step):
            low, high, target = values[start], values[start + step - 2], values[start + step - 1]
            if not isinstance(low, bytes) or not isinstance(high, bytes):
                continue
            first = int.from_bytes(low, "big")
            count = min(int.from_bytes(high, "big") - first + 1, 65536 - len(table))
            for offset in range(count):
                if isinstance(target, list):
                    if offset >= len(target):
                        break
                    text = target[offset].decode("utf-16-be", "replace")
                else:
                    text = target.decode("utf-16-be", "replace")
                    if offset and text:
                        text = text[:-1] + chr(min(ord(text[-1]) + offset, 0x10FFFF))
                table[len(low), first + offset] = text
    return table


def read_pdf(data, seconds=PARSE_SECONDS, max_decoded=MAX_DECODED_BYTES):
    """Pull searchable text from a PDF without a PDF library.

    This is an evidence search, not a renderer. Content streams are inflated under
    a hard cap. Strings are read as plain text and again through every ToUnicode
    table in the file, because working out which font uses which table would need a
    full PDF parser. The wrong table gives noise. Noise does not spell a state name.
    """
    end = time.thread_time() + seconds
    room = max_decoded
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
        if b"/FlateDecode" in header or b"/Fl " in header:
            try:
                stream = zlib.decompressobj().decompress(view[match.end() : stop], room)
            except zlib.error:
                continue
        elif b"/Filter" in header:
            continue
        else:
            stream = data[match.end() : min(stop, match.end() + room)]
        room -= len(stream)
        if b"beginbfchar" in stream or b"beginbfrange" in stream:
            if len(tables) < 40:
                tables.append(_pdf_cmap(stream))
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
    for table in tables:
        if time.thread_time() > end:
            complete = False
            break
        width = max((key[0] for key in table), default=1)
        texts.append("".join(
            p if isinstance(p, str) else "".join(
                table.get((width, int.from_bytes(p[i : i + width], "big")), "") for i in range(0, len(p), width))
            for p in pieces))
    titles = [_pdf_label(m.group(1)) for blob in titled for m in list(_PDF_TITLE.finditer(blob))[:200]]
    return Document(" \n ".join(texts), titles, complete=complete)


_CHARSETS = {
    "utf-8": "utf-8", "utf8": "utf-8", "us-ascii": "cp1252", "ascii": "cp1252", "iso-8859-1": "cp1252",
    "latin1": "cp1252", "windows-1252": "cp1252", "cp1252": "cp1252", "utf-16": "utf-16",
    "utf-16le": "utf-16-le", "utf-16be": "utf-16-be",
}


def decode_body(body, headers):
    """Decode with a short list of charsets, so a page cannot select an unusual codec."""
    if body.startswith((b"\xff\xfe", b"\xfe\xff")):
        return body.decode("utf-16", "replace")
    declared = _CHARSETS.get((headers.get_content_charset() or "").lower())
    if declared:
        return body.decode(declared, "replace").lstrip("\ufeff")
    try:
        return body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return body.decode("cp1252", "replace")


def host_matches(host, suffixes):
    return any(host == s or host.endswith("." + s) for s in suffixes)


def find_reject_signal(page, final_host=""):
    """Return why the page looks parked, for sale or injected with spam, or None."""
    if host_matches(final_host, PARKING_HOSTS):
        return f"the link ends at a domain parking service ({final_host})"
    for source in page.resources:
        with contextlib.suppress(ValueError):
            source_host = urlsplit(urljoin("https://page.invalid/", source)).hostname or ""
            if host_matches(source_host, PARKING_HOSTS):
                return f"the page loads a domain parking service ({source_host})"
    short = len(page.visible) < SHORT_PAGE_CHARS

    parked = [p for p in PARKED_PHRASES if page.headline.count(p)]
    if parked:
        return f"parked or for sale: title or heading says {parked[0]!r}"
    parked = [p for p in PARKED_PHRASES if page.visible.count(p) or page.hidden.count(p)]
    if len(parked) >= 2 or (parked and short):
        return f"parked or for sale: page says {', '.join(map(repr, parked[:3]))}"

    for label, phrases in SPAM_GROUPS:
        headline = [p for p in phrases if page.headline.count(p)]
        if headline:
            return f"{label}: title or heading says {headline[0]!r}"
        counts = {}
        for phrase in phrases:
            if phrase not in HEADLINE_ONLY_PHRASES:
                found = page.visible.count(phrase) + page.hidden.count(phrase)
                if found:
                    counts[phrase] = found
        if len(counts) >= 2 or sum(counts.values()) >= 4 or (counts and short):
            return f"{label}: page says {', '.join(map(repr, list(counts)[:3]))}"
    return None


def find_waf(status, headers, page):
    """Name the vendor if this is a refusal or a challenge. It is never solved."""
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
        # Real pages can quote these words, so they count only on a short page.
        if len(page.visible) < SHORT_PAGE_CHARS:
            for vendor, phrase in WAF_TEXT:
                if page.visible.contains(phrase) or page.noscript.contains(phrase):
                    return vendor
        if len(page.visible) < 200:
            for vendor, marker in WAF_RESOURCES:
                if any(marker in source for source in page.resources):
                    return vendor
    return "unidentified" if status in (403, 429) else None


def find_soft_404(page, final_path):
    if SOFT_404_PATH.search(final_path.split("?", 1)[0]):
        return f"the link ends at an error page ({final_path[:80]})"
    for label, text in (("title", page.title.casefold()), ("heading", page.heading.tight.casefold()[:300])):
        # A title such as "Page not found | Nebraska DHHS" is split on separators.
        for piece in (text, *re.split(r"\s[|:\u00bb-]\s", text)):
            if SOFT_404_HEADLINES.search(piece):
                return f"HTTP 200 but the {label} says {piece[:80]!r}"
    if len(page.visible) < SHORT_PAGE_CHARS and SOFT_404_BODY.search(page.visible.forms[1]):
        return "HTTP 200 but the page says the content is missing"
    return None


# --- Policy -------------------------------------------------------------------

def canonical_host(host):
    return host.removeprefix("www.")


class Policy:
    """scripts/link_policy.json, validated strictly so that a typo cannot loosen it."""

    SECTIONS = ("official_hosts", "publisher_hosts", "denied_hosts", "waf_gated_urls", "url_overrides",
                "pinned_documents")

    def __init__(self, raw):
        if not isinstance(raw, dict):
            raise ConfigError("the policy must be a JSON object")
        unknown = set(raw) - set(self.SECTIONS) - {"about"}
        if unknown:
            raise ConfigError(f"unknown policy sections: {', '.join(sorted(unknown))}")
        self.official = self._hosts(raw, "official_hosts", {"states", "evidence"})
        self.publisher = self._hosts(raw, "publisher_hosts", {"fields", "max_connections"})
        self.denied = dict(HARD_DENIED_HOSTS)
        self.denied.update({h: e["reason"] for h, e in self._hosts(raw, "denied_hosts", set()).items()})
        self.waf = self._urls(raw, "waf_gated_urls", {"declared_on"})
        self.overrides = self._urls(raw, "url_overrides", {"identity_any", "terms_any"})
        self.documents = self._urls(raw, "pinned_documents", {"sha256", "confirmed_on"})

        for host, entry in self.official.items():
            states = entry["states"]
            if not isinstance(states, list) or not states or not set(states) <= set(STATE_NAMES):
                raise ConfigError(f"official_hosts {host}: states must be a list of known abbreviations")
            evidence = entry["evidence"]
            if not isinstance(evidence, list) or not evidence or not all(
                str(link).startswith("https://") for link in evidence
            ):
                raise ConfigError(f"official_hosts {host}: evidence must be a list of https URLs")
        for host, entry in self.publisher.items():
            if not isinstance(entry["fields"], list) or not entry["fields"] or "boards" in entry["fields"]:
                raise ConfigError(f"publisher_hosts {host}: fields must be a list and can never include boards")
            if not isinstance(entry["max_connections"], int) or not 1 <= entry["max_connections"] <= 8:
                raise ConfigError(f"publisher_hosts {host}: max_connections must be 1 to 8")
        for section, key, entries in (("waf_gated_urls", "declared_on", self.waf),
                                      ("pinned_documents", "confirmed_on", self.documents)):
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
        if owner or host.endswith((".gov", ".mil")):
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
            raise ConfigError(f"duplicate JSON key {key!r}: the first value would be silently ignored")
        result[key] = value
    return result


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)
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
    names = {name.casefold().replace(" ", ""): state for state, name in STATE_NAMES.items()}
    return names.get(labels[-2])


def _find_term(page, terms, minimum, masks=()):
    """First term in the title or main heading, or used often enough in the text."""
    for term in terms:
        if page.headline.count(term, masks):
            return f"{term!r} in the title or heading"
    counts = {term: page.visible.count(term, masks) for term in terms}
    best = max(counts, key=counts.get)
    if counts[best] >= minimum:
        return f"{best!r} in the text ({counts[best]})"
    return None


def _find_identity(page, state, topics, host):
    terms = (STATE_NAMES[state].casefold(), *EXTRA_IDENTITY_TERMS.get(state, ()))
    hit = _find_term(page, terms, 1, IDENTITY_MASKS.get(state, ()))
    if hit:
        return hit
    # An abbreviation counts only in an official-looking phrase, matched with its
    # case: "MD" and "PA" mean something else on these pages.
    pattern = re.compile(rf"(?<!\w)(?:{state} (?:State )?(?:Board|Department|Dept)|{state}\.gov)(?!\w)")
    if any(pattern.search(text) for text in (page.title, *page.visible.cased)):
        return f"{state!r} with an agency name"
    if host_owner(host) == state and all(topic.startswith(LEGAL_SOURCE_FIELDS) for topic in topics):
        return f"legal text on a host the state controls ({host})"
    return None


def verify_content(page, references, host="", override=None):
    """Return (evidence found, evidence missing). A pass needs nothing missing."""
    found, missing = [], []

    def record(label, hit, failure):
        (found if hit else missing).append(f"{label}: {hit or failure}")

    if override:
        for label, key in (("identity", "identity_any"), ("subject", "terms_any")):
            record(label, _find_term(page, override[key], 1), "none of " + ", ".join(override[key]))
        return found, missing
    for state, topics in required_terms(references).items():
        if state is not None:
            record(f"{state} identity", _find_identity(page, state, topics, host), f"{STATE_NAMES[state]} is not named")
        for topic, wanted in topics.items():
            if wanted is None:
                missing.append(f"{topic}: no expected terms are defined, add them to FIELD_TERMS or url_overrides")
            else:
                record(f"{state or 'top level'} {topic}", _find_term(page, wanted, 2), f"no term such as {wanted[0]!r}")
    return found, missing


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
    evidence: list = dataclasses.field(default_factory=list)
    attempts: int = 0
    seconds: float = 0.0
    permanent: bool = False
    publisher: bool = False
    waf_declared: bool = False
    sha256: str | None = None  # documents only

    @property
    def needs_declaration(self):
        return self.outcome == WAF_GATED and not self.waf_declared

    def fails(self, strict=False):
        if self.outcome == OK:
            return False
        if strict or self.outcome in ALWAYS_FAIL:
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
            "evidence": self.evidence,
            "document_sha256": self.sha256,
            "waf_declared": self.waf_declared,
            "needs_declaration": self.needs_declaration,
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
                    raise network_error("not checked: the run time budget was used up", retryable=False)
                self._follow(result)
                break
            except CheckError as exc:
                result.outcome, result.detail, result.permanent = exc.outcome, exc.detail, exc.permanent
                if not exc.retryable:
                    break
            except Exception as exc:  # a checker bug must never look like a pass
                result.outcome = CONTENT_MISMATCH
                result.detail = f"internal checker error, so the page is unverified: {type(exc).__name__}: {exc}"
                break
            if attempt == 1:
                time.sleep(self.retry_delay)
        result.seconds = time.monotonic() - started
        result.publisher = self.policy.is_publisher(url)
        result.waf_declared = url in self.policy.waf
        return result

    def _follow(self, result):
        """Request the link, vetting every hop, then judge the page it ends on."""
        url = result.url
        seen = set()
        time_left = self.url_timeout
        while True:
            target = vet_url(url)
            reason = self.policy.denial(target.host)
            if reason:
                raise blocked(f"{target.host} is on the denylist: {reason}")
            if not seen:
                problem = self.policy.host_problem(target.host, result.references)
                if problem:
                    raise blocked(problem)
            if target.url in seen:
                raise blocked("redirect loop (the site may insist on cookies, which are not kept)")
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
            page = None
            if response.status in REDIRECT_STATUSES and response.headers.get("Location"):
                location = response.headers["Location"]
            else:
                page = self._parse(response)
                location = self._meta_refresh(page, target) if response.status == 200 else None
                if location is None:
                    self._judge(result, target, response, page)
                    return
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
            raise blocked(f"the redirect drops from https to http ({url[:200]})")
        return url

    @staticmethod
    def _meta_refresh(page, target):
        """A quick meta refresh is a redirect. A slow one, or one to itself, is a reload."""
        if page is None or page.refresh is None:
            return None
        delay, address = page.refresh
        if delay > 10 or not address:
            return None
        with contextlib.suppress(CheckError, ValueError):
            if vet_url(urljoin(target.url, address)).url == target.url:
                return None
        return address

    @staticmethod
    def _parse(response):
        if response.kind in ("text/html", "application/xhtml+xml"):
            page = Page(decode_body(response.body, response.headers))
            if not page.complete:
                response.problem = response.problem or "the page took too long to parse"
            return page
        if response.kind == "text/plain":
            return Document(decode_body(response.body, response.headers), squeeze=False)
        if b"%PDF-" in response.body[:1024]:
            document = read_pdf(response.body)
            response.partial = response.partial or not document.complete
            return document
        response.problem = response.problem or f"the response is {response.kind}, which cannot be read as a page"
        return None

    def _judge(self, result, target, response, page):
        result.title = page.title if page else ""

        def settle(outcome, detail):
            result.outcome, result.detail = outcome, detail

        signal = find_reject_signal(page, target.host) if page else None
        if signal:
            return settle(HIJACKED, signal)
        for host, vendor in WAF_HOSTS.items():
            if host_matches(target.host, (host,)):
                return settle(WAF_GATED, f"sent to a challenge page ({vendor}), HTTP {response.status}")
        problem = self.policy.host_problem(target.host, result.references)
        if problem:
            return settle(BLOCKED, f"the link ends off policy: {problem}")
        vendor = find_waf(response.status, response.headers, page)
        if vendor:
            return settle(WAF_GATED, f"refused by a firewall or challenge page ({vendor}), HTTP {response.status}")
        if response.status != 200:
            return settle(HTTP_ERROR, f"HTTP {response.status}")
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
        missing_page = find_soft_404(page, target.path)
        if missing_page:
            return settle(SOFT_404, missing_page)
        found, missing = verify_content(page, result.references, target.host, self.policy.overrides.get(result.url))
        result.evidence = found
        if missing:
            hint = ""
            if not response.is_page:
                hint = (f". Text found in the document: {len(page.visible)} characters. If a person confirms it, "
                        f"add it to pinned_documents with SHA-256 {result.sha256}")
            elif len(page.visible) < 200:
                hint = (f". Only {len(page.visible)} characters of text arrived without JavaScript: if the "
                        "page is right, add a url_overrides entry for words it does send")
            return settle(CONTENT_MISMATCH, "; ".join(missing) + hint)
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

def policy_warnings(policy, links, results, only):
    """Entries that no longer do anything. A stale exception is a standing risk."""
    if only:
        return []
    used = set()
    for url in links:
        with contextlib.suppress(CheckError):
            used.add(canonical_host(vet_url(url).host))
    for result in results:
        if result.final_url:
            used.add(canonical_host(urlsplit(result.final_url).hostname or ""))
    warnings = [f"official_hosts: {host} is not used by the data file" for host in policy.official if host not in used]
    for name, section in (("waf_gated_urls", policy.waf), ("url_overrides", policy.overrides),
                          ("pinned_documents", policy.documents)):
        warnings += [f"{name}: {url} is not in the data file" for url in section if url not in links]
    for result in results:
        if result.waf_declared and result.outcome == OK and result.status:
            warnings.append(f"waf_gated_urls: {result.url} now passes, so the declaration can be removed")
    return warnings


def is_inconclusive(results):
    """True when most official links went unverified for reasons nobody has declared."""
    official = [r for r in results if not r.publisher]
    unverified = [r for r in official if r.outcome == NETWORK_ERROR or r.needs_declaration]
    return bool(official) and len(unverified) * 2 > len(official)


def build_report(*, mode, transport, data_path, results, problems, warnings, strict, only, seconds):
    failing = [r for r in results if r.fails(strict)]
    inconclusive = mode == "live" and is_inconclusive(results)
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
    verdict = {0: "passed", 1: "FAILED", 3: "INCONCLUSIVE: most official links could not be verified"}
    lines += [
        f"Result: **{verdict[report['exit_code']]}**. {report['links']} unique links from "
        f"{report['references']} fields, {report['failing']} failing, {report['seconds']} seconds, "
        f"{report['started_utc']}.",
        "", "| Outcome | Links |", "| --- | ---: |",
        *(f"| {outcome} | {count} |" for outcome, count in report["totals"].items()), "",
    ]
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
    if report["needs_waf_declaration"]:
        lines += [
            "## Undeclared firewall refusals", "",
            "Open each link in a browser. If the page is right, add it to `waf_gated_urls` in "
            "`scripts/link_policy.json` with the date and a reason.", "",
            *(f"- {markdown_safe(url, 300)}" for url in report["needs_waf_declaration"]), "",
        ]
    if report["policy_warnings"]:
        lines += ["## Policy housekeeping", "", *(f"- {markdown_safe(w, 300)}" for w in report["policy_warnings"]), ""]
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
    parser.add_argument("--strict", action="store_true", help="fail on every outcome except ok")
    parser.add_argument("--json", metavar="PATH", help="write the full report as JSON ('-' for stdout)")
    parser.add_argument("--summary", metavar="PATH", help="write a Markdown summary ('-' for stdout)")
    parser.add_argument("--workers", type=int, default=24)
    parser.add_argument("--timeout", type=float, default=15.0, help="seconds allowed for one request")
    parser.add_argument("--budget", type=float, default=240.0, help="seconds after which no new link is started")
    args = parser.parse_args(argv)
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
        links, problems = collect_links(load_json(args.data), args.only)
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
        warnings=policy_warnings(policy, links, results, args.only), strict=args.strict, only=args.only,
        seconds=time.monotonic() - started,
    )
    for problem in problems:
        print(f"DATA {console_safe(problem)}", file=log)
    for result in results:
        if result.outcome != OK:
            flag = "FAIL" if result.fails(args.strict) else "note"
            users = ", ".join(str(r) for r in result.references[:3])
            print(f"{flag} {result.outcome} {console_safe(result.url)} [{users}] {console_safe(result.detail)}", file=log)
    for url in report["needs_waf_declaration"]:
        print(f"note needs a waf_gated_urls declaration: {console_safe(url)}", file=log)
    for warning in report["policy_warnings"]:
        print(f"note {console_safe(warning)}", file=log)
    totals = ", ".join(f"{count} {outcome}" for outcome, count in report["totals"].items() if count)
    print(f"{mode}: {report['links']} links, {report['failing']} failing ({totals or 'none'})", file=log)
    if report["inconclusive"]:
        print("INCONCLUSIVE: most official links could not be verified in this run", file=log)
    if args.json:
        write_output(args.json, json.dumps(report, indent=2, ensure_ascii=False))
    if args.summary:
        write_output(args.summary, render_markdown(report))
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
