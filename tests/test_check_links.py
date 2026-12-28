"""Tests for scripts/check_links.py. Nothing here touches the network.

Pages are synthetic. Addresses are injected, so a test can answer DNS however it
likes and see exactly which address the checker opens a socket to.
"""
import contextlib
import datetime
import gzip
import io
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_links as cl  # noqa: E402

PUBLIC = "93.184.215.14"
PUBLIC_2 = "151.101.1.69"
NC_URL = "https://registry.ncdhhs.gov/verify"
CNA = [cl.Reference("NC", "boards.cna_registry_url")]
BON = [cl.Reference("NC", "boards.nursing_bon_url")]
EVIL = "https://evil.example-ads.com/"


def days_ago(days):
    return (datetime.datetime.now(datetime.UTC).date() - datetime.timedelta(days=days)).isoformat()


def page(title="NC Nurse Aide Registry", body="", head=""):
    return f"<!doctype html><html><head><title>{title}</title>{head}</head><body>{body}</body></html>"


OFFICIAL = page(
    "Verify Registry Listings",
    "<h1>Nurse Aide I Registry</h1><p>North Carolina Department of Health and Human Services. "
    "Search for a nurse aide by name.</p>",
)
FILLER = "<p>" + "Agency news, office hours and public meeting notes for residents. " * 60 + "</p>"


def http_response(body="", status=200, headers=None, *, length=True):
    data = body.encode() if isinstance(body, str) else body
    fields = {"Content-Type": "text/html; charset=utf-8", **(headers or {})}
    if length:
        fields.setdefault("Content-Length", str(len(data)))
    lines = [f"HTTP/1.1 {status} X", *(f"{k}: {v}" for k, v in fields.items() if v is not None)]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + data


def redirect(location, status=302):
    return http_response("", status, {"Location": location})


class FakeSocket:
    def __init__(self, answer):
        self._answer = answer
        self._stream = io.BytesIO()
        self.request = b""
        self.closed = False

    def settimeout(self, _seconds):
        pass

    def sendall(self, data):
        self.request += data
        self._stream = io.BytesIO(self._answer(self.request))

    def recv_into(self, buffer):
        return self._stream.readinto(buffer)

    def recv(self, size):
        return self._stream.read(size)

    def close(self):
        self.closed = True


class FakeWeb:
    """Answers by URL. A list value is served one item per request."""

    uses_proxy = False
    description = "test"

    def __init__(self, routes):
        self.routes = {url: list(v) if isinstance(v, list) else v for url, v in routes.items()}
        self.requests = []

    def answer(self, host):
        def respond(request):
            path = request.split(b" ", 2)[1].decode()
            url = f"https://{host}{path}"
            self.requests.append((url, request.decode()))
            value = self.routes[url]
            return value.pop(0) if isinstance(value, list) else value
        return respond

    def open(self, host, _deadline):
        return FakeSocket(self.answer(host))


def make_policy(**sections):
    raw = json.loads((ROOT / "scripts" / "link_policy.json").read_text(encoding="utf-8"))
    raw.update(sections)
    return cl.Policy(raw)


def run(transport, url=NC_URL, references=CNA, policy=None, **options):
    options.setdefault("retry_delay", 0)
    options.setdefault("gate", cl.HostGate(interval=0))
    return cl.Checker(policy or make_policy(), transport, **options).check(url, list(references))


def judge(body, status=200, headers=None, **options):
    return run(FakeWeb({NC_URL: http_response(body, status, headers)}), **options)


def direct(answers, web=None, connections=None):
    """A real DirectTransport with injected DNS and sockets. TLS is a pass-through."""
    lookups = []

    def resolver(host):
        lookups.append(host)
        value = answers[host]
        return value(len(lookups)) if callable(value) else value

    def connector(address, port, timeout):
        connections.append((address, port))
        return address

    def tls(address, host, timeout):
        return FakeSocket(web.answer(host))

    connections = [] if connections is None else connections
    transport = cl.DirectTransport(resolver, connector, tls)
    transport.lookups, transport.connections = lookups, connections
    return transport


class OutcomeTests(unittest.TestCase):
    def assertOutcome(self, result, outcome, *, fails=None):
        self.assertEqual(result.outcome, outcome, result.detail)
        if fails is not None:
            self.assertIs(result.fails(), fails, result.detail)

    def test_official_page_passes(self):
        result = judge(OFFICIAL)
        self.assertOutcome(result, cl.OK, fails=False)
        self.assertEqual(len(result.evidence), 2)

    def test_status_200_alone_never_passes(self):
        for body in ("", "<html></html>", page("Welcome", "<p>Hello</p>"), page("Verify", FILLER)):
            with self.subTest(body=body[:40]):
                self.assertOutcome(judge(body), cl.CONTENT_MISMATCH, fails=True)

    def test_hijacked_200_with_unrelated_content(self):
        body = page("Ten kitchen gadgets worth buying", "<h1>Best blenders</h1>" + FILLER)
        self.assertOutcome(judge(body), cl.CONTENT_MISMATCH, fails=True)

    def test_hijacked_200_with_gambling_content(self):
        body = page("Situs Slot Gacor Hari Ini", "<h1>Judi online terpercaya</h1>" + FILLER)
        self.assertOutcome(judge(body), cl.HIJACKED, fails=True)

    def test_hijack_that_keeps_the_old_words_still_fails(self):
        body = OFFICIAL.replace("</body>", FILLER + "<p>Play at the best online casino with free spins</p></body>")
        self.assertOutcome(judge(body), cl.HIJACKED, fails=True)

    def test_hidden_spam_on_an_official_page_is_a_compromise(self):
        for hide in ('style="position:absolute; left:-9999px"', "hidden", 'style="display: none"'):
            with self.subTest(hide=hide):
                links = f"<div {hide}><a>buy cialis</a> <a>cheap viagra</a></div>"
                self.assertOutcome(judge(OFFICIAL.replace("</body>", links + FILLER + "</body>")), cl.HIJACKED, fails=True)

    def test_spam_split_by_tags_or_invisible_characters_is_found(self):
        for text in ("on<b>line cas</b>ino", "on\u200bline ca\u00adsino", "online&nbsp;casino", "ONLINE\n CASINO"):
            with self.subTest(text=text):
                self.assertOutcome(judge(page("Nurse aide", f"<p>North Carolina {text}</p>")), cl.HIJACKED)

    def test_parked_pages(self):
        for body in (
            page("example.gov", "<p>This domain is for sale. Nurse aide North Carolina.</p>"),
            page("Domain expired", ""),
            page("ncreg", '<script src="https://sedoparking.com/frmpark/x.js"></script>'),
            page("Account Suspended", FILLER),
        ):
            with self.subTest(body=body[:60]):
                self.assertOutcome(judge(body), cl.HIJACKED, fails=True)

    def test_sale_and_parking_pages_on_a_listed_host(self):
        """The page names the state and the subject, and the host is in official_hosts."""
        hosts = (
            ("https://www.ncbon.com/", "NC", "boards.nursing_bon_url", "ncbon.com",
             "North Carolina nursing, nurse aide registry, nurse license."),
            ("https://credentia.com/test-takers/sc/", "SC", "boards.cna_registry_url", "credentia.com",
             "South Carolina nurse aide registry. Verify a nurse aide."),
            # The name on sale is the registered one, not the subdomain.
            ("https://azbn.boardsofnursing.org/", "AZ", "boards.cna_registry_url", "boardsofnursing.org",
             "Arizona nurse aide registry. Verify a nurse aide."),
        )
        bodies = {
            "is for sale": "<h1>{name} is for sale</h1>",
            "may be for sale": "<h1>{name} may be for sale</h1>",
            "the domain": "<h1>The domain {name} is for sale</h1>",
            "the domain name": "<h1>The domain name {name} is for sale</h1>",
            "available for purchase": "<h1>{name} is available for purchase</h1>",
            "in the text of a long page": FILLER + "<p>Good news: <b>www.{name}</b> is for sale.</p>",
            "in hidden text": FILLER + "<p hidden>{name} may be for sale</p>",
            "buy": "<h1>Buy {name}</h1>",
            "page is parked": "<h1>This page is parked</h1>",
            "site is parked": "<h1>This site is parked</h1>",
            "sponsored listings": "<h2>Related Searches</h2><p>The Sponsored Listings displayed above are served automatically by a "
                                  "third party.</p>",
            "AdSense for domains": '<script src="https://www.google.com/adsense/domains/caf.js"></script>',
            "GoDaddy parking": '<script src="https://img1.wsimg.com/parking-lander/static/js/main.js"></script>',
        }
        for url, state, field, name, subject in hosts:
            for label, body in bodies.items():
                with self.subTest(host=name, wording=label):
                    web = FakeWeb({url: http_response(page(name, body.format(name=name) + f"<p>{subject}</p>"))})
                    self.assertOutcome(run(web, url, [cl.Reference(state, field)]), cl.HIJACKED, fails=True)

    def test_ordinary_sentences_about_sales_and_parking_pass(self):
        url = "https://www.ncbon.com/"
        for body in (
            "<p>The licence list is for sale. Write to the board for a copy.</p>",
            "<h1>The license list is for sale</h1>",
            "<h1>Buy a license list</h1><p>The list of nurses may be for sale at the front desk.</p>",
            "<p>The exam handbook is available for purchase.</p>",
            "<p>The license list from ncbon.com is for sale.</p>",
            "<p>A list of licensees on www.ncbon.com is available for purchase.</p>",
            "<p>The handbook at https://www.ncbon.com is available for purchase.</p>",
            "<p>Be careful. The look-alike name my-ncbon.com may be for sale, and ncbon.com.example.net is for sale.</p>",
            "<h1>Buy a wall certificate at ncbon.com</h1>",
            "<p>The practice next door is for sale. Visitors to ncbon.com can ask for a transfer form.</p>",
            "<p>Our mobile testing site is parked behind the library. The mobile site is parked there until noon.</p>",
            "<p>Parking for visitors is on Lake Boone Trail. Sponsored continuing education listings are below.</p>",
            "".join(f'<script src="https://{source}"></script>' for source in (
                "pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", "www.google.com/adsense/search/ads.js",
                "img1.wsimg.com/blobby/go/site/script.js")),
        ):
            for filler in ("", FILLER):
                with self.subTest(body=body, long=bool(filler)):
                    markup = page("North Carolina Board of Nursing", "<p>North Carolina nursing licenses.</p>" + filler + body)
                    self.assertOutcome(run(FakeWeb({url: http_response(markup)}), url, BON), cl.OK, fails=False)

    def test_a_list_sold_at_a_listed_host_is_not_a_domain_sale(self):
        """Holds for every host in official_hosts, including the ones that are subdomains."""
        for host in make_policy().official:
            shop = "shop." + host.split(".", 1)[1] if host.count(".") > 1 else "shop." + host
            for text in (f"The list on {host} is available for purchase.", f"The list from www.{host} is for sale.",
                         f"The handbook at https://{shop} is available for purchase.", "The license list is for sale."):
                for body in (f"<h1>{text}</h1>", f"<p>{text}</p>", f"<p hidden>{text}</p>"):
                    with self.subTest(host=host, body=body):
                        self.assertIsNone(cl.find_reject_signal(cl.Page(page("Board", body)), "www." + host))

    def test_a_page_judged_without_a_host_is_not_for_sale(self):
        self.assertIsNone(cl.find_reject_signal(cl.Page(page("Lists", "<h1>Buy a list</h1><p>The license list is for sale.</p>"))))

    def test_gambling_pages_that_keep_the_state_and_the_subject(self):
        texts = {
            "Indonesian": "SLOT88 Toto Macau RTP Live, link alternatif, daftar akun gacor",
            "brands": "Best casinos: bet365, 1xBet, Stake, poker rooms, jackpot slots",
            "words only": "Casinos, poker rooms, jackpot, roulette and blackjack tables",
            "Turkish": "Deneme bonusu veren siteler, bahis siteleri, canl\u0131 bahis, ka\u00e7ak iddaa",
            "Vietnamese": "Nh\u00e0 c\u00e1i uy t\u00edn, c\u00e1 c\u01b0\u1ee3c b\u00f3ng \u0111\u00e1, t\u00e0i x\u1ec9u",
            "Thai": "\u0e2a\u0e25\u0e47\u0e2d\u0e15\u0e40\u0e27\u0e47\u0e1a\u0e15\u0e23\u0e07 \u0e1a\u0e32\u0e04\u0e32\u0e23\u0e48\u0e32\u0e2d\u0e2d\u0e19\u0e44\u0e25\u0e19\u0e4c",
            "Chinese": "\u6fb3\u95e8\u8d4c\u573a\u5b98\u7f51 \u7ebf\u4e0a\u535a\u5f69",
            "Korean": "\uc628\ub77c\uc778\uce74\uc9c0\ub178\ucd94\ucc9c \ubc14\uce74\ub77c\uc0ac\uc774\ud2b8",
            "Russian": "\u043b\u0443\u0447\u0448\u0435\u0435 \u043a\u0430\u0437\u0438\u043d\u043e, \u0441\u0442\u0430\u0432\u043a\u0438 \u043d\u0430 \u0441\u043f\u043e\u0440\u0442",
            "look-alike letters": "onlin\u0435 c\u0430sin\u043e fr\u0435\u0435 spins",
        }
        for name, text in texts.items():
            with self.subTest(name=name):
                self.assertOutcome(judge(OFFICIAL.replace("</body>", FILLER + f"<p>{text}</p></body>")), cl.HIJACKED, fails=True)
        for title in ("Slot88 Gacor Toto Macau 4D RTP Live", "Play blackjack"):
            with self.subTest(title=title):
                self.assertOutcome(judge(OFFICIAL.replace("Verify Registry Listings", title)), cl.HIJACKED, fails=True)

    def test_a_page_mostly_in_another_script_does_not_pass(self):
        greeting = "\u05d1\u05e8\u05d5\u05db\u05d9\u05dd \u05d4\u05d1\u05d0\u05d9\u05dd \u05dc\u05d0\u05ea\u05e8 "
        result = judge(OFFICIAL.replace("</body>", greeting * 30 + "</body>"))
        self.assertOutcome(result, cl.CONTENT_MISMATCH, fails=True)
        self.assertIn("not Latin", result.detail)
        self.assertOutcome(judge(OFFICIAL.replace("</body>", FILLER + greeting * 5 + "</body>")), cl.OK)

    def test_spam_in_link_targets_and_labels(self):
        links = "".join(f'<a href="https://online-casino-{i}.example.net/slot-gacor">more</a> ' for i in range(3))
        result = judge(OFFICIAL.replace("</body>", FILLER + links + "</body>"))
        self.assertOutcome(result, cl.HIJACKED, fails=True)
        self.assertIn("online-casino-0.example.net", result.detail)
        for label in ("alt", "title", "aria-label"):
            with self.subTest(label=label):
                body = OFFICIAL.replace("</body>", FILLER + f'<img src="x.png" {label}="online casino free spins"></body>')
                self.assertOutcome(judge(body), cl.HIJACKED, fails=True)
        harmless = ('<a href="/news/online-casino-warning">a</a>' * 5 + '<a href="https://gaming.example.net/casino">b</a>' * 5
                    + '<a href="https://www.consumer.gov/no-prescription-needed">c</a>' * 2)
        self.assertOutcome(judge(OFFICIAL.replace("</body>", FILLER + harmless + "</body>")), cl.OK)

    def test_a_page_that_sends_readers_to_a_denied_host_fails(self):
        """An older state help page prints the hijacked address, so linking to it is not safe."""
        for mention in ("The registry is at www.ncnar.org.", '<a href="https://www.ncnar.org/verify">Verify</a>'):
            with self.subTest(mention=mention):
                result = judge(OFFICIAL.replace("</body>", FILLER + mention + "</body>"))
                self.assertOutcome(result, cl.BLOCKED, fails=True)
                self.assertIn("ncnar.org", result.detail)

    def test_ordinary_state_portal_words_are_not_spam(self):
        body = OFFICIAL.replace("</body>", FILLER + (
            "<nav>Problem gambling help. Lottery. Casino control commission. Sports betting rules. Racing and gaming."
            " Warnings about buying medicine without a prescription. Sexual misconduct. Viagra and Cialis.</nav></body>"
        ))
        self.assertOutcome(judge(body), cl.OK)

    def test_soft_404(self):
        for body in (
            page("Page Not Found | NCDHHS", "<p>North Carolina nurse aide registry</p>"),
            page("404", "<p>North Carolina nurse aide registry nurse aide</p>"),
            page("NCDHHS", "<h1>Page not found</h1><p>North Carolina nurse aide nurse aide</p>"),
            page("North Carolina nurse aide", "<p>The page you are looking for could not be found.</p>"),
            page("North Carolina nurse aide", "<h1>We can\u2019t find that page</h1>"),
        ):
            with self.subTest(body=body[:80]):
                self.assertOutcome(judge(body), cl.SOFT_404, fails=True)

    def test_redirect_to_an_error_page_is_a_soft_404(self):
        end = "https://registry.ncdhhs.gov/errors/PageNotFoundError.aspx"
        web = FakeWeb({NC_URL: redirect("/errors/PageNotFoundError.aspx"), end: http_response(OFFICIAL)})
        self.assertOutcome(run(web), cl.SOFT_404, fails=True)

    def test_a_phone_number_with_area_code_404_is_not_an_error(self):
        body = page("Georgia Board of Nursing", "<h1>Call 404-555-0100</h1><p>Georgia nursing</p>")
        web = FakeWeb({"https://sos.ga.gov/nursing": http_response(body)})
        result = run(web, "https://sos.ga.gov/nursing", [cl.Reference("GA", "boards.nursing_bon_url")])
        self.assertOutcome(result, cl.OK)

    def test_http_errors(self):
        for status, fails in ((404, True), (410, True), (500, False), (503, False), (401, False)):
            with self.subTest(status=status):
                result = judge(OFFICIAL, status)
                self.assertOutcome(result, cl.HTTP_ERROR, fails=fails)
                self.assertTrue(result.fails(strict=True))

    def test_waf_pages(self):
        cases = (
            (403, {}, page("Access Denied", "")),
            (429, {}, ""),
            (200, {}, page("Just a moment...", "<noscript>Enable JavaScript and cookies to continue</noscript>")),
            (503, {"cf-mitigated": "challenge"}, page("x", "")),
            (200, {}, page("", '<iframe src="/_Incapsula_Resource?x=1"></iframe>')),
            (200, {}, page("Pardon Our Interruption", "")),
            (202, {"x-amzn-waf-action": "challenge"}, ""),
            (200, {}, page("Request Rejected", "<p>The requested URL was rejected. Please consult with your "
                                              "administrator. Your support ID is: 1</p>")),
            (200, {}, page("", "<noscript>Please enable JavaScript to view the page content.<br>Your support ID is: 1"
                               "</noscript>")),
            (200, {}, page("", "", '<script src="/TSPD/08e8ab2000?type=9"></script>')),
            (200, {}, page("Security check", "<div class='g-recaptcha'></div><p>Please complete the CAPTCHA.</p>"
                                             "<script src='https://www.google.com/recaptcha/api.js'></script>")),
            (200, {}, page("One moment", '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>')),
        )
        for status, headers, body in cases:
            with self.subTest(status=status, body=body[:70]):
                web = FakeWeb({NC_URL: http_response(body, status, headers)})
                result = run(web)
                self.assertOutcome(result, cl.WAF_GATED, fails=False)
                self.assertTrue(result.fails(strict=True))
                self.assertTrue(result.needs_declaration)
                self.assertEqual(len(web.requests), 1, "a refusal must not be retried")
                self.assertIn("link-checker", web.requests[0][1])
                self.assertNotIn("Mozilla", web.requests[0][1])

    def test_vendor_scripts_on_a_normal_page_are_not_a_challenge(self):
        body = OFFICIAL.replace("</body>", FILLER + '<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js">'
                                                    '</script><script src="/_Incapsula_Resource?a"></script></body>')
        self.assertOutcome(judge(body), cl.OK)

    def test_a_lookup_form_with_a_captcha_still_passes(self):
        form = '<form><input name="q"></form><script src="https://www.google.com/recaptcha/api.js"></script>'
        self.assertOutcome(judge(page("Search", "<h1>North Carolina Nurse Aide Registry</h1>" + form)), cl.OK)
        # A title alone cannot tell the form from a challenge page.
        self.assertOutcome(judge(page("North Carolina Nurse Aide Registry", form)), cl.WAF_GATED)

    def test_a_redirect_to_a_challenge_service_is_not_followed(self):
        web = FakeWeb({NC_URL: redirect("https://validate.perfdrive.com/x")})
        self.assertOutcome(run(web), cl.WAF_GATED, fails=False)
        self.assertEqual(len(web.requests), 1)

    def test_declared_waf_link(self):
        for days, needs_declaration in ((0, False), (170, False), (190, True), (-30, True)):
            with self.subTest(days=days):
                policy = make_policy(waf_gated_urls=[
                    {"url": NC_URL, "reason": "Opened in a browser and confirmed.", "declared_on": days_ago(days)}])
                result = judge("", 403, policy=policy)
                self.assertOutcome(result, cl.WAF_GATED, fails=False)
                self.assertIs(result.needs_declaration, needs_declaration)
                warnings = " ".join(cl.policy_warnings(policy, {NC_URL: CNA}, [result], False))
                self.assertIs("no longer counts" in warnings, needs_declaration)

    def test_a_dated_confirmation_settles_only_what_it_names(self):
        """Harmless pages the checker cannot read. Each stays red until a person confirms it, and again after 180 days."""
        shell = http_response(page("", '<div id="root"></div>', '<script src="/app.js"></script>'))
        script = http_response(OFFICIAL.replace("</body>", f'<script>location.href="{EVIL}"</script></body>'))

        class Silent(FakeWeb):
            def open(self, host, deadline):
                raise TimeoutError

        cases = {
            "app_shell": (FakeWeb({NC_URL: shell}), cl.CONTENT_MISMATCH),
            "redirect_loop": (FakeWeb({NC_URL: redirect("/verify")}), cl.BLOCKED),
            "http_hop": (FakeWeb({NC_URL: redirect("http://registry.ncdhhs.gov/verify/")}), cl.BLOCKED),
            "no_answer": (Silent({}), cl.NETWORK_ERROR),
            "leads_to evil.example-ads.com": (FakeWeb({NC_URL: script}), cl.BLOCKED),
        }

        def confirmed(covers, days=1):
            return make_policy(confirmed_urls=[{"url": NC_URL, "reason": "Opened in a browser and confirmed.",
                                                "covers": covers, "confirmed_on": days_ago(days)}])

        for covers, (web, outcome) in cases.items():
            with self.subTest(covers=covers):
                alone = run(web)
                self.assertOutcome(alone, outcome, fails=covers != "no_answer")
                self.assertTrue(alone.fails() or alone.unverified)
                result = run(web, policy=confirmed(covers))
                self.assertOutcome(result, outcome, fails=False)
                self.assertFalse(result.unverified)
                self.assertTrue(result.fails(strict=True))
                self.assertIn("confirmed it on", result.detail)
                other = "http_hop" if covers != "http_hop" else "app_shell"
                for policy in (confirmed(covers, days=190), confirmed(other)):
                    result = run(web, policy=policy)
                    self.assertTrue(result.fails() or result.unverified)
        never = {
            "hijacked": http_response(page("Online casino", "")), "404": http_response("", 404),
            "parked": http_response(page("Domain expired", "")), "soft 404": http_response(page("Page not found", "")),
            "off policy": redirect(EVIL), "http elsewhere": redirect("http://evil.example-ads.com/"),
        }
        for name, answer in never.items():
            for covers in cases:
                with self.subTest(name=name, covers=covers):
                    web = FakeWeb({NC_URL: answer, EVIL: http_response(page("", ""))})
                    self.assertTrue(run(web, policy=confirmed(covers)).fails())
        for bad in ({"covers": "hijacked_or_parked"}, {"covers": "leads_to"}, {"confirmed_on": "soon"}):
            with self.subTest(bad=bad), self.assertRaises(cl.ConfigError):
                make_policy(confirmed_urls=[{"url": NC_URL, "reason": "Opened and confirmed.", "covers": "app_shell",
                                             "confirmed_on": days_ago(1), **bad}])

    def test_a_waf_declaration_does_not_excuse_a_hijack(self):
        policy = make_policy(waf_gated_urls=[
            {"url": NC_URL, "reason": "Opened in a browser and confirmed.", "declared_on": "2026-01-02"}])
        self.assertOutcome(judge(page("Online casino", ""), 403, policy=policy), cl.HIJACKED, fails=True)

    def test_wrong_state_and_wrong_profession(self):
        self.assertOutcome(judge(OFFICIAL.replace("North Carolina", "Ohio")), cl.CONTENT_MISMATCH, fails=True)
        self.assertOutcome(judge(page("North Carolina Plumbing Board", FILLER)), cl.CONTENT_MISMATCH, fails=True)

    def test_a_single_passing_mention_is_not_evidence(self):
        body = page("North Carolina", FILLER + "<p>See also nurse aide.</p>")
        self.assertOutcome(judge(body), cl.CONTENT_MISMATCH)

    def test_names_inside_other_names(self):
        page_text = page("West Virginia Board of Nursing", "<p>nursing</p>")
        web = FakeWeb({"https://www.dhp.virginia.gov/": http_response(page_text)})
        result = run(web, "https://www.dhp.virginia.gov/", [cl.Reference("VA", "boards.nursing_bon_url")])
        self.assertOutcome(result, cl.CONTENT_MISMATCH)
        web = FakeWeb({"https://ksbn.kansas.gov/": http_response(page("Arkansas Board of Nursing", ""))})
        result = run(web, "https://ksbn.kansas.gov/", [cl.Reference("KS", "boards.nursing_bon_url")])
        self.assertOutcome(result, cl.CONTENT_MISMATCH)

    def test_abbreviation_counts_only_with_an_agency_name(self):
        self.assertOutcome(judge(page("Home", "<h1>NC Board of Nursing</h1>"), references=BON), cl.OK)
        self.assertOutcome(judge(page("Home", "<h1>Nursing in nc board rooms</h1>"), references=BON), cl.CONTENT_MISMATCH)

    def test_combined_boards_need_only_the_broader_words(self):
        url = "https://www.albme.gov/"
        medical = [cl.Reference("AL", f"boards.{f}") for f in ("medical_md_url", "osteopathic_do_url", "pa_board_url")]
        web = {url: http_response(page("Home", "<h1>Alabama Board of Medical Examiners</h1>"))}
        self.assertOutcome(run(FakeWeb(web), url, medical), cl.OK)
        self.assertOutcome(run(FakeWeb(web), url, medical[1:]), cl.CONTENT_MISMATCH)

    def test_every_state_that_shares_a_link_must_be_named(self):
        url = "https://credentia.com/"
        references = [cl.Reference(s, "boards.cna_registry_url") for s in ("PA", "TN")]
        web = {url: http_response(page("Home", "<h1>Pennsylvania nurse aide registry</h1>"))}
        self.assertOutcome(run(FakeWeb(web), url, references), cl.CONTENT_MISMATCH)
        self.assertOutcome(run(FakeWeb(web), url, references[:1]), cl.OK)

    def test_url_override_changes_the_words_but_keeps_the_check(self):
        override = {"url": NC_URL, "reason": "JavaScript page that sends only a title.",
                    "identity_any": ["ncdhhs"], "terms_any": ["license verification"]}
        policy = make_policy(url_overrides=[override])
        self.assertOutcome(judge(page("NCDHHS License Verification", ""), policy=policy), cl.OK)
        self.assertOutcome(judge(page("NCDHHS", ""), policy=policy), cl.CONTENT_MISMATCH)
        self.assertOutcome(judge(page("NCDHHS License Verification online casino", ""), policy=policy), cl.HIJACKED)

    def test_a_state_host_identifies_legal_text_but_not_a_board_page(self):
        url = "https://mgaleg.maryland.gov/2026RS/Statute_Web/ghg/19-1902.htm"
        web = {url: http_response(page("Statute text", "<p>Criminal history records check. Criminal history.</p>"))}
        rule = cl.Reference("MD", "prestart_checks.2.official_url", "criminal_background")
        self.assertOutcome(run(FakeWeb(web), url, [rule]), cl.OK)
        board = cl.Reference("MD", "boards.medical_md_url")
        web[url] = http_response(page("Medical", "<p>Criminal history records check. Criminal history.</p>"))
        self.assertOutcome(run(FakeWeb(web), url, [rule, board]), cl.CONTENT_MISMATCH)
        mt, nc, ri = (cl.Reference(state, "prestart_checks.2.official_url", "criminal_background")
                      for state in ("MT", "NC", "RI"))
        for elsewhere, reference, outcome in (
            ("https://www.ncdhhs.gov/x", nc, cl.CONTENT_MISMATCH),  # nothing in this name says who controls it
            ("https://www.ncleg.gov/x", nc, cl.OK),  # a legislature listed by name
            ("https://mca.legmt.gov/x", mt, cl.OK),
            ("https://webserver.rilegislature.gov/x", ri, cl.OK),
            ("https://www.ncleg.gov/x", ri, cl.BLOCKED),
            ("https://ncleg.example.gov/x", nc, cl.CONTENT_MISMATCH),
        ):
            with self.subTest(host=elsewhere, state=reference.state):
                web[elsewhere] = web[url]
                self.assertOutcome(run(FakeWeb(web), elsewhere, [reference]), outcome)
        board = cl.Reference("NC", "boards.medical_md_url")
        self.assertOutcome(run(FakeWeb(web), "https://www.ncleg.gov/x", [board]), cl.CONTENT_MISMATCH)

    def test_the_names_that_state_laws_use_for_these_checks(self):
        for state, url, kind, text, outcome in (
            ("MN", "https://www.revisor.mn.gov/statutes/cite/144.057", "criminal_background",
             "Background studies on licensees. A background study is required.", cl.OK),
            ("MN", "https://www.revisor.mn.gov/statutes/cite/144.057", "criminal_background",
             "A study of licensees is required. The study is public.", cl.CONTENT_MISMATCH),
            ("MA", "https://malegislature.gov/Laws/x", "criminal_background",
             "Criminal offender record information. The facility shall obtain criminal offender record information.", cl.OK),
            ("MA", "https://malegislature.gov/Laws/x", "criminal_background",
             "Offender information. The facility shall obtain record information.", cl.CONTENT_MISMATCH),
            ("UT", "https://le.utah.gov/x", "fair_chance_hiring",
             "Employment for Individuals with Criminal Records. A question on criminal records.", cl.OK),
            ("UT", "https://le.utah.gov/x", "fair_chance_hiring",
             "Employment records. A question on records of employment.", cl.CONTENT_MISMATCH),
        ):
            with self.subTest(state=state, text=text):
                name = cl.STATE_NAMES[state]
                web = {url: http_response(page(f"{name} law", f"<p>{name}. {text}</p>"))}
                rule = cl.Reference(state, "prestart_checks.1.official_url", kind)
                self.assertOutcome(run(FakeWeb(web), url, [rule]), outcome)

    def test_the_kind_beside_a_link_sets_its_subject(self):
        body = page("North Carolina statutes", "<p>Criminal history record check with fingerprints and criminal history</p>")
        for kind, outcome in (("criminal_background", cl.OK), ("abuse_or_misconduct_registry", cl.CONTENT_MISMATCH),
                              ("new_kind", cl.CONTENT_MISMATCH)):
            with self.subTest(kind=kind):
                references = [cl.Reference("NC", "prestart_checks.0.official_url", kind)]
                self.assertOutcome(judge(body, references=references), outcome)

    def test_field_without_expected_terms_cannot_pass_on_host_alone(self):
        self.assertOutcome(judge(OFFICIAL, references=[cl.Reference(None, "homepage")]), cl.CONTENT_MISMATCH)

    def test_non_html_cannot_be_verified(self):
        self.assertOutcome(judge("GIF89a", headers={"Content-Type": "image/gif"}), cl.CONTENT_MISMATCH)

    def test_checker_bug_is_a_failure_not_a_pass(self):
        with mock.patch.object(cl, "verify_content", side_effect=RuntimeError("bug")):
            self.assertOutcome(judge(OFFICIAL), cl.CONTENT_MISMATCH, fails=True)


class TitleTests(unittest.TestCase):
    def title(self, markup):
        return cl.Page(markup).title

    def test_odd_markup(self):
        cases = {
            "<TITLE\n lang='en'\t>\n  North&nbsp;Carolina&#32;Nurse&#x20;Aide\n</TITLE\n>": "North Carolina Nurse Aide",
            "<!-- <title>Fake</title> --><title>Real</title>": "Real",
            "<script>var t = '<title>Fake</title>';</script><title>Real</title>": "Real",
            "<svg><title>Icon</title></svg><title>Real</title>": "Real",
            "<template><title>Fake</title></template><title>Real</title>": "Real",
            "<title>Real</title><title>Second</title>": "Real",
            "<title data-x='>'>Real</title>": "Real",
            "<title>Real": "Real",
            "<p>no title</p>": "",
        }
        for markup, expected in cases.items():
            with self.subTest(markup=markup):
                self.assertEqual(self.title(markup), expected)

    def test_commented_out_or_scripted_evidence_does_not_count(self):
        body = ("<!-- North Carolina nurse aide nurse aide --><script>'North Carolina nurse aide nurse aide'</script>"
                "<style>/* North Carolina nurse aide nurse aide */</style>"
                "<div style='display:none'>North Carolina nurse aide nurse aide</div>"
                "<img alt='North Carolina nurse aide nurse aide'>")
        self.assertEqual(judge(page("Welcome", body)).outcome, cl.CONTENT_MISMATCH)

    def test_text_a_visitor_cannot_see_does_not_count(self):
        words = "<h2>North Carolina</h2><p>nurse aide nurse aide</p>"
        styles = ("display:/**/none", "opacity:0", "opacity: 0.0", "height:0;overflow:hidden", "max-height:0px; overflow:hidden",
                  "position:absolute;clip-path:inset(100%)", "position:absolute;clip:rect(0,0,0,0)",
                  "position:absolute;left:-99em", "transform:scale(0)", "font-size:0")
        hidden = [f'<div style="{style}">{words}</div>' for style in styles]
        hidden += [f"<{tag}>{words}</{tag}>" for tag in ("dialog", "video", "audio", "canvas", "object")]
        hidden += ["<datalist><option>North Carolina<option>nurse aide<option>nurse aide</datalist>",
                   f"<style>.x{{display:none}}</style><div class='a x'>{words}</div>",
                   f"<style>p{{color:red}} .y, #x{{opacity:0}}</style><div id=x>{words}</div>"]
        for body in hidden:
            with self.subTest(body=body[:60]):
                self.assertEqual(judge(page("Welcome", body)).outcome, cl.CONTENT_MISMATCH)

    def test_text_a_visitor_can_see_still_counts(self):
        words = "<h2>North Carolina</h2><p>nurse aide nurse aide</p>"
        shown = [f'<div style="{style}">{words}</div>' for style in (
            "opacity:0.9", "height:0", "left:-50%", "overflow:hidden;height:40px", "max-width:100%;overflow:hidden")]
        shown += [f"<dialog open>{words}</dialog>",
                  f"<style>@media print{{.x{{display:none}}}}</style><div class=x>{words}</div>",
                  f"<style>@media print{{.y{{color:red}} .x{{display:none}}}} .z{{color:red}}</style><div class=x>{words}</div>",
                  f"<style>.x{{display:none}} .x.on{{display:block}}</style><div class='x on'>{words}</div>",
                  f"<!-- <style>.x{{display:none}}</style> --><div class=x>{words}</div>"]
        for body in shown:
            with self.subTest(body=body[:60]):
                self.assertEqual(judge(page("Welcome", body)).outcome, cl.OK)

    def test_html_time_limit(self):
        late = cl.Page(OFFICIAL, parse_seconds=-1)
        self.assertFalse(late.complete)
        with mock.patch.object(cl, "Page", return_value=late):
            self.assertIn("too long to parse", judge(OFFICIAL).detail)

    def test_self_closing_script_does_not_turn_script_text_into_evidence(self):
        body = "<script/>North Carolina nurse aide nurse aide</script>"
        self.assertEqual(judge(page("Welcome", body)).outcome, cl.CONTENT_MISMATCH)


class HostPolicyTests(unittest.TestCase):
    def test_allowlisted_host_passes(self):
        url = "https://www.ncbon.com/"
        web = FakeWeb({url: http_response(page("Home", "<h1>North Carolina Board of Nursing</h1>"))})
        self.assertEqual(run(web, url, BON).outcome, cl.OK)

    def test_allowlisted_host_for_another_state_is_blocked(self):
        web = FakeWeb({})
        result = run(web, "https://www.ncbon.com/", [cl.Reference("SC", "boards.nursing_bon_url")])
        self.assertEqual(result.outcome, cl.BLOCKED)
        self.assertEqual(web.requests, [])

    def test_unlisted_host_is_blocked_without_a_request(self):
        web = FakeWeb({})
        for url in ("https://nc-nurse-registry.com/", "https://sub.ncbon.com/", "https://ncbon.com.evil.org/",
                    "https://ncdhhs.gov.evil.com/", "https://fakegov/", "https://notgov.org/",
                    "https://state.nc.us.evil.com/", "https://state.zz.us/", "https://mystate.nc.us/"):
            with self.subTest(url=url):
                result = run(web, url)
                self.assertEqual(result.outcome, cl.BLOCKED)
                self.assertTrue(result.fails())
        self.assertEqual(web.requests, [])

    def test_government_hosts(self):
        policy = make_policy()
        nc, md, va = ([cl.Reference(s, "boards.nursing_bon_url")] for s in ("NC", "MD", "VA"))
        self.assertIsNone(policy.host_problem("www.ncdhhs.gov", nc))
        self.assertIsNone(policy.host_problem("health.mil", nc))
        self.assertIsNone(policy.host_problem("www.mbp.state.md.us", md))
        self.assertIsNone(policy.host_problem("www.va.gov", nc))
        self.assertIsNone(policy.host_problem("www.dhp.virginia.gov", va))
        self.assertIn("belongs to MD", policy.host_problem("mgaleg.maryland.gov", nc))
        self.assertIsNone(policy.host_problem("mgaleg.maryland.gov", md))
        self.assertIn("belongs to MD", policy.host_problem("www.mbp.state.md.us", nc))
        self.assertIn("belongs to TN", policy.host_problem("www.tn.gov", nc))

    def test_official_link_that_ends_off_policy(self):
        web = FakeWeb({NC_URL: redirect("https://landing.example-ads.com/"),
                       "https://landing.example-ads.com/": http_response(OFFICIAL)})
        self.assertEqual(run(web).outcome, cl.BLOCKED)

    def test_official_link_that_ends_on_a_parked_page(self):
        web = FakeWeb({NC_URL: redirect("https://ww1.example-ads.com/"),
                       "https://ww1.example-ads.com/": http_response(page("Buy this domain", ""))})
        self.assertEqual(run(web).outcome, cl.HIJACKED)

    def test_publisher_pages_are_never_official_evidence(self):
        url = "https://rovn.to/north-carolina/cna-registry"
        web = {url: http_response(page("Guide", "<h1>North Carolina nurse aide registry guide</h1>"))}
        self.assertEqual(run(FakeWeb(web), url, [cl.Reference("NC", "rovn_guide_urls.cna_registry")]).outcome, cl.OK)
        self.assertEqual(run(FakeWeb(web), url, CNA).outcome, cl.BLOCKED)

    def test_denylisted_ncnar_can_never_pass(self):
        """A search index shows gambling pages under www.ncnar.org. No page and no setting may bring it back."""
        spellings = ("https://www.ncnar.org/verify_listings1.jsp", "https://ncnar.org/", "https://WWW.NCNAR.ORG/",
                     "https://www.ncnar.org:443/", "https://a.b.ncnar.org/", "https://www.ncnar.org./")
        policies = [make_policy(), make_policy(denied_hosts=[]), make_policy(denied_hosts=[], waf_gated_urls=[
            {"url": spellings[0], "reason": "Trying to excuse it.", "declared_on": "2026-01-01"}])]
        for policy in policies:
            for url in spellings:
                with self.subTest(url=url):
                    web = FakeWeb({url: http_response(OFFICIAL)})
                    result = run(web, url, policy=policy)
                    self.assertEqual(result.outcome, cl.BLOCKED)
                    self.assertTrue(result.fails())
                    self.assertEqual(web.requests, [], "a denied host must not even be contacted")
            web = FakeWeb({NC_URL: redirect("https://www.ncnar.org/"), "https://www.ncnar.org/": http_response(OFFICIAL)})
            result = run(web, policy=policy)
            self.assertEqual(result.outcome, cl.BLOCKED)
            self.assertEqual(len(web.requests), 1)
        entry = {"host": "ncnar.org", "states": ["NC"], "reason": "Trying to allow it.", "evidence": ["https://x.gov/"],
                 "confirmed": True}
        for denied in ([], [{"host": "ncnar.org", "reason": "Hijacked domain."}]):
            with self.assertRaises(cl.ConfigError):
                make_policy(official_hosts=[entry], denied_hosts=denied)

    def test_policy_file_is_validated(self):
        good = {"host": "ncbon.com", "states": ["NC"], "reason": "A long enough reason.", "evidence": ["https://x.gov/"],
                "confirmed": True}
        make_policy(official_hosts=[good])
        bad_hosts = [{**good, "reason": ""}, {**good, "states": []}, {**good, "states": ["ZZ"]}, {**good, "host": "com"},
                     {**good, "host": "*.com"}, {**good, "host": "www.ncbon.com"}, {**good, "host": "10.0.0.1"},
                     {**good, "evidence": []}, {**good, "evidence": ["http://x.gov/"]}, {**good, "extra": 1},
                     {**good, "evidence": ["https://ncbon.com/about"]}, {**good, "evidence": ["https://example.org/"]},
                     {**good, "evidence": ["https://x.gov/", "https://www.ncbon.com/about"]}, {**good, "confirmed": "no"},
                     {k: v for k, v in good.items() if k != "reason"}]
        for entry in bad_hosts:
            with self.subTest(entry=entry), self.assertRaises(cl.ConfigError):
                make_policy(official_hosts=[entry])
        override = {"url": NC_URL, "reason": "A long enough reason.", "identity_any": ["ncdhhs"], "terms_any": []}
        for sections in ({"url_overrides": [override]}, {"url_overrides": [{**override, "terms_any": ["a"]}]},
                         {"url_overrides": [{**override, "identity_any": ["Home"], "terms_any": ["home"]}]},
                         {"publisher_hosts": [{"host": "x.com", "fields": ["boards"], "max_connections": 2,
                                               "reason": "A long enough reason."}]},
                         {"unknown_section": []}, {"official_hosts": [good, good]}):
            with self.subTest(sections=sections), self.assertRaises(cl.ConfigError):
                make_policy(**sections)


class UrlSafetyTests(unittest.TestCase):
    def test_refused_urls(self):
        for url in (
            "http://www.ncdhhs.gov/", "ftp://www.ncdhhs.gov/", "//www.ncdhhs.gov/", "www.ncdhhs.gov", "javascript:alert(1)",
            "https://www.ncdhhs.gov@evil.com/", "https://user:pw@www.ncdhhs.gov/", "https://@www.ncdhhs.gov/",
            "https://evil.com\\@www.ncdhhs.gov/", "https://www.ncdhhs.gov\\.evil.com/",
            "https://www.ncdhhs.gov:8443/", "https://www.ncdhhs.gov:0/", "https://www.ncdhhs.gov:99999/", "https://www.ncdhhs.gov:x/",
            "https://127.0.0.1/", "https://2130706433/", "https://0x7f000001/", "https://0x7f.1/", "https://127.1/",
            "https://0177.0.0.1/", "https://[::1]/", "https://[::ffff:127.0.0.1]/", "https://1.1.1.1/", "https://127.0.0.1./",
            "https://localhost/", "https://localhost.localdomain/", "https://app.localhost/", "https://intranet/",
            "https://metadata.google.internal/", "https://printer.local/", "https://x.home.arpa/",
            "https://www..gov/", "https://-a.gov/", "https://a_b.gov/", "https://%6c.gov/", "https:///path",
            "https://www.ncdhhs.gov/\r\nHost: evil", "https://www.ncdhhs.gov/a b", "https://www.nc\tdhhs.gov/",
            "https://\uff4e\uff43.gov/", "https://127\u30020\u30020\u30021/", "https://" + "a" * 64 + ".gov/", "", None, 5,
        ):
            with self.subTest(url=url), self.assertRaises(cl.CheckError) as caught:
                cl.vet_url(url)
            self.assertEqual(caught.exception.outcome, cl.BLOCKED)

    def test_accepted_urls(self):
        self.assertEqual(cl.vet_url("https://WWW.Oregon.gov").url, "https://www.oregon.gov/")
        self.assertEqual(cl.vet_url("https://a.gov:443/x?y=1&z=%20#f").url, "https://a.gov/x?y=1&z=%20")
        self.assertEqual(cl.vet_url("https://a.gov/caf\u00e9?q=\u00e9").path, "/caf%C3%A9?q=%C3%A9")

    def test_refused_addresses(self):
        for address in (
            "0.0.0.0", "10.0.0.1", "100.64.0.1", "100.100.100.200", "127.0.0.1", "127.255.255.254", "169.254.169.254",
            "172.16.0.1", "172.31.255.255", "192.0.0.8", "192.0.2.1", "192.168.1.1", "198.18.0.1", "198.51.100.1",
            "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "168.63.129.16", "192.88.99.1",
            "::", "::1", "::127.0.0.1", "fe80::1", "fe80::1%eth0", "fec0::1", "fc00::1", "fd00:ec2::254", "ff02::1",
            "2001:db8::1", "100::1", "5f00::1", "3fff::1",
            "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:7f00:1", "::ffff:0:127.0.0.1",
            "2002:7f00:1::", "2002:a9fe:a9fe::1", "2002:0a00:0001::1",  # 6to4
            "64:ff9b::127.0.0.1", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1",  # NAT64
            "2001:0:53aa:64c:0:0:80ff:fffe",  # Teredo
            "example.com", "", "1", "0x7f.1",
        ):
            with self.subTest(address=address), self.assertRaises(cl.CheckError) as caught:
                cl.vet_address(address)
            self.assertEqual(caught.exception.outcome, cl.BLOCKED)

    def test_public_addresses(self):
        for address in (PUBLIC, "2606:2800:21f:cb07:6820:80da:af6b:8b2c", "64:ff9b::5db8:d70e"):
            with self.subTest(address=address):
                self.assertEqual(cl.vet_address(address), address)


class DirectTransportTests(unittest.TestCase):
    HOST = "registry.ncdhhs.gov"

    def test_connects_to_the_vetted_address_and_not_the_name(self):
        web = FakeWeb({NC_URL: http_response(OFFICIAL)})
        transport = direct({self.HOST: [PUBLIC]}, web)
        self.assertEqual(run(transport).outcome, cl.OK)
        self.assertEqual(transport.connections, [(PUBLIC, 443)])
        self.assertIn("Host: registry.ncdhhs.gov\r\n", web.requests[0][1])

    def test_dns_rebinding_has_nothing_to_act_on(self):
        """The first answer is public, every later one is loopback."""
        web = FakeWeb({NC_URL: http_response(OFFICIAL)})
        transport = direct({self.HOST: lambda n: [PUBLIC] if n == 1 else ["127.0.0.1"]}, web)
        self.assertEqual(run(transport).outcome, cl.OK)
        self.assertEqual(transport.lookups, [self.HOST], "the name must be looked up once per hop")
        self.assertEqual(transport.connections, [(PUBLIC, 443)])

    def test_rebinding_on_a_later_hop_is_caught(self):
        web = FakeWeb({NC_URL: redirect("/next"), "https://registry.ncdhhs.gov/next": http_response(OFFICIAL)})
        transport = direct({self.HOST: lambda n: [PUBLIC] if n == 1 else ["127.0.0.1"]}, web)
        self.assertEqual(run(transport).outcome, cl.BLOCKED)
        self.assertEqual(transport.connections, [(PUBLIC, 443)])

    def test_any_private_answer_refuses_the_host(self):
        for bad in ("10.0.0.5", "::1", "::ffff:169.254.169.254", "2002:7f00:1::", "64:ff9b::7f00:1", "fe80::1%2"):
            for answers in ([bad], [PUBLIC, bad], [bad, PUBLIC], [PUBLIC, PUBLIC_2, "2606:4700::1", bad]):
                with self.subTest(answers=answers):
                    transport = direct({self.HOST: answers}, FakeWeb({}))
                    result = run(transport)
                    self.assertEqual(result.outcome, cl.BLOCKED)
                    self.assertTrue(result.fails())
                    self.assertEqual(transport.connections, [])

    def test_redirect_to_a_private_address(self):
        web = FakeWeb({NC_URL: redirect("https://intranet.ncdhhs.gov/admin")})
        transport = direct({self.HOST: [PUBLIC], "intranet.ncdhhs.gov": ["192.168.0.10"]}, web)
        result = run(transport)
        self.assertEqual(result.outcome, cl.BLOCKED)
        self.assertEqual(transport.connections, [(PUBLIC, 443)])

    def test_redirect_to_address_literals_and_tricks(self):
        for location in ("https://127.0.0.1/", "https://[::1]/", "https://[::ffff:10.0.0.1]/", "https://2130706433/",
                         "//169.254.169.254/latest/meta-data", "https://localhost/", "https://www.ncdhhs.gov@127.0.0.1/",
                         "https://registry.ncdhhs.gov:22/", "file:///etc/passwd", "gopher://x.gov/", "https://["):
            with self.subTest(location=location):
                transport = direct({self.HOST: [PUBLIC]}, FakeWeb({NC_URL: redirect(location)}))
                self.assertEqual(run(transport).outcome, cl.BLOCKED)
                self.assertEqual(transport.connections, [(PUBLIC, 443)])

    def test_falls_back_to_the_next_vetted_address(self):
        web = FakeWeb({NC_URL: http_response(OFFICIAL)})
        tried = []

        def connector(address, port, timeout):
            tried.append(address)
            if address == PUBLIC:
                raise ConnectionRefusedError("refused")
            return address

        transport = cl.DirectTransport(lambda host: ["2606:4700::1", PUBLIC, PUBLIC_2], connector,
                                       lambda sock, host, timeout: FakeSocket(web.answer(host)))
        self.assertEqual(run(transport).outcome, cl.OK)
        self.assertEqual(tried, [PUBLIC, PUBLIC_2], "IPv4 is tried before IPv6")

    def test_dead_domain_fails_but_a_dns_fault_does_not(self):
        def resolver(code):
            def lookup(_host):
                raise socket.gaierror(code, "x")
            return lookup

        dead = run(cl.DirectTransport(resolver(socket.EAI_NONAME), None, None))
        self.assertEqual((dead.outcome, dead.attempts, dead.fails()), (cl.NETWORK_ERROR, 2, True))
        fault = run(cl.DirectTransport(resolver(socket.EAI_AGAIN), None, None))
        self.assertEqual((fault.outcome, fault.attempts, fault.fails()), (cl.NETWORK_ERROR, 2, False))


class RedirectTests(unittest.TestCase):
    BASE = "https://registry.ncdhhs.gov"

    def test_good_redirect(self):
        web = FakeWeb({NC_URL: redirect("/new"), self.BASE + "/new": http_response(OFFICIAL)})
        result = run(web)
        self.assertEqual(result.outcome, cl.OK)
        self.assertEqual(result.final_url, self.BASE + "/new")

    def test_https_to_http_downgrade(self):
        for location in ("http://registry.ncdhhs.gov/verify", "HTTP://registry.ncdhhs.gov/", "http:/verify"):
            with self.subTest(location=location):
                web = FakeWeb({NC_URL: redirect(location)})
                result = run(web)
                self.assertEqual(result.outcome, cl.BLOCKED)
                self.assertIn("drops from https to http", result.detail)
                self.assertTrue(result.fails())
                self.assertEqual(len(web.requests), 1)

    def test_redirect_loop(self):
        web = FakeWeb({NC_URL: redirect("/b"), self.BASE + "/b": redirect("/verify#again")})
        result = run(web)
        self.assertEqual(result.outcome, cl.BLOCKED)
        self.assertIn("loop", result.detail)
        self.assertEqual(len(web.requests), 2)

    def test_redirect_cap(self):
        routes = {f"{self.BASE}/{n}": redirect(f"/{n + 1}") for n in range(50)}
        web = FakeWeb({NC_URL: redirect("/0"), **routes})
        self.assertEqual(run(web).outcome, cl.BLOCKED)
        self.assertEqual(len(web.requests), cl.MAX_REDIRECTS + 1)

    def test_meta_refresh_is_a_redirect_and_is_vetted(self):
        def refresh(content):
            return http_response(OFFICIAL.replace("<head>", f'<head><meta http-equiv="Refresh" content="{content}">'))

        self.assertEqual(run(FakeWeb({NC_URL: refresh("0; url=http://evil.com/")})).outcome, cl.BLOCKED)
        self.assertEqual(run(FakeWeb({NC_URL: refresh("0;URL='https://127.0.0.1/'")})).outcome, cl.BLOCKED)
        spam = FakeWeb({NC_URL: refresh("1; url=https://bets.example-ads.com/"),
                        "https://bets.example-ads.com/": http_response(page("Online casino", ""))})
        self.assertEqual(run(spam).outcome, cl.HIJACKED)
        self.assertEqual(run(FakeWeb({NC_URL: refresh("900; url=/logout")})).outcome, cl.OK)
        for reload in ("5", ".", "", "soon"):
            self.assertEqual(run(FakeWeb({NC_URL: refresh(reload)})).outcome, cl.OK)
        quick = FakeWeb({NC_URL: refresh("5; url=/new"), self.BASE + "/new": http_response(OFFICIAL)})
        self.assertEqual(run(quick).final_url, self.BASE + "/new")

    def test_every_way_a_page_sends_visitors_elsewhere(self):
        def official(head="", body="", attribute=""):
            return http_response(f"<html><head><title>NC Nurse Aide Registry</title>{head}</head><body {attribute}>"
                                 f"<p>North Carolina nurse aide</p>{FILLER}{body}</body></html>")

        cases = {
            "slow meta refresh": official(f'<meta http-equiv="refresh" content="60; url={EVIL}">'),
            "part of a second": official(f'<meta http-equiv="refresh" content=".5; url={EVIL}">'),
            "Refresh header": http_response(OFFICIAL, headers={"Refresh": f"0; url={EVIL}"}),
            "location.replace": official(f'<script>location.replace("{EVIL}")</script>'),
            "location.href": official(f"<script>if (true) {{ window.location.href = '{EVIL}' }}</script>"),
            "location": official(body=f"<script>top.location='{EVIL}'</script>"),
            "escaped slashes": official(r'<script>location.assign("https:\/\/evil.example-ads.com\/")</script>'),
            "onload": official(attribute=f"onload=\"location='{EVIL}'\""),
            "window frame": official(body=f'<iframe src="{EVIL}" style="position:fixed;inset:0"></iframe>'),
        }
        for name, answer in cases.items():
            with self.subTest(name=name):
                result = run(FakeWeb({NC_URL: answer, EVIL: http_response(OFFICIAL)}))
                self.assertEqual(result.outcome, cl.BLOCKED, result.detail)
                self.assertIn("evil.example-ads.com", result.detail)
                self.assertTrue(result.fails())
        short_text = "<p>" + "Agency news for residents. " * 20 + "</p>"
        for frame in (f'<iframe src="{EVIL}"></iframe>', f'{short_text}<iframe src="{EVIL}" height="100%"></iframe>'):
            with self.subTest(frame=frame[:20]):
                self.assertEqual(judge(page("North Carolina nurse aide", frame)).outcome, cl.BLOCKED)

    def test_ordinary_scripts_and_frames_are_not_redirects(self):
        body = FILLER + (
            '<script>location.href = "https://www.ncdhhs.gov/new"; location.href = "/x"; '
            'if (location.href == "https://evil.example-ads.com/") {} location.href.replace("https://evil.example-ads.com/", "")'
            '</script><script>location.assign("https://sub.registry.ncdhhs.gov/")</script>'
            f"<button onclick=\"location='{EVIL}'\">Store</button>"
            '<iframe src="https://video.example.net/embed/1" style="width:100%"></iframe>'
            '<iframe src="https://ads.example.net/" height="1" width="1"></iframe>')
        self.assertEqual(judge(OFFICIAL.replace("</body>", body + "</body>")).outcome, cl.OK)

    def test_a_pass_through_an_unlisted_host_is_noted(self):
        web = FakeWeb({NC_URL: redirect(EVIL), EVIL: redirect(NC_URL + "/end"), NC_URL + "/end": http_response(OFFICIAL)})
        result = run(web)
        self.assertEqual(result.outcome, cl.OK)
        for partial in (True, False):
            self.assertIn("sent through evil.example-ads.com", cl.policy_warnings(make_policy(), {}, [result], partial)[0])

    def test_header_injection_through_location(self):
        web = FakeWeb({NC_URL: redirect("/a\tb"), self.BASE + "/a%0D%0AX:1": http_response(OFFICIAL)})
        self.assertEqual(run(web).outcome, cl.BLOCKED)
        web = FakeWeb({NC_URL: redirect("/a%0D%0AX:1"), self.BASE + "/a%0D%0AX:1": http_response(OFFICIAL)})
        self.assertEqual(run(web).outcome, cl.OK)
        self.assertNotIn("\r\nX:1", web.requests[1][1])


class BodyTests(unittest.TestCase):
    GZIP = {"Content-Encoding": "gzip"}

    def outcome(self, data, headers=None, **options):
        return run(FakeWeb({NC_URL: http_response(data, 200, headers or self.GZIP, **options)}))

    def test_gzip(self):
        self.assertEqual(self.outcome(gzip.compress(OFFICIAL.encode())).outcome, cl.OK)

    def test_multi_member_gzip_with_padding_and_trailing_junk(self):
        text = OFFICIAL.encode()
        members = b"".join(gzip.compress(text[i : i + 60]) for i in range(0, len(text), 60))
        for tail in (b"", b"\0" * 512, b"junk", b"\x1f"):
            with self.subTest(tail=tail[:8]):
                self.assertEqual(self.outcome(members + tail).outcome, cl.OK)

    def test_member_boundary_split_across_reads(self):
        text = OFFICIAL.encode()
        stream = gzip.compress(text[:100]) + gzip.compress(text[100:])
        for size in (1, 2, 3, 7):
            decoder = cl.BodyDecoder("gzip")
            for start in range(0, len(stream), size):
                self.assertTrue(decoder.feed(stream[start : start + size]))
            self.assertEqual(decoder.finish(), text)
            self.assertFalse(decoder.truncated)

    def test_gzip_bomb_cannot_expand_or_pass(self):
        evidence = OFFICIAL.encode()
        compressor = zlib.compressobj(9, wbits=31)
        bomb = compressor.compress(evidence)
        chunk = b"\0" * (1 << 20)
        for _ in range(300):  # 300 MiB once expanded
            bomb += compressor.compress(chunk)
        bomb += compressor.flush()
        self.assertLess(len(bomb), 1 << 20)
        decoder = cl.BodyDecoder("gzip")
        for start in range(0, len(bomb), 16384):
            if not decoder.feed(bomb[start : start + 16384]):
                break
        self.assertTrue(decoder.over_limit)
        self.assertLessEqual(len(decoder.finish()), cl.MAX_DECODED_BYTES)
        result = self.outcome(bomb)
        self.assertEqual(result.outcome, cl.CONTENT_MISMATCH)
        self.assertIn("size limits", result.detail)

    def test_one_read_of_a_bomb_is_bounded(self):
        """max_length must reach zlib: the cap has to hold inside a single call."""
        bomb = gzip.compress(b"\0" * (64 << 20))
        decoder = cl.BodyDecoder("gzip", max_wire=1 << 20, max_decoded=1000)
        self.assertFalse(decoder.feed(bomb))
        self.assertEqual(len(decoder.output), 1000)

    def test_many_tiny_members_are_capped(self):
        result = self.outcome(gzip.compress(OFFICIAL.encode()) + gzip.compress(b"") * 5000)
        self.assertEqual(result.outcome, cl.CONTENT_MISMATCH)

    def test_output_exactly_at_the_cap(self):
        for extra, over in ((0, False), (1, True)):
            decoder = cl.BodyDecoder("gzip", max_decoded=1000)
            decoder.feed(gzip.compress(b"a" * (1000 + extra)))
            self.assertEqual(len(decoder.finish()), 1000)
            self.assertIs(decoder.over_limit, over)

    def test_truncated_gzip_is_a_transfer_fault(self):
        whole = gzip.compress((OFFICIAL + FILLER).encode())
        for cut in (5, 40, len(whole) - 1):
            with self.subTest(cut=cut):
                result = self.outcome(whole[:cut])
                self.assertEqual((result.outcome, result.attempts), (cl.NETWORK_ERROR, 2))

    def test_truncated_gzip_that_recovers_on_retry(self):
        whole = gzip.compress(OFFICIAL.encode())
        web = FakeWeb({NC_URL: [http_response(whole[:40], 200, self.GZIP), http_response(whole, 200, self.GZIP)]})
        self.assertEqual(run(web).outcome, cl.OK)

    def test_corrupt_gzip(self):
        whole = bytearray(gzip.compress(OFFICIAL.encode()))
        whole[-6] ^= 0xFF  # breaks the checksum
        self.assertEqual(self.outcome(bytes(whole)).outcome, cl.CONTENT_MISMATCH)
        self.assertEqual(self.outcome(OFFICIAL).outcome, cl.CONTENT_MISMATCH)

    def test_unknown_encodings_are_refused(self):
        for encoding in ("br", "zstd", "deflate", "gzip, gzip", "identity, br"):
            with self.subTest(encoding=encoding):
                result = self.outcome(OFFICIAL, {"Content-Encoding": encoding})
                self.assertEqual(result.outcome, cl.CONTENT_MISMATCH)

    def test_short_body_and_chunked_body(self):
        short = http_response(OFFICIAL, headers={"Content-Length": str(len(OFFICIAL) + 10)})
        self.assertEqual(run(FakeWeb({NC_URL: short})).outcome, cl.NETWORK_ERROR)
        data = OFFICIAL.encode()
        chunks = b"".join(b"%x\r\n%s\r\n" % (len(data[i : i + 50]), data[i : i + 50]) for i in range(0, len(data), 50))
        chunked = {"Transfer-Encoding": "chunked"}
        web = FakeWeb({NC_URL: http_response(chunks + b"0\r\n\r\n", headers=chunked, length=False)})
        self.assertEqual(run(web).outcome, cl.OK)
        web = FakeWeb({NC_URL: http_response(chunks, headers=chunked, length=False)})
        self.assertEqual(run(web).outcome, cl.NETWORK_ERROR)

    def test_oversized_plain_page_cannot_pass(self):
        body = OFFICIAL + " " * cl.MAX_WIRE_BYTES
        self.assertEqual(run(FakeWeb({NC_URL: http_response(body)})).outcome, cl.CONTENT_MISMATCH)

    def test_not_http(self):
        self.assertEqual(run(FakeWeb({NC_URL: b"SSH-2.0-OpenSSH_9.6\r\n"})).outcome, cl.NETWORK_ERROR)


PDF_URL = "https://registry.ncdhhs.gov/rule.pdf"
PDF = {"Content-Type": "application/pdf"}
RULE = [cl.Reference("NC", "prestart_checks.0.official_url", "abuse_or_misconduct_registry")]
RULE_TEXT = "State of North Carolina. Check the Nurse Aide Registry for a finding of abuse. The registry is public."


def make_pdf(content, *streams, info=b"", compress=True):
    """A minimal synthetic PDF body. The reader scans for streams and needs no cross-reference table."""
    parts = [b"%PDF-1.7\n", info]
    for number, stream in enumerate((content, *streams), 1):
        data = zlib.compress(stream) if compress else stream
        kind = b"/Filter/FlateDecode" if compress else b""
        parts.append(b"%d 0 obj\n<<%s/Length %d>>stream\n%s\nendstream\nendobj\n" % (number, kind, len(data), data))
    return b"".join(parts) + b"%%EOF"


def plain_text_pdf(text, **options):
    return make_pdf(b"BT /F1 11 Tf (" + text.encode("cp1252").replace(b"(", b"\\(") + b") Tj ET", **options)


class DocumentTests(unittest.TestCase):
    def outcome(self, body, headers=None, policy=None, references=RULE):
        web = FakeWeb({PDF_URL: http_response(body, headers=headers or PDF)})
        return run(web, PDF_URL, references, policy=policy)

    def test_readable_pdf_passes_and_wrong_pdf_does_not(self):
        for compress in (True, False):
            result = self.outcome(plain_text_pdf(RULE_TEXT, compress=compress))
            self.assertEqual(result.outcome, cl.OK, result.detail)
            self.assertEqual(len(result.sha256), 64)
        for text in ("Quarterly parks newsletter for North Carolina", "Kitchen gadgets. Kitchen gadgets."):
            self.assertEqual(self.outcome(plain_text_pdf(text)).outcome, cl.CONTENT_MISMATCH)
        self.assertEqual(self.outcome(plain_text_pdf(RULE_TEXT + " online casino")).outcome, cl.HIJACKED)

    def test_pdf_text_split_into_glyphs(self):
        content = b"BT [(N)-20(u)5(r)3(s)2(e)-300(A)1(i)1(d)1(e)]TJ 0 -12 Td (R) Tj 5 0 Td (e) Tj 5 0 Td (gistry) Tj ET"
        document = cl.read_pdf(make_pdf(content))
        self.assertEqual(document.visible.tight, "Nurse Aide R e gistry")
        self.assertEqual(document.visible.count("nurse aide registry"), 1)
        self.assertEqual(document.visible.count("registry"), 1)
        self.assertEqual(cl.Document("medi c n a mes").visible.count("cna"), 0, "short words need real word breaks")

    def test_pdf_with_glyph_codes_and_a_unicode_table(self):
        letters = sorted(set(RULE_TEXT))
        codes = {letter: index + 3 for index, letter in enumerate(letters)}
        table = b"beginbfchar " + b"".join(b"<%04X><%04X>" % (codes[c], ord(c)) for c in letters) + b" endbfchar"
        content = b"BT <" + b"".join(b"%04X" % codes[c] for c in RULE_TEXT) + b"> Tj ET"
        self.assertEqual(self.outcome(make_pdf(content, table)).outcome, cl.OK)
        self.assertEqual(self.outcome(make_pdf(content)).outcome, cl.CONTENT_MISMATCH)
        ranges = b"beginbfrange <0041><0043><0061> <0050><0051>[<00660069><007A>] endbfrange"
        document = cl.read_pdf(make_pdf(b"<004100420043> Tj <00500051> Tj", ranges))
        self.assertIn("abc", document.visible.tight)
        self.assertIn("fiz", document.visible.tight)

    def test_pdf_title_and_escapes(self):
        document = cl.read_pdf(make_pdf(b"(a\\(b\\)\\101) Tj", info=b"<</Title(Nurse \\(Aide\\) Rules)>>"))
        self.assertEqual((document.title, document.visible.tight), ("Nurse (Aide) Rules", "a(b)A"))
        document = cl.read_pdf(make_pdf(b"", info=b"<</Title<FEFF004E0043>>>"))
        self.assertEqual(document.title, "NC")

    def test_pdf_bomb_is_bounded(self):
        document = cl.read_pdf(make_pdf(b"(x) Tj" + b" " * (64 << 20)), max_decoded=1 << 20)
        self.assertLess(len(document.visible), 1 << 20)
        many = cl.read_pdf(make_pdf(*[b"(nurse aide) Tj " * 60000] * 8), max_decoded=1 << 20)
        self.assertFalse(many.complete)
        self.assertLessEqual(len(many.visible), 1 << 20)

    def test_an_open_string_is_read_once(self):
        """From every bracket again would take minutes for this 148 byte file."""
        started = time.thread_time()
        document = cl.read_pdf(make_pdf(b"BT Tj (" + b"\\(" * 20000))
        self.assertLess(time.thread_time() - started, 2)
        self.assertEqual(len(document.visible), 20000)

    def test_a_unicode_table_cannot_multiply_work_or_memory(self):
        tables = {
            "long target": b"beginbfrange <0000><FFFF><" + b"0041" * 200_000 + b">",
            "same range again": b"beginbfrange " + b"<0000><FFFF><0041>" * 100_000,
            "long codes": b"beginbfrange <" + b"0" * 1_000_000 + b"><" + b"F" * 1_000_000 + b"><0041>",
            "open blocks": b"beginbfchar" * 100_000,
        }
        for name, table in tables.items():
            with self.subTest(name=name):
                started = time.thread_time()
                codes, room = cl._pdf_cmap(table, 70_000)
                self.assertLess(time.thread_time() - started, 5)
                self.assertGreaterEqual(room, 0)
                self.assertLessEqual(len(codes), 65536)
                self.assertLessEqual(max(map(len, codes.values()), default=0), 8)

    def test_pdf_text_and_time_are_capped(self):
        table = b"beginbfrange <0000><FFFF><" + b"0041" * 8 + b">"
        body = make_pdf(b"(" + b"ab" * 5000 + b") Tj", *[table] * 5)
        with mock.patch.object(cl, "MAX_PDF_TEXT_CHARS", 30_000):
            document = cl.read_pdf(body)
        self.assertFalse(document.complete)
        self.assertLessEqual(len(document.visible), 30_100)
        self.assertFalse(cl.read_pdf(plain_text_pdf(RULE_TEXT), seconds=-1).complete)

    def test_a_document_on_an_unlisted_host_is_never_parsed(self):
        web = FakeWeb({PDF_URL: redirect(EVIL + "x.pdf"), EVIL + "x.pdf": http_response(plain_text_pdf(RULE_TEXT), headers=PDF)})
        with mock.patch.object(cl, "read_pdf", side_effect=AssertionError("parsed")):
            result = run(web, PDF_URL, RULE)
        self.assertEqual(result.outcome, cl.BLOCKED)
        self.assertIn("off policy", result.detail)

    def test_unreadable_document_needs_a_person_and_a_pin(self):
        body = plain_text_pdf(RULE_TEXT, info=b"<</Encrypt 9 0 R>>")
        result = self.outcome(body)
        self.assertEqual(result.outcome, cl.CONTENT_MISMATCH)
        self.assertIn(result.sha256, result.detail)
        pin = {"url": PDF_URL, "sha256": result.sha256, "confirmed_on": "2026-01-02", "reason": "Opened and read."}
        policy = make_policy(pinned_documents=[pin])
        self.assertEqual(self.outcome(body, policy=policy).outcome, cl.OK)
        changed = self.outcome(body + b" ", policy=policy)
        self.assertEqual(changed.outcome, cl.CONTENT_MISMATCH)
        self.assertIn("changed", changed.detail)
        for bad in ({**pin, "sha256": "abc"}, {**pin, "confirmed_on": "soon"}):
            with self.assertRaises(cl.ConfigError):
                make_policy(pinned_documents=[bad])

    def test_a_pin_never_covers_a_web_page_or_an_error(self):
        body = page("Welcome", "")
        pin = {"url": PDF_URL, "sha256": cl.hashlib.sha256(body.encode()).hexdigest(), "confirmed_on": "2026-01-02",
               "reason": "Trying to pin a page."}
        policy = make_policy(pinned_documents=[pin])
        self.assertEqual(self.outcome(body, {"Content-Type": "text/html"}, policy).outcome, cl.CONTENT_MISMATCH)
        web = FakeWeb({PDF_URL: http_response(body, 404, PDF)})
        self.assertEqual(run(web, PDF_URL, RULE, policy=policy).outcome, cl.HTTP_ERROR)

    def test_long_document_is_judged_on_what_was_read_and_says_so(self):
        body = plain_text_pdf(RULE_TEXT) + b"\0" * cl.MAX_DOCUMENT_BYTES
        result = self.outcome(body)
        self.assertEqual(result.outcome, cl.OK)
        self.assertIn("first part", result.detail)

    def test_other_types(self):
        for kind, body, outcome in (
            ("text/plain", RULE_TEXT, cl.OK), ("application/octet-stream", plain_text_pdf(RULE_TEXT), cl.OK),
            ("application/msword", RULE_TEXT, cl.CONTENT_MISMATCH), ("image/png", RULE_TEXT, cl.CONTENT_MISMATCH),
        ):
            with self.subTest(kind=kind):
                self.assertEqual(self.outcome(body, {"Content-Type": kind}).outcome, outcome)


class RetryAndDeadlineTests(unittest.TestCase):
    def test_one_retry_for_network_errors_only(self):
        class Flaky(FakeWeb):
            fails = 1

            def open(self, host, deadline):
                if self.fails:
                    self.fails -= 1
                    raise ConnectionResetError("reset")
                return super().open(host, deadline)

        result = run(Flaky({NC_URL: http_response(OFFICIAL)}))
        self.assertEqual((result.outcome, result.attempts), (cl.OK, 2))
        for status in (403, 404, 429, 500):
            web = FakeWeb({NC_URL: http_response("", status)})
            self.assertEqual(run(web).attempts, 1)
            self.assertEqual(len(web.requests), 1)

    def test_a_server_that_drips_bytes_hits_the_overall_deadline(self):
        class Drip(FakeSocket):
            def recv_into(self, buffer):
                time.sleep(0.02)
                buffer[:1] = b"H"
                return 1

        class Web(FakeWeb):
            def open(self, host, deadline):
                return Drip(lambda request: b"")

        started = time.monotonic()
        result = run(Web({}), hop_timeout=0.2, url_timeout=0.3)
        self.assertEqual(result.outcome, cl.NETWORK_ERROR)
        self.assertIn("timed out", result.detail)
        self.assertLess(time.monotonic() - started, 3)

    def test_untrusted_certificate(self):
        class Bad(FakeWeb):
            def open(self, host, deadline):
                raise ssl.SSLCertVerificationError(1, "bad")

        result = run(Bad({}))
        self.assertEqual((result.outcome, result.attempts), (cl.NETWORK_ERROR, 1))

    def test_budget_exhausted_is_not_a_pass(self):
        result = run(FakeWeb({}), run_deadline=time.monotonic() - 1)
        self.assertEqual(result.outcome, cl.NOT_CHECKED)
        self.assertTrue(result.unverified)

    def test_host_gate_limits_parallel_requests(self):
        gate = cl.HostGate(interval=0, default_limit=2)
        active, peak, lock = 0, 0, threading.Lock()

        def work():
            nonlocal active, peak
            with gate.slot("www.x.gov"):
                with lock:
                    active += 1
                    peak = max(peak, active)
                time.sleep(0.01)
                with lock:
                    active -= 1

        threads = [threading.Thread(target=work) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(peak, 2)


class ProxyTests(unittest.TestCase):
    def proxy(self, reply, web=None, url="http://user:p%40ss@proxy.example:3128"):
        sockets = []

        def connector(address, timeout):
            self.address = address
            sockets.append(FakeSocket(lambda request: reply))
            return sockets[-1]

        transport = cl.ProxyTransport(url, connector, lambda sock, host, timeout: FakeSocket(web.answer(host)))
        transport.sockets = sockets
        return transport

    def test_connect_by_host_name(self):
        web = FakeWeb({NC_URL: http_response(OFFICIAL)})
        transport = self.proxy(b"HTTP/1.1 200 Connection established\r\n\r\n", web)
        self.assertEqual(run(transport).outcome, cl.OK)
        request = transport.sockets[0].request.decode()
        self.assertTrue(request.startswith("CONNECT registry.ncdhhs.gov:443 HTTP/1.1\r\n"))
        self.assertIn("Proxy-Authorization: Basic dXNlcjpwQHNz\r\n", request)
        self.assertEqual(self.address, ("proxy.example", 3128))
        self.assertIn("could NOT check or pin addresses", transport.description)

    def test_other_checks_still_apply(self):
        for location in ("https://127.0.0.1/", "https://localhost/", "http://registry.ncdhhs.gov/"):
            web = FakeWeb({NC_URL: redirect(location)})
            transport = self.proxy(b"HTTP/1.1 200 OK\r\n\r\n", web)
            self.assertEqual(run(transport).outcome, cl.BLOCKED)
            self.assertEqual(len(transport.sockets), 1)

    def test_every_hop_has_to_be_on_policy_behind_a_proxy(self):
        """The proxy resolves names, so this could be a name for a private address."""
        web = FakeWeb({NC_URL: redirect("https://127.0.0.1.nip.io/admin")})
        transport = self.proxy(b"HTTP/1.1 200 OK\r\n\r\n", web)
        self.assertEqual(run(transport).outcome, cl.BLOCKED)
        self.assertEqual(len(transport.sockets), 1)

    def test_a_proxy_refusal_is_not_a_site_firewall(self):
        transport = self.proxy(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        result = run(transport)
        self.assertEqual((result.outcome, result.attempts), (cl.NETWORK_ERROR, 1))
        self.assertTrue(transport.sockets[0].closed)

    def test_bad_proxy_replies(self):
        for reply in (b"", b"HTTP/1.1 200 OK\r\n", b"nonsense\r\n\r\n", b"A" * 100_000):
            with self.subTest(reply=reply[:20]):
                self.assertEqual(run(self.proxy(reply)).outcome, cl.NETWORK_ERROR)

    def test_selected_from_the_environment(self):
        self.assertFalse(cl.transport_from_environment({}).uses_proxy)
        self.assertTrue(cl.transport_from_environment({"https_proxy": "http://p:1"}).uses_proxy)
        for bad in ("socks5://p:1", "p:1", "http://p:x"):
            with self.subTest(bad=bad), self.assertRaises(cl.ConfigError):
                cl.transport_from_environment({"HTTPS_PROXY": bad})


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command to make a throwaway certificate")
class RealTlsTests(unittest.TestCase):
    """A real TLS server on loopback, reached only because the connector is injected."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.cert, key = Path(cls.folder.name, "cert.pem"), Path(cls.folder.name, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=registry.ncdhhs.gov",
             "-addext", "subjectAltName=DNS:registry.ncdhhs.gov", "-keyout", str(key), "-out", str(cls.cert)],
            check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, key)
        cls.names, cls.requests = [], []
        context.sni_callback = lambda sock, name, ctx: cls.names.append(name)
        cls.listener = socket.create_server(("127.0.0.1", 0))
        cls.addClassCleanup(cls.listener.close)

        def serve():
            while True:
                try:
                    raw, _ = cls.listener.accept()
                except OSError:
                    return
                with contextlib.suppress(OSError), context.wrap_socket(raw, server_side=True) as conn:
                    cls.requests.append(conn.recv(65536))
                    conn.sendall(http_response(OFFICIAL))

        threading.Thread(target=serve, daemon=True).start()

    def transport(self, trusted=True):
        def connector(address, port, timeout):
            self.assertEqual((address, port), (PUBLIC, 443))
            return cl.connect_address(*self.listener.getsockname(), timeout)

        # Untrusted means the checker's own default settings, which must verify.
        context = ssl.create_default_context(cafile=str(self.cert)) if trusted else None
        return cl.DirectTransport(lambda host: [PUBLIC], connector, cl.make_tls_wrapper(context))

    def test_sni_and_host_carry_the_name_while_the_socket_uses_the_address(self):
        result = run(self.transport())
        self.assertEqual(result.outcome, cl.OK, result.detail)
        self.assertEqual(self.names[-1], "registry.ncdhhs.gov")
        self.assertIn(b"\r\nHost: registry.ncdhhs.gov\r\n", self.requests[-1])

    def test_certificate_for_another_name_is_refused(self):
        result = run(self.transport(), "https://other.ncdhhs.gov/")
        self.assertEqual(result.outcome, cl.NETWORK_ERROR)
        self.assertIn("certificate", result.detail)

    def test_untrusted_issuer_is_refused(self):
        result = run(self.transport(trusted=False))
        self.assertEqual(result.outcome, cl.NETWORK_ERROR)
        self.assertIn("certificate", result.detail)


def data_file(boards=None, **changes):
    """A synthetic directory with all 51 jurisdictions."""
    rows = []
    for state, name in cl.STATE_NAMES.items():
        url = f"https://health.{state.lower()}.gov/" if state != "VA" else "https://www.dhp.virginia.gov/"
        rows.append({"state_abbr": state, "state_name": name, "boards": {
            "nursing_bon_url": url, "cna_registry_url": url, "medical_md_url": url, "pharmacy_url": None}})
        if state == "NC":
            rows[-1]["boards"].update(boards or {})
    return {"jurisdictions": rows, **changes}


class DataFileTests(unittest.TestCase):
    def test_collects_every_link_with_its_field(self):
        data = data_file({"extra": {"sources": ["https://a.gov/1", "see https://b.gov/2, and (https://c.gov/3)."]}},
                         notice="Contact https://d.gov/4.")
        links, problems = cl.collect_links(data)
        self.assertEqual(problems, [])
        self.assertEqual(str(links["https://a.gov/1"][0]), "NC boards.extra.sources.0")
        for url in ("https://b.gov/2", "https://c.gov/3", "https://d.gov/4"):
            self.assertIn(url, links)
        self.assertEqual([r.field for r in links["https://health.oh.gov/"]],
                         ["boards.nursing_bon_url", "boards.cna_registry_url", "boards.medical_md_url"])

    def test_url_fields_of_the_current_schema(self):
        row = {
            "boards": {"nursing_bon_url": "https://a.gov/", "link_review": {
                "nursing_bon_url": {"status": "indexed_official", "reviewed_on": "2026-12-25"}}},
            "nurse_aide_registry": {"lookup_url": None, "guidance_urls": ["https://b.gov/", "c.gov"],
                                    "related_lookups": [{"credential": "RN", "url": "https://d.gov/"}]},
            "prestart_checks": [{"kind": "fair_chance_hiring", "title": "Act", "official_url": "https://e.gov/"}],
            "renewal_rules": {"MD": {"source_url": "https://f.gov/"}, "RN": {"source_url": 5}},
        }
        data = data_file()
        nc = next(r for r in data["jurisdictions"] if r["state_abbr"] == "NC")
        nc.update({**row, "boards": {**nc["boards"], **row["boards"]}})
        links, problems = cl.collect_links(data, {"NC"})
        self.assertEqual(set(links), {"https://a.gov/", "https://b.gov/", "c.gov", "https://d.gov/", "https://e.gov/",
                                      "https://f.gov/", "https://health.nc.gov/"})
        self.assertEqual(links["https://e.gov/"][0].topic, "prestart_checks.official_url{fair_chance_hiring}")
        self.assertEqual(links["https://b.gov/"][0].topic, "nurse_aide_registry.guidance_urls")
        self.assertEqual(problems, ["NC renewal_rules.RN.source_url: expected a URL string or null, got int"])

    def test_every_link_field_in_the_repository_data_has_expected_terms(self):
        links, _ = cl.collect_links(cl.load_json(cl.DEFAULT_DATA))
        topics = {r.topic for references in links.values() for r in references}
        self.assertEqual(sorted(t for t in topics if t not in cl.FIELD_TERMS), [])

    def test_shape_problems(self):
        cases = {
            "expected a URL string": data_file({"pharmacy_url": 7}),
            "a URL is required": data_file({"cna_registry_url": None}),
            "missing jurisdictions": {"jurisdictions": data_file()["jurisdictions"][1:]},
            "listed 2 times": {"jurisdictions": data_file()["jurisdictions"] + data_file()["jurisdictions"][:1]},
        }
        renamed = data_file()
        renamed["jurisdictions"][0]["state_name"] = "Casino"
        cases["state_name is"] = renamed
        for message, data in cases.items():
            with self.subTest(message=message):
                self.assertIn(message, " ".join(cl.collect_links(data)[1]))

    def test_offline_check_reports_bad_links_without_a_network(self):
        data = data_file({"cna_registry_url": "https://www.ncnar.org/x", "pharmacy_url": "http://www.ncbop.org/",
                          "pa_board_url": "www.ncdhhs.gov"})
        with mock.patch.object(socket, "socket", side_effect=AssertionError("no network")), \
                mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("no network")):
            code, report, text = self.main(data, "--offline-policy-check")
        self.assertEqual(code, 1)
        self.assertEqual({r["url"] for r in report["results"] if r["fails"]},
                         {"https://www.ncnar.org/x", "http://www.ncbop.org/", "www.ncdhhs.gov"})
        self.assertFalse(report["content_verified"])
        self.assertIn("No link was contacted", text)

    def test_offline_check_passes_clean_data(self):
        code, report, _ = self.main(data_file(), "--offline-policy-check")
        self.assertEqual((code, report["failing"], report["links"]), (0, 0, 51))

    def test_duplicate_json_keys_are_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "data.json")
            path.write_text('{"jurisdictions": [], "jurisdictions": []}', encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(cl.main(["--data", str(path), "--offline-policy-check"]), 2)
            self.assertIn("data.json is not valid JSON: duplicate JSON key", errors.getvalue())

    def main(self, data, *arguments, transport=None):
        with tempfile.TemporaryDirectory() as folder:
            paths = {name: Path(folder, name) for name in ("data.json", "report.json", "report.md")}
            paths["data.json"].write_text(json.dumps(data), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as output:
                code = cl.main(["--data", str(paths["data.json"]), "--json", str(paths["report.json"]),
                                "--summary", str(paths["report.md"]), *arguments], transport=transport)
            self.console = output.getvalue()
            return code, json.loads(paths["report.json"].read_text("utf-8")), paths["report.md"].read_text("utf-8")

    def test_live_report(self):
        title = "Best Online Casino | ::set-output name=x::y <img src=x> [a](http://evil.com) @someone"
        web = FakeWeb({NC_URL: http_response(page(cl.html.escape(title), ""))})
        data = data_file(dict.fromkeys(("nursing_bon_url", "cna_registry_url", "medical_md_url"), NC_URL))
        code, report, text = self.main(data, "--only", "nc", transport=web)
        self.assertEqual((code, report["links"], report["exit_code"]), (1, 1, 1))
        self.assertEqual(report["totals"][cl.HIJACKED], 1)
        self.assertEqual([r["field"] for r in report["results"][0]["references"]],
                         ["boards.nursing_bon_url", "boards.cna_registry_url", "boards.medical_md_url"])
        self.assertNotIn("<img", text)
        self.assertNotIn("](http", text)

    def test_a_page_that_does_not_match_is_quoted(self):
        words = "Bureau of Licensing. " + "Forms and fees. " * 100
        web = FakeWeb({NC_URL: http_response(page("Welcome", f"<p>::add-mask::x ##[error]y {words}</p>"))})
        data = data_file(dict.fromkeys(("nursing_bon_url", "cna_registry_url", "medical_md_url"), NC_URL))
        _, report, _ = self.main(data, "--only", "NC", transport=web)
        self.assertEqual(report["results"][0]["outcome"], cl.CONTENT_MISMATCH)
        self.assertIn("Bureau of Licensing. Forms and fees.", self.console)
        self.assertEqual(len(report["results"][0]["excerpt"]), cl.EXCERPT_CHARS)
        self.assertNotIn("::", self.console)
        self.assertNotIn("##[", self.console)
        # A page that matches is not quoted.
        self.assertEqual(judge(OFFICIAL).excerpt, "")

    def test_a_server_fault_sent_as_a_page_gets_one_more_try(self):
        fault = http_response(page("Error", "<p>Sorry, something went wrong</p><p>An unexpected error has occurred.</p>"))
        for answers, outcome in (([fault, http_response(OFFICIAL)], cl.OK), ([fault, fault], cl.CONTENT_MISMATCH)):
            with self.subTest(outcome=outcome):
                result = run(FakeWeb({NC_URL: answers}))
                self.assertEqual((result.outcome, result.attempts), (outcome, 2))
        wrong = run(FakeWeb({NC_URL: [http_response(page("Welcome", "<p>Forms and fees.</p>")), http_response(OFFICIAL)]}))
        self.assertEqual((wrong.outcome, wrong.attempts), (cl.CONTENT_MISMATCH, 1))

    def test_an_error_page_is_quoted_with_the_server_that_sent_it(self):
        answer = http_response(page("Not found", "<p>::add-mask::x The page moved.</p>"), 404, {"Server": "edge ::warning::"})
        data = data_file(dict.fromkeys(("nursing_bon_url", "cna_registry_url", "medical_md_url"), NC_URL))
        _, report, _ = self.main(data, "--only", "NC", transport=FakeWeb({NC_URL: answer}))
        self.assertEqual(report["results"][0]["outcome"], cl.HTTP_ERROR)
        self.assertIn("title: Not found | text: : :add-mask: :x The page moved.", self.console)
        self.assertIn("HTTP 404, server edge", self.console)
        self.assertNotIn("::", self.console)
        silent = run(FakeWeb({NC_URL: http_response("", 404)}))
        self.assertEqual((silent.outcome, silent.detail, silent.excerpt), (cl.HTTP_ERROR, "HTTP 404, server not named", ""))

    def test_page_titles_cannot_issue_ci_commands(self):
        web = FakeWeb({NC_URL: http_response(page("Page not found\n::add-mask::x ##[error]y", ""))})
        self.main(data_file(dict.fromkeys(("nursing_bon_url", "cna_registry_url", "medical_md_url"), NC_URL)),
                  "--only", "NC", transport=web)
        self.assertIn("add-mask", self.console)
        self.assertNotIn("::", self.console)
        self.assertNotIn("##[", self.console)

    def test_undeclared_waf_is_named_and_a_mostly_blocked_run_is_inconclusive(self):
        web = FakeWeb({NC_URL: http_response("", 403)})
        data = data_file(dict.fromkeys(("nursing_bon_url", "cna_registry_url", "medical_md_url"), NC_URL))
        code, report, text = self.main(data, "--only", "NC", transport=web)
        self.assertEqual((code, report["needs_waf_declaration"]), (3, [NC_URL]))
        self.assertIn("Undeclared firewall refusals", text)
        self.assertEqual(self.main(data, "--only", "NC", "--strict", transport=web)[0], 1)

    def test_a_run_with_no_network_is_inconclusive_not_green(self):
        class Down(FakeWeb):
            def open(self, host, deadline):
                raise cl.network_error("down", retryable=False)

        code, report, _ = self.main(data_file(), transport=Down({}))
        self.assertEqual((code, report["failing"], report["inconclusive"]), (3, 0, True))

    def test_the_verdict_counts_what_was_not_confirmed(self):
        data = data_file()
        links = cl.collect_links(data)[0]
        routes = {url: http_response(page("Boards", f"<h1>{cl.STATE_NAMES[refs[0].state]} nursing medical nurse aide</h1>"))
                  for url, refs in links.items()}
        for down, code, verdict in ((0, 0, "**passed**. 51 of 51 official links confirmed"),
                                    (10, 0, "**No failures**. 41 of 51 official links confirmed"),
                                    (11, 3, "**INCONCLUSIVE")):
            with self.subTest(down=down):
                answers = {**routes, **dict.fromkeys(list(routes)[:down], http_response("", 503))}
                result, report, text = self.main(data, transport=FakeWeb(answers))
                self.assertEqual((result, report["official_links"]["not_confirmed"]), (code, down))
                self.assertIn(verdict, text)

    def test_the_report_says_whether_addresses_were_checked(self):
        for uses_proxy in (False, True):
            with self.subTest(uses_proxy=uses_proxy):
                web = FakeWeb({})
                web.uses_proxy = uses_proxy
                self.assertIs(self.main(data_file(), transport=web)[1]["addresses_vetted"], not uses_proxy)

    def test_failing_rows_say_what_to_do(self):
        data = data_file(dict.fromkeys(("nursing_bon_url", "cna_registry_url", "medical_md_url"), NC_URL))
        _, _, text = self.main(data, "--only", "NC", transport=FakeWeb({NC_URL: http_response(page("Online casino", ""))}))
        self.assertIn("Do not open it. Remove the link", text)
        self.assertIn("data/jurisdictions_51.json", text)
        self.assertNotIn(cl.ADVICE[cl.SOFT_404], text)
        self.assertEqual(set(cl.ADVICE), cl.ALWAYS_FAIL | {cl.HTTP_ERROR, cl.NETWORK_ERROR})

    def test_only_changed_links_are_checked(self):
        old, new = data_file(), data_file({"cna_registry_url": NC_URL, "nursing_bon_url": "https://health.nc.gov/"})
        new["jurisdictions"][0]["notes"] = "Edited, but no link changed."
        web = FakeWeb({NC_URL: http_response(OFFICIAL)})
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "old.json")
            path.write_text(json.dumps(old), encoding="utf-8")
            code, report, _ = self.main(new, "--changed-from", str(path), transport=web)
            self.assertEqual((code, [r["url"] for r in report["results"]]), (0, [NC_URL]))
            code, report, _ = self.main(old, "--changed-from", str(path), transport=FakeWeb({}))
            self.assertEqual((code, report["links"]), (0, 0))
            moved = data_file({"pharmacy_url": "https://health.nc.gov/"})
            _, report, _ = self.main(moved, "--changed-from", str(path), "--offline-policy-check")
            self.assertEqual([r["url"] for r in report["results"]], ["https://health.nc.gov/"])

    def test_the_report_starts_with_what_is_new(self):
        data = data_file(dict.fromkeys(("nursing_bon_url", "cna_registry_url", "medical_md_url"), "https://www.ncbon.com/"))
        good = page("North Carolina Board of Nursing", "<p>North Carolina: " + "nursing, medical, nurse aide. " * 2 + "</p>")
        _, first, _ = self.main(data, "--only", "NC", transport=FakeWeb({"https://www.ncbon.com/": http_response(good)}))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "last.json")
            path.write_text(json.dumps(first), encoding="utf-8")
            for body, expected in ((good, "Nothing changed."), (good.replace("Board", "House"), "title changed"),
                                   (page("Online casino", ""), "hijacked")):
                with self.subTest(expected=expected):
                    web = FakeWeb({"https://www.ncbon.com/": http_response(body)})
                    _, _, text = self.main(data, "--only", "NC", "--previous", str(path), transport=web)
                    self.assertIn(expected, text.split("## New since the last run")[1].split("##")[0])
            self.assertLess(text.index("## New since"), text.index("## Failing"))

    def test_bad_arguments(self):
        for arguments in (["--only", "ZZ"], ["--workers", "0"], ["--json", "-", "--summary", "-"]):
            with self.subTest(arguments=arguments), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    cl.main(arguments)
                self.assertEqual(caught.exception.code, 2)

    def test_repository_policy_file_loads(self):
        policy = cl.Policy.load(cl.DEFAULT_POLICY)
        self.assertIsNotNone(policy.denial("www.ncnar.org"))
        self.assertTrue(all(entry["reason"] for entry in policy.official.values()))
        warnings = " ".join(cl.policy_warnings(policy, {}, [], False))
        for host, entry in policy.official.items():
            self.assertIs(f"giving the name {host}." in warnings, not entry["confirmed"])


if __name__ == "__main__":
    unittest.main()
