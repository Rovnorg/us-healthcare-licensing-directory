"""Tests for how scripts/check_links.py reads a page: spam wording, hidden text, frames, scripts and refreshes.

Every page is synthetic and nothing touches the network. Most tests come in pairs: pages
that must fail, and ordinary official pages that look a little like them and must not.
"""
import contextlib
import gzip
import io
import json
import tempfile
import time
import tracemalloc
import unittest
import zlib
from pathlib import Path
from unittest import mock

from test_check_links import (
    BON, EVIL, FILLER, NC_URL, OFFICIAL, PDF, PDF_URL, RULE, RULE_TEXT, FakeWeb, cl, data_file, days_ago, http_response,
    judge, make_pdf, make_policy, page, plain_text_pdf, run,
)

BASE = "https://registry.ncdhhs.gov"
WORDS = "<h2>North Carolina</h2><p>nurse aide nurse aide</p>"
EVIL_HOST = "evil.example-ads.com"


def with_text(text, long=True):
    """The official page with more on it."""
    return OFFICIAL.replace("</body>", (FILLER if long else "") + text + "</body>")


def with_head(head, long=True):
    return with_text("", long).replace("</head>", head + "</head>")


def confirmed(covers, url=NC_URL):
    return make_policy(confirmed_urls=[{"url": url, "reason": "Opened in a browser and confirmed.", "covers": covers,
                                        "confirmed_on": days_ago(1)}])


class PageTestCase(unittest.TestCase):
    def assertOutcomes(self, outcome, bodies, **options):
        """bodies: {name: page} or a list of pages. Returns the results in order."""
        results = []
        for name, body in (bodies.items() if isinstance(bodies, dict) else ((body[-90:], body) for body in bodies)):
            with self.subTest(name=name):
                result = judge(body, **options)
                self.assertEqual(result.outcome, outcome, result.detail)
                results.append(result)
        return results


class SpamWordingTests(PageTestCase):
    def test_spam_on_a_page_that_keeps_the_official_words(self):
        texts = {
            "casino article": "Best real money slots this month. Claim a 200% welcome bonus at our top rated casino.",
            "lottery": "Real cash bingo, scratch cards and sweepstakes coins. Gambling site reviews. Bookmaker odds, parlay tips.",
            "one phrase three times": "Join the online casino. Our online casino pays. Best online casino.",
            "German and Dutch": "Spielautomaten mit Echtgeld, Gl\u00fccksspiel Bonus, gokkasten",
            "small capitals": "\u1d0f\u0274\u029f\u026a\u0274\u1d07 \u1d04\u1d00s\u026a\u0274\u1d0f, s\u029f\u1d0f\u1d1b \u0262\u1d00\u1d04\u1d0f\u0280",
            "crossed out letters": "on&#773;line casi&#821;no, slot gac&#823;or",
            "medicines": "Buy phentermine, buy Percocet, order Viagra pills, modafinil without a prescription",
            "one medicine": "Order hydrocodone online. No script needed. Order hydrocodone online today.",
            "loans": "Payday loans online with no credit check and guaranteed approval",
            "essays": "Our essay writing service: pay someone to write my nursing paper",
            "adult": "Hot nude cams and escorts, naked, adult dating, hookup tonight, XXX movies, erotic massage, milf chat",
            "parked": "This domain name is available. Contact the owner. This domain is available.",
        }
        self.assertOutcomes(cl.HIJACKED, {name: with_text(f"<p>{text}</p>") for name, text in texts.items()})

    def test_ordinary_words_count_in_a_title_or_heading(self):
        for heading in ("Play Slots and Win Real Money", "Payday Loans, Same Day Cash", "Nude Nurse Cams", "Double your Bitcoin",
                        "Pay someone to write my nursing essay"):
            with self.subTest(heading=heading):
                self.assertOutcomes(cl.HIJACKED, [with_text(f"<h1>{heading}</h1>"),
                                                  OFFICIAL.replace("Verify Registry Listings", heading)])

    def test_spam_outside_the_running_text(self):
        spam = "slot gacor online casino sportsbook"
        self.assertOutcomes(cl.HIJACKED, {
            "description": with_head(f'<meta name="description" content="{spam}">'),
            "social title": with_head(f'<meta property="og:title" content="{spam}">'),
            "text area": with_text(f"<textarea>{spam}</textarea>"),
            "button": with_text(f'<input type="button" value="{spam}">'),
            "placeholder": with_text(f'<input placeholder="{spam}">'),
            "page in a frame": with_text(f'<iframe srcdoc="&lt;h1&gt;{spam}&lt;/h1&gt;"></iframe>'),
            "page in an address": with_text(f'<iframe src="data:text/html,<h1>{spam}</h1>"></iframe>'),
            "style": with_head(f'<style>.z::before{{content:"{spam}"}}</style>'),
            "one link": with_text('<a href="https://ads.example.net/slot-gacor">Partner</a>'),
            "two links": with_text('<a href="https://ads.example.net/online-casino">a</a><a href="//b.example.net/free-spins">b</a>'),
        })

    def test_ordinary_official_wording_passes(self):
        texts = (
            "Naloxone is available at every pharmacy, no prescription required.",
            'A rogue seller says "no prescription needed" or "no prescription required" and sells Viagra or Xanax.',
            "A nurse practitioner may order hydrocodone or order tramadol under a written agreement.",
            "Casinos. Casino vendors. Betting. Poker. Gaming commission.",
            "Test slots open on Monday. Open slots are listed by city. Problem gambling help. Gambling addiction help.",
            "Approved tasks include bathing, feeding and escort services to appointments.",
            "Callers may ask you to pay in Bitcoin. The registry never does.",
            "A fake site copies this one. That domain is for sale and may ask for your password.",
        )
        self.assertOutcomes(cl.OK, [with_text(f"<p>{text}</p>", long) for text in texts for long in (True, False)])

    def test_an_official_notice_can_be_confirmed_but_only_for_its_own_words(self):
        """A state page may have to name what it warns about. A person can settle that, never a real hijack."""
        notice = with_text("<p>Licenses: online casino operator, sportsbook vendor.</p>")
        result = judge(notice)
        self.assertEqual((result.outcome, result.fails()), (cl.HIJACKED, True))
        self.assertEqual(result.cause, "wording casino, online casino, sportsbook")
        self.assertIn(f"covers '{result.cause}'", result.detail)
        policy = confirmed(result.cause)
        self.assertFalse(judge(notice, policy=policy).fails())
        for later in ("Free spins today.", "Slot gacor.", "This domain is for sale."):
            with self.subTest(later=later):
                self.assertTrue(judge(notice.replace("</body>", f"<p>{later}</p></body>"), policy=policy).fails())
        self.assertTrue(judge(notice, policy=confirmed("wording online casino")).fails())
        self.assertEqual(judge(with_text("slot gacor")).cause, "", "no official page has a use for this")

    def test_a_wording_entry_needs_a_government_host_and_known_words(self):
        for covers, url in (("wording online casino", "https://www.ncbon.com/"), ("wording", NC_URL), ("wording gacor", NC_URL),
                            ("wording something else", NC_URL), ("wording online casino, ", NC_URL)):
            with self.subTest(covers=covers, url=url), self.assertRaises(cl.ConfigError):
                confirmed(covers, url)
        body = page("Home", "<h1>North Carolina Board of Nursing</h1><p>online casino, sportsbook</p>")
        result = run(FakeWeb({"https://www.ncbon.com/": http_response(body)}), "https://www.ncbon.com/", BON)
        self.assertEqual((result.outcome, result.cause), (cl.HIJACKED, ""), "this name can change hands")

    def test_spam_in_older_character_sets(self):
        texts = {"gbk": "\u8d4c\u573a \u535a\u5f69", "big5": "\u8ced\u5834 \u535a\u5f69", "shift_jis": "\u30aa\u30f3\u30e9\u30a4\u30f3\u30ab\u30b8\u30ce",
                 "euc-kr": "\uc628\ub77c\uc778\uce74\uc9c0\ub178", "windows-1251": "\u043a\u0430\u0437\u0438\u043d\u043e"}
        for charset, text in texts.items():
            body = with_text(f"<p>{text}, {text}, {text}</p>")
            for name, sent, headers in (
                ("header", body, {"Content-Type": f"text/html; charset={charset}"}),
                ("page", body.replace("<head>", f'<head><meta charset="{charset}">'), {"Content-Type": "text/html"}),
                ("old style", body.replace("<head>", f'<head><meta http-equiv="Content-Type" content="text/html; charset={charset}">'),
                 {"Content-Type": "text/html"}),
            ):
                with self.subTest(charset=charset, name=name):
                    result = judge(sent.encode(charset), headers=headers)
                    self.assertEqual(result.outcome, cl.HIJACKED, result.detail)

    def test_an_unknown_character_set_is_never_a_pass(self):
        for headers, body, problem in (
            ({"Content-Type": "text/html; charset=x-unknown"}, OFFICIAL.encode(), "'x-unknown'"),
            ({"Content-Type": "text/html"}, with_text("\u8d4c\u573a" * 2000).encode("gbk"), "does not say which"),
        ):
            with self.subTest(problem=problem):
                result = judge(body, headers=headers)
                self.assertEqual(result.outcome, cl.CONTENT_MISMATCH)
                self.assertIn(problem, result.detail)
        western = with_text("<p>Atenci\u00f3n en espa\u00f1ol</p>").encode("cp1252")
        self.assertEqual(judge(western, headers={"Content-Type": "text/html"}).outcome, cl.OK)
        self.assertEqual(judge(western, headers={"Content-Type": "text/html; charset=ISO-8859-1"}).outcome, cl.OK)


class RefreshTests(PageTestCase):
    SPAM = page("Slot Gacor", "<h1>North Carolina nurse aide online casino</h1>")

    def test_a_refresh_does_not_excuse_the_page_that_carries_it(self):
        """A script can cancel a refresh, and a slow one leaves the page on screen."""
        for value in ("99999; url=https://www.ncdhhs.gov/", "10; url=/home", "0; url=/home"):
            for name, answer in (
                ("meta", http_response(self.SPAM.replace("<head>", f'<head><meta http-equiv="refresh" content="{value}">'))),
                ("header", http_response(self.SPAM, headers={"Refresh": value})),
            ):
                with self.subTest(value=value, name=name):
                    good = http_response(OFFICIAL)
                    result = run(FakeWeb({NC_URL: answer, "https://www.ncdhhs.gov/": good, BASE + "/home": good}))
                    self.assertEqual((result.outcome, result.final_url), (cl.HIJACKED, NC_URL), result.detail)

    def test_a_slow_refresh_is_a_destination(self):
        away = with_head(f'<meta http-equiv="refresh" content="1200; url={EVIL}">')
        result = judge(away)
        self.assertEqual((result.outcome, result.cause), (cl.BLOCKED, f"leads_to {EVIL_HOST}"))
        self.assertFalse(judge(away, policy=confirmed(result.cause)).fails())
        # A session timer that stays with the state is ordinary, and the page itself is judged.
        self.assertOutcomes(cl.OK, [with_head(f'<meta http-equiv="refresh" content="1200; url={address}">')
                                    for address in ("https://login.nc.gov/timeout", "/timeout")])
        self.assertOutcomes(cl.CONTENT_MISMATCH, [page("Welcome", "<p>Hello</p>", '<meta http-equiv="refresh" content="60; url=/x">')])

    def test_a_script_left_over_from_testing_names_no_other_site(self):
        local = '<script>if (test) { location.href = "http://localhost:4502/home" }</script>'
        result, = self.assertOutcomes(cl.OK, [with_text(local)])
        self.assertIn("localhost", " ".join(result.notes))
        self.assertOutcomes(cl.BLOCKED, [
            with_text(local.replace("localhost:4502", "localhost.example-ads.com")),
            with_text(local.replace("localhost:4502", "localhost@evil.example-ads.com")),
            with_text(local + f'<script>location.href = "{EVIL}"</script>'),
            with_head('<meta http-equiv="refresh" content="1200; url=http://localhost/">'),
        ])
        # The page itself is still judged.
        self.assertOutcomes(cl.CONTENT_MISMATCH, [page("Welcome", f"<p>Hello</p>{local}")])

    def test_the_refresh_a_browser_would_follow(self):
        def meta(value):
            return f'<meta http-equiv="refresh" content="{value}">'

        off = {
            "reload first": meta("600") + meta(f"0; url={EVIL}"),
            "slow one first": meta("5; url=/new") + meta(f"0; url={EVIL}"),
            "equal delays, last wins": meta("0; url=/new") + meta(f"0; url={EVIL}"),
            "base": f'<base href="{EVIL}">' + meta("0; url=home"),
            "first base": f'<base href="{EVIL}"><base href="/">' + meta("0; url=home"),
        }
        for name, head in off.items():
            with self.subTest(name=name):
                routes = dict.fromkeys((EVIL, EVIL + "home", BASE + "/new", BASE + "/home"), http_response(OFFICIAL))
                result = run(FakeWeb({**routes, NC_URL: http_response(with_head(head))}))
                self.assertEqual(result.outcome, cl.BLOCKED, result.detail)
                self.assertIn(EVIL_HOST, result.detail)

    def test_a_forwarding_page_with_text_is_noted(self):
        web = FakeWeb({NC_URL: http_response(with_head('<meta http-equiv="refresh" content="5; url=/new">')),
                       BASE + "/new": http_response(OFFICIAL)})
        result = run(web)
        self.assertEqual((result.outcome, result.final_url), (cl.OK, BASE + "/new"))
        self.assertIn("forwards after 5 seconds", result.as_json(False)["notes"][0])
        self.assertIn("forwards after 5 seconds", cl.policy_warnings(make_policy(), {}, [result], True)[0])


class ScriptTests(PageTestCase):
    def test_plainly_written_script_redirects(self):
        go = f'"{EVIL}"'
        scripts = {
            "variable": f"var u = {go}; location.href = u;", "joined": 'location.href = "https://evil.exam" + "ple-ads.com/"',
            "window[...]": f'window["location"] = {go}', "method in brackets": f'location["replace"]({go})',
            "comment": f"location/**/.href = /* now */ {go}", "brackets": f"location.replace(({go}))",
            "hex": r'location = "\x68ttps://evil.example-ads.com/"', "unicode": r'location = "https:\u002f\u002fevil.example-ads.com/"',
            "backslashes": r'location = "https:\\\\evil.example-ads.com/"', "host": f'location.host = "{EVIL_HOST}"',
            "Object.assign": f"Object.assign(location, {{href: {go}}})", "navigation": f"navigation.navigate({go})",
            "window.open": f'window.open({go}, "_self")', "http-equiv": f"document.write('<meta http-equiv=refresh content=\"0;url={EVIL}\">')",
            "link click": f"var a = document.createElement('a'); a.href = {go}; a.click()",
            "frame over the page": f'var f = document.createElement("iframe"); f.src = {go}; f.style = "position:fixed;inset:0"',
            "no scheme": 'location = "//evil.example-ads.com/x"',
        }
        self.assertOutcomes(cl.BLOCKED, {name: with_text(f"<script>{script}</script>") for name, script in scripts.items()})
        self.assertOutcomes(cl.BLOCKED, {
            "image error": with_text(f"<img src=x onerror='location={go}'>"),
            "focus": with_text(f"<input autofocus onfocus='location={go}'>"),
            "script in an address": with_text(f"<script src='data:text/javascript,location={go}'></script>"),
            "frame script": with_text(f"<iframe src='javascript:top.location={go}'></iframe>"),
            "form": with_text(f'<form id="f" action="{EVIL}"></form><script>document.getElementById("f").submit()</script>'),
            "form by number": with_text(f'<form action="{EVIL}"></form><script>document.forms[0].submit()</script>'),
            "link": with_text(f'<a id="go" href="{EVIL}">x</a><script>document.getElementById("go").click()</script>'),
            "base": with_head(f'<base href="{EVIL}"><script>location = "home"</script>'),
        })

    def test_ordinary_scripts_pass(self):
        self.assertOutcomes(cl.OK, [with_text(text) for text in (
            f'<script>if (document.referrer == "{EVIL}") {{ location.href = "/home" }}</script>',
            f'<script>var s = document.createElement("script"); s.src = "{EVIL}t.js"; f.submit()</script>',
            f'<script type="application/ld+json">{{"location": "{EVIL}"}}</script>',
            f'<script>document.querySelector(".x").innerHTML = "<a href=\\"{EVIL}\\">map</a>"; form1.submit()</script>',
            '<form id="f" action="/search"></form><script>function go() { document.getElementById("f").submit() }</script>',
            f"<select onchange=\"location='{EVIL}'\"></select>",
        )])

    def test_services_a_visitor_opens_on_request_are_noted(self):
        for address in ("https://translate.google.com/translate?sl=en&u=", "https://www.google.com/search?q=site:ncdhhs.gov+",
                        "https://www.google.com", "https://www.weather.com", "https://www.microsoft.com/edge",
                        "https://www.facebook.com/sharer/sharer.php?u="):
            with self.subTest(address=address):
                result = judge(with_text(f'<script>function go() {{ location.href = "{address}" }}</script>'))
                self.assertEqual(result.outcome, cl.OK, result.detail)
                self.assertIn(cl.link_host(address), result.notes[0])
        self.assertOutcomes(cl.BLOCKED, [with_text(f'<script>location.href = "{address}"</script>') for address in (
            f"https://www.google.com/url?q={EVIL}", f"https://translate.google.com/translate?u={EVIL}",
            "https://sites.google.com/view/casino", "https://www.facebook.com/somebody")])


class FrameTests(PageTestCase):
    def test_a_frame_that_covers_the_page(self):
        cover = '<iframe class="a" id="b" src="https://evil.example-ads.com/"></iframe>'
        bodies = {css: with_text(f"<style>{css}</style>{cover}") for css in (
            ".a{position:fixed;inset:0;width:100%;height:100%}", "#b{position:absolute;top:0;left:0;width:100%;height:100%}",
            "iframe.a{height:100dvh}", ".a{position:absolute;top:0;bottom:0;left:0;right:0}", "body > iframe{position:fixed}",
            "@media (min-width: 600px){.a{position:fixed}}", ".a{position:absolute;top:0;height:3000px}")}
        bodies |= {frame: with_text(frame) for frame in (
            f'<div style="position:fixed;inset:0"><iframe src="{EVIL}" height="100%"></iframe></div>',
            f'<div style="position:absolute;top:0"><iframe src="{EVIL}" height="3000"></iframe></div>',
            f'<object data="{EVIL}" style="position:fixed;inset:0"></object>',
            f'<embed src="{EVIL}" style="height:100vh">',
            f'<iframe data-src="{EVIL}" style="position:fixed"></iframe>',
            f'<iframe style="position:fixed;height:100vh" srcdoc="&lt;meta http-equiv=refresh content=0;url={EVIL}&gt;"></iframe>',
            f'<iframe style="position:fixed;height:100vh" srcdoc="&lt;iframe src={EVIL} style=height:100vh&gt;"></iframe>')}
        shown = f'<iframe src="{EVIL}" style="position:fixed;inset:0"></iframe>'
        bodies |= {f"inside {before}": with_text(before + shown) for before in (  # none of these hides a fixed frame
            '<div style="position:absolute;left:-9999px">', '<div style="font-size:0">', '<div style="height:0;overflow:hidden">',
            '<div style="color:transparent">', '<div style="text-indent:-9999px">', '<div style="left:-9999px;clip:rect(0,0,0,0)">',
            "<div hidden style='display:block'>", "<table hidden>", "<p hidden><div>", "<noscript><noscript></noscript>", "<iframe><iframe></iframe>",
            "<svg><style></svg>", "<!-->", "<![CDATA[ >", "<b hidden><div></b>", "<object>", '<div><template shadowrootmode="open">')}
        bodies["minimum size"] = with_text(
            f'<iframe src="{EVIL}" style="position:fixed;overflow:hidden;width:1px;min-width:100%;height:0;min-height:100%"></iframe>')
        bodies["frameset"] = (f'<html><head><title>North Carolina nurse aide</title></head><frameset><frame src="{EVIL}">'
                              f"</frameset><p>North Carolina nurse aide</p>{WORDS}{FILLER}</html>")
        bodies["base"] = with_head('<base href="https://evil.example-ads.com/">').replace(
            "</body>", '<iframe src="x" style="position:fixed"></iframe></body>')
        for result in self.assertOutcomes(cl.BLOCKED, bodies):
            self.assertIn(EVIL_HOST, result.detail)

    def test_ordinary_embedded_pages_pass(self):
        video = "https://video.example.net/embed/1"
        self.assertOutcomes(cl.OK, [with_text(frame, long) for long, frame in (
            (False, "<p>" + "Watch this video before you renew. " * 8 + "</p>"
                    '<div style="position:relative;padding-bottom:56.25%;height:0;overflow:hidden">'
                    f'<iframe src="{video}" style="position:absolute;top:0;left:0;width:100%;height:100%"></iframe></div>'),
            (True, f'<iframe src="{video}" width="600" height="450" style="border:0"></iframe>'),
            (True, f'<div style="position:relative;height:300px"><iframe src="{video}" style="position:absolute;height:100%"></iframe></div>'),
            (True, f'<div hidden><iframe src="{video}" style="position:fixed"></iframe></div>'),
            (True, f'<iframe src="{video}" style="position:absolute;width:0;height:0"></iframe>'),
            (True, f'<iframe src="{video}" style="position:absolute;left:-9999px;height:100%"></iframe>'),
            (True, f'<style>.hide{{display:none}}</style><iframe class="hide" src="{video}" style="position:fixed"></iframe>'),
        )])
        result = judge(with_text(f'<iframe src="{video}" height="2000"></iframe>'))
        self.assertEqual(result.outcome, cl.OK)
        self.assertIn("a large frame shows video.example.net", result.notes[0])


class EvidenceTests(PageTestCase):
    def test_a_title_alone_is_not_evidence(self):
        title = "North Carolina Nurse Aide Registry"
        for body in ("", "<p>Welcome</p>", FILLER, f"<div hidden>{WORDS}</div>", f'<img src="/x.png" alt="{title}">'):
            with self.subTest(body=body[:40]):
                result = judge(page(title, body))
                self.assertEqual((result.outcome, result.fails()), (cl.CONTENT_MISMATCH, True))
        # On a government host the text has to show one of the two. Any other name can change hands.
        self.assertOutcomes(cl.OK, [page(title, "<h1>Nurse Aide search</h1>"), page(title, "<p>State of North Carolina</p>")])
        for text, outcome in (("Board of Nursing", cl.CONTENT_MISMATCH), ("North Carolina", cl.CONTENT_MISMATCH),
                              ("North Carolina Board of Nursing", cl.OK)):
            with self.subTest(text=text):
                web = FakeWeb({"https://www.ncbon.com/": http_response(page("North Carolina Board of Nursing", f"<h1>{text}</h1>"))})
                self.assertEqual(run(web, "https://www.ncbon.com/", BON).outcome, outcome)

    def test_words_in_hidden_text_can_be_confirmed_by_a_person(self):
        """Tabs that a script opens and a logo that stands for the heading look like this."""
        for body in (f"<style>.tab{{display:none}}</style><div class=tab>{WORDS}</div>",
                     f'<h1 style="background:url(/logo.png);text-indent:-9999px">North Carolina nurse aide</h1><p>Find a nurse aide.</p>{FILLER}'):
            with self.subTest(body=body[:40]):
                result = judge(page("Verify", body))
                self.assertEqual((result.outcome, result.cause), (cl.CONTENT_MISMATCH, "hidden_words"))
                self.assertFalse(judge(page("Verify", body), policy=confirmed("hidden_words")).fails())
        self.assertTrue(judge(page("Verify", FILLER), policy=confirmed("hidden_words")).fails())

    def test_text_hidden_by_the_page_itself(self):
        rules = (
            "div.x{display:none}", "body .x{display:none}", "body>.x{display:none}", "aside, div{display:none}", "[data-q]{display:none}",
            "@media all{.x{display:none}}", "@media screen{.x{display:none}}", "@media (max-width:2000px){.x{display:none}}",
            '@charset "utf-8";.x{display:none}', ".x{display:none}.x .y{display:block}", ".x{display:none !important}.x{display:block}",
            ".x{display:none!important;display:block}", ".x{display:block!important;display:none!important}",
            "#q{display:none}.x{display:block}", "@media print{.x{display:block}}.x{display:none}", r".x{d\69splay:none}",
            "@supports (display:grid){.x{display:none}}", "main{.x{display:none}}div{&.x{display:none}}", ".x{display:none",
            '.b::after{content:"}"}.x{display:none}', "/* } */.x{display:none}", ".x{color:transparent}", ".x{visibility:collapse}",
            ".x{content-visibility:hidden}", ".x{opacity:.01}", ".x{font-size:1px}", ".x{height:1px;overflow:hidden}",
            ".x{width:0;height:0;overflow:auto}", ".x{position:absolute;right:-9999px}", ".x{margin-left:-9999px}",
            ".x{position:absolute;left:9999px}", ".x{text-indent:-9999px}", ".x{transform:translateX(-9999px)}", ".x{translate:-200vw}",
            ".x{transform:scale(0.001)}", ".x{scale:0}", ".x{transform:rotateY(90deg)}", ".x{clip-path:polygon(0 0,0 0,0 0)}",
            ".x{position:absolute;clip:rect(1px,1px,1px,1px)}",
        )
        bodies = {css: page("Welcome", f'<div class="x" id="q" data-q="1">{WORDS}</div>', f"<style>{css}</style>") for css in rules}
        bodies["popover"] = page("Welcome", f"<div popover>{WORDS}</div>")
        for result in self.assertOutcomes(cl.CONTENT_MISMATCH, bodies):
            self.assertEqual(result.cause, "hidden_words")

    def test_text_that_stays_on_screen(self):
        rules = (
            "@media (max-width:600px){.x{display:none}}", "@media speech{.x{display:none}}", "@media not screen{.x{display:none}}",
            ".x{display:none}div.x{display:block}", ".x{display:block !important}#q{display:none}", ".y .x{display:none}",
            ".x{display:block!important;display:none}", ".x{display:none!important;display:block!important}",
            ".x:hover{display:none}", ".x + .x{display:none}", "span > .x{display:none}", "@keyframes a{from{opacity:0}}",
            ".x{left:50%;margin-left:-480px;position:absolute}", ".x{height:0;padding-bottom:40%;overflow:hidden}",
            "body{display:none !important}", "html{opacity:0}", ".x{font-size:0}h2,p{font-size:16px}",
            ".x{visibility:hidden}h2,p{visibility:visible}", ".x{color:transparent;background-clip:text}", "/* .x{display:none} */",
            ".x{text-indent:-2em}", ".x{transform:translate(-50%,-50%)}", ".x{opacity:90%}",
        )
        bodies = {css: page("Welcome", f'<div class="x" id="q">{WORDS}</div>', f"<style>{css}</style>") for css in rules}
        bodies["print sheet"] = page("Welcome", f'<div class="x">{WORDS}</div>', '<style type="text/css" media="print">.x{display:none}</style>')
        bodies["open row"] = page("Welcome", f'<table><tr style="display:none"><td>draft<tr><td>{WORDS}</table>')
        bodies["open paragraph"] = page("Welcome", f'<p style="display:none">draft<div>{WORDS}</div>')
        self.assertOutcomes(cl.OK, bodies)

    def test_tags_end_where_a_browser_ends_them(self):
        """Compared with Chromium. SEEN is on screen there and GONE is not."""
        for body in (
            "<table hidden>GONE<tr><td>GONE</table>SEEN".replace("GONE<tr>", "SEEN<tr>"),  # moved in front of the table
            "<p hidden>GONE<span>GONE<div>SEEN</div>", "<ul><li hidden>GONE<div>GONE<li>SEEN</ul>", "<tr hidden>SEEN</tr>",
            "<table><tr hidden><td>GONE<b>GONE<tr><td>SEEN</table>", "<h1 hidden>GONE</h2>SEEN", "<button hidden>GONE<button>SEEN",
            "<form><form hidden>SEEN</form>", "<a hidden>GONE<a>SEEN</a>", "<head><div hidden>GONE</head>GONE", "<div hidden>GONE</body>GONE",
            "<span><div hidden>GONE</span>GONE</div>SEEN", "<div hidden><table><tr><td></div>GONE</table>GONE</div>SEEN",
            '<p><b style="display:none">GONE<div>GONE</div>GONE</b>SEEN', '<div><i style="display:none">GONE</div>GONE</i>SEEN',
            "<svg>GONE<text>SEEN</text></svg>SEEN", "<svg><p>SEEN", "<svg><style></svg>SEEN", "<!-->SEEN", "<![CDATA[ x >SEEN",
            "<noscript><noscript></noscript>SEEN", "<iframe><iframe></iframe>SEEN", "<iframe/>GONE</iframe>SEEN",
            "<div hidden style='display:block'>SEEN</div>", "<template>GONE</template>SEEN", "<dl><dt hidden>GONE<dd>SEEN</dl>",
        ):
            with self.subTest(body=body):
                text = cl.Page(page("x", body)).visible.tight
                self.assertEqual((text.count("SEEN"), text.count("GONE")), (body.count("SEEN"), 0), text)
        # A list to choose from opens with one click, so its options count. Lookup forms name registries there.
        self.assertEqual(cl.Page("<select>stray<option>Nurse Aide</select>").visible.tight, "Nurse Aide")

    def test_different_expected_words_add_up(self):
        text = "<h1>Search</h1><p>North Carolina. Look up a {}. Employers of {} must search first.</p>"
        self.assertOutcomes(cl.OK, [page("Registry", text.format("nurse aide", "nurse aides"))])
        self.assertOutcomes(cl.CONTENT_MISMATCH, [page("Registry", text.format("nurse aide", "others")),
                                                  page("Registry", "<p>North Carolina. Nurse aide nurse aides.</p>")])

    def test_words_of_a_challenge_or_an_error_on_a_page_that_names_itself(self):
        text = OFFICIAL.replace("</body>", "<p>{}</p></body>").format
        self.assertOutcomes(cl.OK, [text("Check the box to verify you are human, then select Search."), OFFICIAL.replace(
            "<h1>", "<noscript>Please enable JavaScript to view the page content.</noscript><h1>")])
        moved = text("Our address changed. The page you are looking for may have moved, so update your bookmarks.")
        result = judge(moved)
        self.assertEqual((result.outcome, result.cause), (cl.SOFT_404, "missing_page_words"))
        self.assertFalse(judge(moved, policy=confirmed("missing_page_words")).fails())
        for body in (page("Page not found", WORDS), page("NCDHHS", "<p>The page you are looking for may have moved.</p>")):
            self.assertTrue(judge(body, policy=confirmed("missing_page_words")).fails())

    def test_a_confirmation_names_every_host(self):
        body = with_text(f'<iframe src="{EVIL}" style="position:fixed"></iframe><p>Not our site: ncnar.org.</p>')
        result = judge(body)
        self.assertEqual((result.outcome, result.cause), (cl.BLOCKED, f"leads_to {EVIL_HOST}, ncnar.org"))
        self.assertFalse(judge(body, policy=confirmed(result.cause)).fails())
        self.assertTrue(judge(body, policy=confirmed("leads_to ncnar.org")).fails())

    def test_addresses_are_read_as_a_browser_reads_them(self):
        for address in ("https://evil.example-ads.com/", " \thttps:\\\\evil.example-ads.com", "//EVIL.example-ads.com.", "https:///evil.example-ads.com",
                        "https://user@evil.example-ads.com:443/", "https://evil%2Eexample-ads.com/", "ht\ntps://evil\u3002example-ads\uff0ecom/"):
            with self.subTest(address=address):
                self.assertEqual(cl.link_host(address), EVIL_HOST)
        self.assertEqual(cl.link_host("http://[x"), "")


class PdfFormTests(unittest.TestCase):
    def outcome(self, body):
        return run(FakeWeb({PDF_URL: http_response(body, headers=PDF)}), PDF_URL, RULE)

    def test_ascii85_streams(self):
        """Report tools such as ReportLab write ASCII85 around compressed streams by default."""
        plain = b"BT /F1 11 Tf (" + RULE_TEXT.encode() + b") Tj ET"
        for filters, data in ((b"[/ASCII85Decode/FlateDecode]", zlib.compress(plain)), (b"/ASCII85Decode", plain), (b"[/A85 /Fl ]", zlib.compress(plain))):
            with self.subTest(filters=filters):
                text = cl.base64.a85encode(data, wrapcol=76) + b"~>"
                body = b"%%PDF-1.4\n4 0 obj\n<</Filter %s/Length %d>>\nstream\n%s\nendstream\nendobj\n%%%%EOF" % (filters, len(text), text)
                self.assertEqual(self.outcome(body).outcome, cl.OK)
                self.assertEqual(self.outcome(body.replace(text, b"z" * 9_000_000)).outcome, cl.CONTENT_MISMATCH)
                self.assertEqual(self.outcome(body.replace(text, b"~~\xff" + text)).outcome, cl.CONTENT_MISMATCH)

    def test_a_locked_pdf_is_named_as_locked(self):
        result = self.outcome(plain_text_pdf(RULE_TEXT) + b"trailer<</Encrypt 9 0 R>>")
        self.assertEqual(result.outcome, cl.CONTENT_MISMATCH)
        self.assertIn("The PDF is locked, so its text could not be read", result.detail)
        self.assertIn("pinned_documents with SHA-256 " + result.sha256, result.detail)
        self.assertIn("characters", self.outcome(make_pdf(b"BT (x) Tj ET")).detail)


class HeavyPageTests(unittest.TestCase):
    """A few kilobytes on the wire can ask for minutes of work. The limits are CPU time and memory."""

    SIZE = 5_900_000

    def test_heavy_pages_stop_early_and_never_pass(self):
        phrases = " . ".join(p for p in cl.GAMBLING_PHRASES if p not in cl.DECISIVE_PHRASES)
        cases = {
            "every phrase, then letters that become eight": ("<p>" + phrases, "\ufdfb"),
            "one tag with a million attributes": ("<div", " a"),
            "tag that never ends": ("<div", " a=1"),
            "deep nesting": ("", "<b>"),
            "style rules": ("<style>", ".a{display:none}"),
        }
        for name, (start, unit) in cases.items():
            with self.subTest(name=name):
                body = (OFFICIAL.replace("</body></html>", start) + unit * ((self.SIZE - len(start)) // len(unit.encode()))).encode()
                packed = gzip.compress(body, 1)
                self.assertLess(len(packed), 100_000)
                started = time.thread_time()
                result = judge(packed, headers={"Content-Encoding": "gzip"})
                self.assertLess(time.thread_time() - started, cl.PARSE_SECONDS + 2)
                self.assertTrue(result.fails(), result.detail)
                self.assertNotEqual(result.outcome, cl.NOT_CHECKED, result.detail)

    def test_a_giant_tag_does_not_take_a_gigabyte(self):
        body = OFFICIAL + "<div" + " a" * (self.SIZE // 2)
        tracemalloc.start()
        try:
            self.assertFalse(cl.Page(body).complete)
            self.assertLess(tracemalloc.get_traced_memory()[1], 60_000_000)
        finally:
            tracemalloc.stop()

    def test_the_time_limit_covers_the_searches(self):
        late = cl.Page(OFFICIAL)
        late.end = 0
        with self.assertRaises(cl.TooMuch):
            cl.find_reject_signal(late)
        with mock.patch.object(cl, "Page", return_value=late):
            result = judge(OFFICIAL)
        self.assertEqual((result.outcome, result.fails()), (cl.CONTENT_MISMATCH, True))
        self.assertIn("too long to parse", result.detail)

    def test_long_ordinary_pages_pass(self):
        section = "<h3>Sec. {0}</h3><p>The board shall renew the listing of a <b>nurse aide</b> in North Carolina.</p>"
        body = page("Rules", "".join(section.format(i) for i in range(12_000)))
        picture = with_text(f'<img alt="Seal" src="data:image/png;base64,{"A" * 900_000}">')
        for name, text in (("sections", body), ("picture in the page", picture)):
            with self.subTest(name=name):
                self.assertEqual(judge(text).outcome, cl.OK)


class ChangedLinkTests(unittest.TestCase):
    def check(self, data, old, *arguments, policy=None, old_policy=None):
        with tempfile.TemporaryDirectory() as folder:
            files = {"data.json": json.dumps(data), "old-data.json": old if isinstance(old, str) else json.dumps(old)}
            if policy is not None:
                files["policy.json"] = json.dumps(policy)
                files["old-policy.json"] = old_policy if isinstance(old_policy, str) else json.dumps(old_policy)
                arguments = ("--policy", str(Path(folder, "policy.json")), "--changed-policy-from", str(Path(folder, "old-policy.json")))
            for name, text in files.items():
                Path(folder, name).write_text(text, encoding="utf-8")
            report = Path(folder, "report.json")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
                code = cl.main(["--data", str(Path(folder, "data.json")), "--changed-from", str(Path(folder, "old-data.json")),
                                "--offline-policy-check", "--json", str(report), *arguments])
            return code, json.loads(report.read_text("utf-8"))["results"], errors.getvalue()

    def test_an_unreadable_older_file_checks_every_link(self):
        """Otherwise the pull request that repairs a broken data file could never pass."""
        data = data_file()
        self.assertEqual(self.check(data, data)[:2], (0, []))
        duplicate = '{"jurisdictions": [], "jurisdictions": []}'
        for name, old in (("empty", ""), ("cut short", json.dumps(data)[:200]), ("duplicate key", duplicate), ("a list", "[]")):
            with self.subTest(name=name):
                code, results, errors = self.check(data, old)
                self.assertEqual((code, len(results)), (0, len(cl.collect_links(data)[0])))
                self.assertIn("all links are checked", errors)
        self.assertIn("old-data.json is not valid JSON: duplicate JSON key 'jurisdictions'", self.check(data, duplicate)[2])

    def test_links_with_a_changed_policy_entry_are_checked(self):
        data = data_file({"nursing_bon_url": "https://www.ncbon.com/", "cna_registry_url": NC_URL, "medical_md_url": BASE + "/md"})
        old = json.loads(cl.DEFAULT_POLICY.read_text(encoding="utf-8"))
        entry = {"url": NC_URL, "reason": "Opened in a browser and confirmed.", "covers": "app_shell", "confirmed_on": days_ago(1)}
        hosts = [dict(host, reason="A new reason for this host.") if host["host"] == "ncbon.com" else host for host in old["official_hosts"]]
        for changes, expected in (({}, set()), ({"confirmed_urls": [entry]}, {NC_URL}), ({"official_hosts": hosts}, {"https://www.ncbon.com/"})):
            new = {**old, **changes}
            for before, after in ((old, new), (new, old)):
                with self.subTest(changes=list(changes), added=after is new):
                    _, results, errors = self.check(data, data, policy=after, old_policy=before)
                    self.assertEqual({result["url"] for result in results}, expected, errors)
        self.assertEqual(len(self.check(data, data, policy=old, old_policy="{")[1]), len(cl.collect_links(data)[0]))
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            cl.main(["--changed-policy-from", "x.json"])


if __name__ == "__main__":
    unittest.main()
