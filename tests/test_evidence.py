from dataclasses import replace
import json

import pytest
from pydantic import ValidationError

from tracker.analysis import Analysis, analyze, rollup, technique_index
from tracker.collect import Article, Seen, collect, match_aliases, url_key
from tracker.config import Source
from tracker.indicators import extract
from conftest import BODY, BUNDLE, DATE, SENTENCES, URL, FakeReader, article_json


@pytest.mark.parametrize("text,expected", [
    ("(vOlT  typhoon), then DEV-0391.", ["Volt Typhoon", "DEV-0391"]),
    ("xVolt Typhoon; Volt Typhoonish; DEV-03910", []),
    ("UNC3236 appeared; unc3236 repeated.", ["UNC3236"]),
])
def test_whole_phrase(text, expected):
    assert match_aliases(text, ["Volt Typhoon", "DEV-0391", "UNC3236"]) == expected


def test_dedupe_keys():
    article = Article("source", URL, "Weekly — Report!", BODY, None, [], URL + "?redirect")
    seen = Seen()
    seen.add(article)
    assert seen.duplicate(replace(article, title="other", body="other"))
    assert seen.duplicate(replace(article, url=URL+"2", title="WEEKLY report", body="other"))
    assert seen.duplicate(replace(article, url=URL+"3", title="other", body=BODY.swapcase()))
    assert article.entry_url in seen.urls
    assert url_key(URL + "?x=3&utm_source=feed#section") == URL + "?x=3"


def test_ioc_types_are_exact_substrings():
    hashes = ["a" * 32, "b" * 40, "c" * 64]
    body = " ".join(["8[.]8[.]8[.]8", "2606:4700:4700::1111", "outside[.]net",
                     "hxxps://outside[.]net/a?q=1,", "cve-2023-12345", *hashes])
    values = extract(body, URL)
    assert {i.kind for i in values} == {"ipv4", "ipv6", "domain", "url", "cve", "md5", "sha1", "sha256"}
    for i in values:
        assert body[i.start:i.start+len(i.raw)] == i.raw
    assert "hxxps://outside[.]net/a?q=1" in {i.value for i in values}
    assert "2606[:]4700[:]4700[:][:]1111" in {i.value for i in values}


@pytest.mark.parametrize("bad", ["example.com", "www.example[.]org", "10[.]1[.]2[.]3", "127.0.0.1",
                                 "fc00::1", "::1", "fe80::1", "999.8.8.8", "8.8.8.888",
                                 "239.1.2.3", "readme.txt", "news.publisher.com",
                                 "https://publisher.com/page", "hxxp://192[.]168[.]1[.]1",
                                 "https://example.net/legitimate.org",
                                 # Seen in a real Unit 42 report: product/file names, ranges, placeholders.
                                 "Russian ASP.NET error pages", "copied as SystemHelper.py",
                                 "the 185.82.73[.]0/24 block", "(88.80.150[.]0 – .255)", "a placeholder (your-c2[.]com)",
                                 "203.0.113[.]255"])
def test_false_positives(bad):
    assert not extract(bad, "https://www.publisher.com/report")


@pytest.mark.parametrize("good,value", [("host 185.82.73[.]164 -", "185[.]82[.]73[.]164"),
                                         ("points to manybot[.]io, a", "manybot[.]io"),
                                         ("to api.telegram[.]org and", "api[.]telegram[.]org"),
                                         ("the myaade.gov.gr portal", "myaade[.]gov[.]gr"),
                                         ("C2 at 45.10.2.100 over", "45[.]10[.]2[.]100")])
def test_real_indicators_survive_noise_filters(good, value):
    assert value in {i.value for i in extract(good, "https://www.publisher.com/report")}


def test_page_furniture_is_not_article_text(cfg):
    # Unit 42 lists other reports in "Related Articles" and "Next:" links; a group named there
    # must not make this page match. Talos tags whole posts with classes like "tag-...-newsletter".
    page = ('<main><article class="post tag-threat-source-newsletter"><h1>Unrelated RAT</h1>'
            '<p>The fictional analyst reviewed a system inventory in this report about a remote access tool.</p>'
            '<div class="be__post-nav"><a class="next"><span>Next:</span> The Evolution of CyberAv3ngers</a></div>'
            '<div class="be__nav"><div class="be-table-of-contents"><h3>Table of Contents</h3></div>'
            '<div class="be-related-articles"><h3>Related Articles</h3><a>CyberAv3ngers targeting</a></div></div>'
            '</article></main>').encode()
    cfg.group_name, cfg.aliases = "CyberAv3ngers", ["Storm-0784"]
    cfg.sources = [Source(name="Publisher", url=URL, kind="article")]
    articles, rows = collect(cfg, FakeReader({URL: page}), Seen(), DATE)
    assert not articles and rows[0].collected == 1
    cfg.group_name = "Unrelated RAT"
    (article,), _ = collect(cfg, FakeReader({URL: page}), Seen(), DATE)
    assert "reviewed a system inventory" in article.body
    assert "Related Articles" not in article.body and "Next:" not in article.body


def test_catalog_excludes_revoked_deprecated_and_non_enterprise_ids():
    obj = BUNDLE["objects"][0]
    refs = lambda id: [{"source_name": "mitre-attack", "external_id": id}]
    bundle = {"objects": [obj, dict(obj, revoked=True, external_references=refs("T1234")),
                          dict(obj, x_mitre_deprecated=True, external_references=refs("T4567")),
                          dict(obj, type="malware", external_references=refs("T7890"))]}
    assert technique_index(bundle) == {"T1082": "System Information Discovery"}


def test_schema_and_evidence_retry(cfg):
    with pytest.raises(ValidationError):
        Analysis.model_validate({"summary": "invented"})
    article = Article("source", URL, "Exercise", BODY, None, [])
    valid = article_json()
    values = iter(["{}", json.dumps(valid)])
    issues = []
    result = analyze(article, cfg, lambda *_: next(values), technique_index(BUNDLE), lambda *x: issues.append(x))
    assert [t.id for t in result.techniques] == ["T1082"]
    assert [x[0] for x in issues] == ["schema_or_evidence", "invalid_technique"]
    invented = "The group did something invented."
    valid["summary"][0:1] = [invented]
    issues.clear()
    result = analyze(article, cfg, lambda *_: json.dumps(valid), {}, lambda *x: issues.append(x))
    assert result.summary == SENTENCES[1:] and ("unsupported_summary", URL, invented) in issues
    valid["summary"][1:2] = ["Another invented sentence."]
    assert analyze(article, cfg, lambda *_: json.dumps(valid), {}, lambda *x: None) is None


def test_rejects_real_id_with_fabricated_quote(cfg):
    data = article_json()
    data["techniques"] = [{"id": "T1082", "quote": "This quote never appeared."}]
    issues = []
    result = analyze(Article("s", URL, "title", BODY, None, []), cfg, lambda *_: json.dumps(data),
                     technique_index(BUNDLE), lambda *x: issues.append(x))
    assert not result.techniques and issues[0][0] == "unsupported_technique"


@pytest.mark.parametrize("url,sentence", [(URL + "/wrong", SENTENCES[0]), (URL, "Unverified statement.")])
def test_rejects_uncited_claims(url, sentence):
    issues = []
    fake = lambda *_: json.dumps({"claims": [{"url": url, "sentence": sentence}]})
    assert rollup(fake, {URL: SENTENCES}, lambda *x: issues.append(x)) == []
    assert [x[0] for x in issues].count("uncited_claim") == 2


def test_linked_group_name_keeps_page_spacing_for_any_actor(cfg):
    # Publishers often link the group name. Model quotes use natural spacing and straight quotes.
    page = ('<main><h1>Exercise</h1><p>North Korea’s fictional unit (aka <a href="/g">Lazarus Group</a>, '
            'tracked here for training) used a <a href="/x">loader</a>.</p>'
            '<p>The fictional analyst reviewed a system inventory.</p>'
            '<p>The training team recorded “observations” in a worksheet.</p></main>').encode()
    cfg.group_name, cfg.aliases = "Lazarus Group", ["Lazarus", "Diamond Sleet"]
    cfg.sources = [Source(name="Publisher", url=URL, kind="article")]
    (article,), _ = collect(cfg, FakeReader({URL: page}), Seen(), DATE)
    assert article.aliases == ["Lazarus Group", "Lazarus"]
    assert "(aka Lazarus Group, tracked here for training) used a loader." in article.body
    sentences = ["North Korea's fictional unit (aka Lazarus Group, tracked here for training) used a loader.",
                 "The fictional analyst reviewed a system inventory.",
                 'The training team recorded "observations" in a worksheet.']
    data = {"summary": sentences, "sectors": [], "countries": [{"value": "North Korea", "quote": sentences[0]}],
            "activity": [], "techniques": [{"id": "T1082", "quote": sentences[1]}]}
    issues = []
    result = analyze(article, cfg, lambda *_: json.dumps(data), technique_index(BUNDLE), lambda *x: issues.append(x))
    assert result and [t.id for t in result.techniques] == ["T1082"] and not issues
    # Typography and value case are forgiven; dropped or changed words are not, and only the bad item goes.
    trimmed = "North Korea's fictional unit used a loader."
    data["summary"][0] = trimmed
    data["activity"] = [{"value": "the training team", "quote": sentences[2]},
                        {"value": "invented", "quote": "Not in the article."}]
    issues = []
    result = analyze(article, cfg, lambda *_: json.dumps(data), technique_index(BUNDLE), lambda *x: issues.append(x))
    assert result.summary == sentences[1:] and trimmed not in result.summary
    assert [d.value for d in result.activity] == ["the training team"]
    assert {i[0] for i in issues} == {"unsupported_summary", "unsupported_detail"}


def test_retry_prompt_names_the_rejected_sentence(cfg):
    bad = article_json()
    bad["summary"][0] = "The exercise used a made-up name."
    bad["summary"][1] = "A second made-up sentence."
    prompts, answers = [], iter([json.dumps(bad), json.dumps(article_json())])
    def ask(system, payload):
        prompts.append(system)
        return next(answers)
    result = analyze(Article("s", URL, "title", BODY, None, []), cfg, ask, technique_index(BUNDLE), lambda *x: None)
    assert result and "Rejected:" not in prompts[0] and "The exercise used a made-up name." in prompts[1]


def test_catalog_includes_ics_techniques_and_works_without_them(cfg):
    from tracker.analysis import load_catalog
    assert load_catalog(cfg) == {"T1082": "System Information Discovery", "T0883": "Internet Accessible Device"}
    cfg.attack_cache.with_name("ics-attack.json").unlink()
    cfg.ics_attack_url = None
    assert load_catalog(cfg) == {"T1082": "System Information Discovery"}


def test_related_headline_line_is_not_article_text(cfg):
    # SecurityWeek puts "Related: <other headline>" paragraphs inside the article body.
    page = ('<main><h1>Supply chain RAT</h1>'
            '<p>The fictional analyst reviewed a system inventory during the supply chain intrusion.</p>'
            '<p><strong>Related:</strong> <a href="/x">Onyx Sleet Targets Defense Firms</a></p>'
            '<p>Onyx Sleet was not involved, the fictional analyst noted.</p></main>').encode()
    cfg.group_name, cfg.aliases = "Lazarus Group", ["Onyx Sleet"]
    cfg.sources = [Source(name="Publisher", url=URL, kind="article")]
    (article,), _ = collect(cfg, FakeReader({URL: page}), Seen(), DATE)
    assert "Targets Defense Firms" not in article.body and "was not involved" in article.body
    page = page.replace(b"<p>Onyx Sleet was not involved, the fictional analyst noted.</p>", b"")
    articles, _ = collect(cfg, FakeReader({URL: page}), Seen(), DATE)
    assert not articles


def test_title_skips_navigation_h1(cfg):
    # Talos pages start with navigation <h1>s; the article title is in og:title.
    page = ('<html><head><title>Dead drops | Talos</title><meta property="og:title" content="Dead drops on blockchains">'
            '</head><body><header><h1>Intelligence Center</h1></header><article>'
            '<p>The Lazarus APT group hosted C2 configurations in fictional training memo transactions.</p>'
            '</article></body></html>').encode()
    cfg.group_name, cfg.aliases = "Lazarus Group", ["Lazarus"]
    cfg.sources = [Source(name="Publisher", url=URL, kind="article")]
    (article,), _ = collect(cfg, FakeReader({URL: page}), Seen(), DATE)
    assert article.title == "Dead drops on blockchains"
    # A section <h1> inside the body is not the title either; the <h1> the page title names is.
    page = page.replace(b"<article>", b"<article><h1>Purpose and Scope</h1><h1>Dead drops</h1>")
    (article,), _ = collect(cfg, FakeReader({URL: page}), Seen(), DATE)
    assert article.title == "Dead drops"


def test_wordpress_related_post_grid_is_not_article_text(cfg):
    # Microsoft's blog ends posts with a WordPress query loop of teaser cards for other posts.
    page = ('<main class="wp-block-group"><h1>Supply chain RAT</h1>'
            '<p>The fictional analyst reviewed a system inventory during the supply chain intrusion.</p>'
            '<div class="wp-block-query alignwide"><ul class="wp-block-post-template"><li class="wp-block-post">'
            '<article class="card-block"><div class="card-block__excerpt">ARTEX has been abused by threat actors '
            'like Onyx Sleet.</div></article></li></ul></div></main>').encode()
    cfg.group_name, cfg.aliases = "Lazarus Group", ["Onyx Sleet"]
    cfg.sources = [Source(name="Publisher", url=URL, kind="article")]
    articles, rows = collect(cfg, FakeReader({URL: page}), Seen(), DATE)
    assert not articles and rows[0].collected == 1


def test_badge_digits_are_not_glued_onto_indicators(cfg):
    from bs4 import BeautifulSoup
    from tracker.collect import block_text
    html = ('<div><p>Exploited CVE-2021-21551<span class="count">6</span> and '
            'CVE-2025-49113<sup>11</sup>, via <a href="#">Lazarus Group</a>, tracked by Unit 42.</p></div>')
    text = block_text(BeautifulSoup(html, "html.parser"))
    assert "CVE-2021-21551 6" in text and "CVE-2025-49113 11" in text
    assert "Lazarus Group, tracked" in text
    assert {i.value for i in extract(text, URL) if i.kind == "cve"} == {"CVE-2021-21551", "CVE-2025-49113"}


def test_unassigned_cves_are_dropped(tmp_path, monkeypatch):
    from tracker import cves
    asked = []
    def lookup(cve, user_agent):
        asked.append(cve)
        return {"CVE-2021-21551": True, "CVE-2021-215516": False}.get(cve)
    monkeypatch.setattr(cves, "lookup", lookup)
    found = extract("CVE-2021-21551 CVE-2021-215516 CVE-2026-99999 and indicator[.]net", URL)
    cache = tmp_path / "cves.json"
    kept = {i.value for i in cves.verified(found, cache, "ua")}
    # Unassigned ID dropped, unreachable check kept, non-CVE indicators untouched.
    assert kept == {"CVE-2021-21551", "CVE-2026-99999", "indicator[.]net"}
    asked.clear()
    cves.verified(found, cache, "ua")
    assert asked == ["CVE-2026-99999"]  # known answers come from the cache


def test_cve_record_url():
    from tracker.cves import record_url
    assert record_url("CVE-2021-21551").endswith("/cves/2021/21xxx/CVE-2021-21551.json")
    assert record_url("CVE-2024-1234").endswith("/cves/2024/1xxx/CVE-2024-1234.json")


def test_adjacent_card_values_do_not_merge(cfg):
    # mallory.ai cards: "CVE-2021-21551" then "6 evidence" in sibling spans became CVE-2021-215516.
    page = ('<main><h1>Actor profile</h1><p>Lazarus Group exploited several driver flaws this month.</p>'
            '<a><span><span>CVE-2021-21551</span><span>6 evidence · Oct 14, 2026</span></span></a>'
            '<a><span>CVE-2025-49113</span><span>11 evidence</span></a>'
            '<p><span class="dropcap">T</span>he group, <a href="/g">Lazarus Group</a>, reused tooling.</p></main>').encode()
    cfg.group_name, cfg.aliases = "Lazarus Group", []
    cfg.sources = [Source(name="Publisher", url=URL, kind="article")]
    (article,), _ = collect(cfg, FakeReader({URL: page}), Seen(), DATE)
    cves = sorted(i.value for i in extract(article.body, URL) if i.kind == "cve")
    assert cves == ["CVE-2021-21551", "CVE-2025-49113"]
    assert "The group, Lazarus Group, reused tooling." in article.body
