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
    hashes = ["d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]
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
    assert result.summary == SENTENCES and [t.id for t in result.techniques] == ["T1082"]
    assert result.techniques[0].quote == SENTENCES[1] and result.reason == SENTENCES[0]
    assert [x[0] for x in issues] == ["schema_or_evidence", "invalid_technique"]
    # A sentence number outside the text drops only that item.
    valid["summary"] = [99, 2, 3]
    issues.clear()
    result = analyze(article, cfg, lambda *_: json.dumps(valid), {}, lambda *x: issues.append(x))
    assert result.summary == SENTENCES[1:] and ("unsupported_summary", URL, "sentence number 99") in issues
    valid["summary"] = [99, 98, 3]
    assert analyze(article, cfg, lambda *_: json.dumps(valid), {}, lambda *x: None) is None


def test_rejects_real_id_cited_to_a_missing_sentence(cfg):
    data = article_json()
    data["techniques"] = [{"id": "T1082", "sentence": 42}]
    issues = []
    result = analyze(Article("s", URL, "title", BODY, None, []), cfg, lambda *_: json.dumps(data),
                     technique_index(BUNDLE), lambda *x: issues.append(x))
    assert not result.techniques and issues[0][0] == "unsupported_technique"


def test_cluster_must_be_copied_from_the_source(cfg):
    data = article_json()
    data["cluster"] = "an invented cluster"
    issues = []
    result = analyze(Article("s", URL, "title", BODY, None, []), cfg, lambda *_: json.dumps(data),
                     technique_index(BUNDLE), lambda *x: issues.append(x))
    assert result.cluster == "" and ("unsupported_cluster", URL, "an invented cluster") in issues
    data["cluster"] = "volt typhoon"
    assert analyze(Article("s", URL, "title", BODY, None, []), cfg, lambda *_: json.dumps(data),
                   technique_index(BUNDLE), lambda *x: None).cluster == "volt typhoon"


ARTICLES = [{"url": URL, "title": "Exercise one", "cluster": "", "summary": SENTENCES},
            {"url": URL + "/2", "title": "Exercise two", "cluster": "Volt Typhoon", "summary": SENTENCES[1:]}]


def test_rollup_groups_articles_with_copied_labels():
    issues = []
    answer = {"stories": [{"label": "Volt Typhoon", "articles": [2, 1],
                           "highlights": [{"article": 1, "sentence": 1}, {"article": 2, "sentence": 2}]}]}
    stories, grouped = rollup(lambda *_: json.dumps(answer), ARTICLES, lambda *x: issues.append(x))
    assert grouped and not issues
    assert stories == [{"label": "Volt Typhoon", "urls": [URL + "/2", URL],
                        "sentences": [{"url": URL, "sentence": SENTENCES[0]}, {"url": URL + "/2", "sentence": SENTENCES[2]}]}]


def test_rollup_never_invents_labels_or_loses_articles():
    issues = []
    answer = {"stories": [{"label": "A made-up campaign", "articles": [1, 7],
                           "highlights": [{"article": 2, "sentence": 1}, {"article": 1, "sentence": 9}]}]}
    stories, grouped = rollup(lambda *_: json.dumps(answer), ARTICLES, lambda *x: issues.append(x))
    assert grouped
    assert {x[0] for x in issues} == {"unknown_article", "unsupported_label", "unsupported_highlight"}
    # Invented label -> the article's own title; bad highlights -> its first verified sentence;
    # the article the model left out still gets its own story.
    assert stories == [{"label": "Exercise one", "urls": [URL], "sentences": [{"url": URL, "sentence": SENTENCES[0]}]},
                       {"label": "Exercise two", "urls": [URL + "/2"], "sentences": [{"url": URL + "/2", "sentence": SENTENCES[1]}]}]
    stories, grouped = rollup(lambda *_: "not json", ARTICLES, lambda *x: None)
    assert not grouped and [s["label"] for s in stories] == ["Exercise one", "Exercise two"]


@pytest.mark.parametrize("text,expected", [
    ("The U.S. Treasury sanctioned two firms. It named Jade Sleet.",
     ["The U.S. Treasury sanctioned two firms.", "It named Jade Sleet."]),
    ('He said "the loader is new." Then it ran again.\nA heading line\nShort one.',
     ['He said "the loader is new."', "Then it ran again."]),
    ("Researchers at Example Inc. tracked it (see Fig. 2). The group used it.",
     ["Researchers at Example Inc. tracked it (see Fig. 2).", "The group used it."]),
])
def test_sentence_numbering(text, expected):
    from tracker.analysis import sentences
    assert sentences(text) == expected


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
    data = {"event": 1, "kind": "reporting or analysis of something recent", "role": "main actor", "reason": 1,
            "cluster": "Lazarus Group", "summary": [1, 2, 3], "techniques": [{"id": "T1082", "sentence": 2}]}
    issues = []
    result = analyze(article, cfg, lambda *_: json.dumps(data), technique_index(BUNDLE), lambda *x: issues.append(x))
    # Stored quotes are the source's sentences (typography normalized).
    assert result.summary == sentences and [t.id for t in result.techniques] == ["T1082"]
    assert result.techniques[0].quote == sentences[1] and result.cluster == "Lazarus Group" and not issues
    # An evergreen page is not about the group, whatever the role.
    data["kind"] = "evergreen profile, explainer, how-to, list of past incidents or product page"
    assert not analyze(article, cfg, lambda *_: json.dumps(data), technique_index(BUNDLE), lambda *x: None).about_group
    # Fallout from an earlier attack (a victim reopening, a regulator's review) is not the group's activity.
    data["kind"], data["role"] = "reporting or analysis of something recent", "others' response to an earlier attack by the group"
    assert not analyze(article, cfg, lambda *_: json.dumps(data), technique_index(BUNDLE), lambda *x: None).about_group


def test_retry_prompt_names_the_rejected_selection(cfg):
    bad = article_json()
    bad["summary"] = [97, 98]
    prompts, answers = [], iter([json.dumps(bad), json.dumps(article_json())])
    def ask(system, payload, schema=None):
        prompts.append(system)
        return next(answers)
    result = analyze(Article("s", URL, "title", BODY, None, []), cfg, ask, technique_index(BUNDLE), lambda *x: None)
    assert result and "Rejected:" not in prompts[0] and "got [97, 98]" in prompts[1]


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


@pytest.mark.parametrize("text,value", [
    ("C2: evil-domain(.)com was used", "evil-domain[.]com"),
    ("beacon to update[dot]badhost[dot]net daily", "update[.]badhost[.]net"),
    ("payload at hxxps[://]files[.]badhost[.]net/a.bin then", "hxxps://files[.]badhost[.]net/a[.]bin"),
    ("IP 45{.}10{.}2{.}100 hosted it", "45[.]10[.]2[.]100"),
])
def test_defanged_forms(text, value):
    assert value in {i.value for i in extract(text, "https://www.publisher.com/report")}


@pytest.mark.parametrize("bad", [
    "0" * 64, "0" * 32, "f" * 40, "1234567890" * 4,          # placeholders and long decimal numbers
    "installed version 2.1.0.3 of the agent", "build 4.2.1.9 shipped",  # version numbers, not hosts
    "see https://www.justice.gov/opa/pr/some-release for details",      # government citation
    "the myaade.gov.gr portal",  # a government site named in a report is what was impersonated
    "per hxxps://unit42.paloaltonetworks.com/report",
    "private 192.168.10.5 and 10.0.0.8 and 172.16.4.4 hosts",
])
def test_not_indicators(bad):
    assert not extract(bad, "https://www.publisher.com/report")


def test_configured_publishers_are_citations():
    text = "first reported by hxxps://newsdesk[.]example-news[.]org/story and C2 bad-c2[.]net"
    values = {i.value for i in extract(text, "https://www.publisher.com/report", {"newsdesk.example-news.org"})}
    assert values == {"bad-c2[.]net"}


def test_vendor_ioc_table_and_code_block(cfg):
    # Vendors list IOCs in tables and <pre> blocks; each cell or line must come out on its own.
    page = ('<main><h1>Report</h1><p>The Lazarus Group operators used the loader below.</p>'
            '<table><tr><th>Indicator</th><th>Type</th></tr>'
            '<tr><td>d41d8cd98f00b204e9800998ecf8427e</td><td>MD5</td></tr>'
            '<tr><td>185.82.73[.]164</td><td>C2</td></tr></table>'
            '<pre><code>hxxps://cdn-update[.]live/payload\nsync-drive[.]net</code></pre></main>').encode()
    cfg.group_name, cfg.aliases = "Lazarus Group", []
    cfg.sources = [Source(name="Publisher", url=URL, kind="article")]
    (article,), _ = collect(cfg, FakeReader({URL: page}), Seen(), DATE)
    values = {i.value for i in extract(article.body, URL)}
    assert values == {"d41d8cd98f00b204e9800998ecf8427e", "185[.]82[.]73[.]164",
                      "hxxps://cdn-update[.]live/payload", "sync-drive[.]net"}
    assert all(article.body[i.start:i.start + len(i.raw)] == i.raw for i in extract(article.body, URL))


def attack_bundle():
    def obj(kind, id, name, ext, **extra):
        return {"type": kind, "id": f"{kind}--{id}", "name": name, **extra,
                "external_references": [{"source_name": "mitre-attack", "external_id": ext}]}
    def uses(src, dst, kind="uses"):
        return {"type": "relationship", "id": f"relationship--{src}{dst}", "relationship_type": kind,
                "source_ref": src, "target_ref": dst}
    return {"objects": [
        obj("intrusion-set", "1", "Volt Typhoon", "G1017", aliases=["Volt Typhoon", "DEV-0391"]),
        obj("intrusion-set", "2", "Other Group", "G9999", aliases=["Other Group"]),
        obj("malware", "a", "VersaMem", "S1154", x_mitre_aliases=["VersaMem"]),
        obj("malware", "b", "SharedRAT", "S0001"),     # used by two groups: not distinctive
        obj("tool", "c", "Mimikatz", "S0002"),         # a tool: never a learned term
        obj("malware", "d", "plain", "S0003"),         # a dictionary word: not searchable
        obj("malware", "f", "FALLCHILL", "S0181"),
        obj("campaign", "e", "Operation Night Owl", "C0001", aliases=["Operation Night Owl"]),
        uses("intrusion-set--1", "malware--a"), uses("intrusion-set--1", "malware--b"),
        uses("intrusion-set--2", "malware--b"), uses("intrusion-set--1", "tool--c"),
        uses("intrusion-set--1", "malware--d"), uses("intrusion-set--1", "malware--f"), uses("campaign--e", "intrusion-set--1", "attributed-to")]}


def test_attack_terms_are_distinctive_and_sourced():
    from tracker.terms import attack_terms
    found = attack_terms(attack_bundle(), ["Volt Typhoon", "DEV-0391"])
    assert set(found) == {"VersaMem", "FALLCHILL", "Operation Night Owl"}
    assert found["VersaMem"].startswith("MITRE ATT&CK S1154")
    assert attack_terms(attack_bundle(), ["Unknown Group"]) == {}


def test_learned_term_brings_in_an_unattributed_article(cfg):
    page = ('<main><h1>New VersaMem variant</h1><p>The fictional analyst found a new VersaMem build '
            'on a router used in an intrusion.</p></main>').encode()
    cfg.sources = [Source(name="Publisher", url=URL, kind="article")]
    articles, _ = collect(cfg, FakeReader({URL: page}), Seen(), DATE)
    assert articles == []
    (article,), _ = collect(cfg, FakeReader({URL: page}), Seen(), DATE, {"VersaMem": "MITRE ATT&CK S1154"})
    assert article.aliases == [] and article.learned == ["VersaMem"]


def test_api_schema_is_flat():
    from tracker.analysis import Stories, Selection, api_schema
    for model in (Stories, Selection):
        text = json.dumps(api_schema(model))
        assert "$ref" not in text and "$defs" not in text and "additionalProperties" not in text
    story = api_schema(Stories)["properties"]["stories"]["items"]
    assert story["properties"]["highlights"]["items"]["properties"]["sentence"]["type"] == "integer"
    # Size bounds made the API refuse the schema ("too many states"); they are checked locally instead.
    assert not any(k in json.dumps(api_schema(Stories)) for k in ("maxItems", "minItems", "maxLength", "minLength"))
    too_many = {"stories": [{"label": "x", "articles": [1], "highlights": [{"article": 1, "sentence": 1}] * 5}]}
    with pytest.raises(ValueError):
        Stories.model_validate(too_many)


def test_story_grouping_outage_lists_articles_separately():
    def down(*_):
        raise RuntimeError("Gemini API returned HTTP 503.")
    stories, grouped = rollup(down, ARTICLES, lambda *x: None)
    assert not grouped and [s["urls"] for s in stories] == [[URL], [URL + "/2"]]


def test_attack_terms_across_the_groups_own_entries():
    from tracker.terms import attack_terms
    # SharedRAT is used by Volt Typhoon and Other Group. When the aliases cover both entries
    # (as Lazarus aliases cover Lazarus Group, APT38 and Andariel), it is still the group's own.
    found = attack_terms(attack_bundle(), ["Volt Typhoon", "Other Group"])
    assert "SharedRAT" in found and found["SharedRAT"].endswith("used only by Other Group, Volt Typhoon")
    assert found["VersaMem"].endswith("used only by Volt Typhoon")


def test_plain_links_in_an_article_that_defangs_its_indicators_are_citations():
    text = ("The actor used login-portal[.]net for staging. Read the full report at research-vendor.com/blog/x "
            "and https://other-news.org/story. Originally published at authorblog.dev.")
    assert {i.value for i in extract(text, URL)} == {"login-portal[.]net"}
    # Without any defanged indicator, plain values are still read.
    assert {i.value for i in extract("Staging ran on login-portal.net.", URL)} == {"login-portal[.]net"}


@pytest.mark.parametrize("event,stale", [
    ("On March 30, 2026, axios, the JavaScript HTTP client, was compromised.", True),
    ("On Oct. 29, 2026, attackers drained about $6.3 billion from Binance.", False),  # 9 days before the window
    ("Hacking incidents fell in 2025, while public alarm has faded.", False),  # a year alone is not a date
    ("The FBI warned on December 5, 2026 that hackers use ARTEX.", False),
    ("Lumen published the report on 2026-05-02.", True), ("Published 12 June 2026.", True)])
def test_a_main_event_dated_well_before_the_window_is_not_recent(event, stale):
    from datetime import date
    from tracker.analysis import stale_event
    assert stale_event(event, date(2026, 11, 7)) is stale


def test_infrastructure_fingerprints_are_not_file_hashes():
    cert, body, payload = "0123456789abcdef" * 4, "fedcba9876543210" * 4, "13579bdf02468ace" * 4
    filler = "The operator reused the same staging server across several weeks of activity. " * 3
    text = (f"Certificate SHA-256:\n{cert}\nBody SHA-256:\n{body}\n{filler}The dropper's SHA-256 is {payload}. "
            f"{filler}A later scan matched {cert} again.")
    hashes = {i.value for i in extract(text, URL) if i.kind == "sha256"}
    assert hashes == {payload}


LEAD = "Blockaid reported an exploit that drained a lending protocol on Sunday. " * 4
@pytest.mark.parametrize("text,passing", [
    (LEAD + "In October, thieves tied to TraderTraitor drained Binance.", True),  # once, late: context
    ("TraderTraitor drained Binance. " + LEAD, False),  # once, in the opening
    (LEAD + "TraderTraitor drained Binance. " + LEAD * 2 + "Lazarus laundered it.", False),  # named across the story
    (LEAD + "Analysts tied the theft to Lazarus Group.", True),  # "Lazarus" inside "Lazarus Group" is one mention
    (LEAD + "The FBI blamed TraderTraitor, also tracked as Lazarus Group. Prices fell.", True),  # one sentence
    (LEAD + "The FBI blamed TraderTraitor. Lazarus Group stole $1.5B before.", True),  # one passage
    (LEAD, False)])
def test_a_group_named_once_after_the_opening_is_a_passing_mention(text, passing):
    from tracker.collect import passing_mention
    assert passing_mention(text, ["TraderTraitor", "Lazarus Group", "Lazarus"]) is passing


def test_wallet_addresses_are_indicators_when_their_checksum_holds():
    text = ("The attacker moved funds to 0x742d35Cc6634C0532925a3b844Bc454e4438f44e, "
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa, bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq and "
            "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t. Typos: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb, "
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdr, 0x0000000000000000000000000000000000000000. "
            "The loader's MD5 is 1a2b3c4d5e6f7a8b9c1d2e3f4a5b6c7d.")
    found = {(i.kind, i.value) for i in extract(text, URL)}
    assert found == {("eth", "0x742d35cc6634c0532925a3b844bc454e4438f44e"),
                     ("btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
                     ("btc", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),
                     ("tron", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"),
                     ("md5", "1a2b3c4d5e6f7a8b9c1d2e3f4a5b6c7d")}
    assert all(i.raw in text for i in extract(text, URL))


@pytest.mark.parametrize("text,kept", [
    ("Data from mempool.space shows the wallet emptied, according to en.coinotag.com.", set()),
    ("Researchers at quietnews-desk.org first reported the theft.", set()),  # a plain venue, not infrastructure
    ("The implant beacons to the C2 server at update-check-cdn.net every hour.", {"update-check-cdn[.]net"}),
    ("Indicators of compromise\nupdate-check-cdn.net\nwallet-sync.org", {"update-check-cdn[.]net", "wallet-sync[.]org"}),
    ("The C2 domain was en.coinotag[.]com.", set()),  # a news site stays out even when written as an indicator
])
def test_plain_domains_count_only_when_presented_as_infrastructure(text, kept):
    assert {i.value for i in extract(text, URL) if i.kind == "domain"} == kept
