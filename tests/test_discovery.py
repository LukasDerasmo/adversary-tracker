from unittest.mock import Mock

import pytest

from tracker import discovery
from tracker.collect import Seen, collect
from conftest import DATE, FakeReader


@pytest.mark.parametrize("days,expected", [(1,"pd"), (7,"pw"), (8,"pm"), (30,"pm"), (32,"py"), (90,"py")])
def test_freshness(days, expected):
    assert discovery.freshness(days) == expected


def test_missing_key(cfg, caplog):
    with caplog.at_level("INFO"):
        assert discovery.discover(cfg) == ({}, [])
    assert "missing key" in caplog.text


def response(status, hits=()):
    value = Mock(status_code=status)
    value.json.return_value = {"web": {"results": list(hits)}}
    return value


def setup_api(monkeypatch, replies):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "offline-marker")
    get = Mock(side_effect=replies)
    monkeypatch.setattr(discovery.requests, "get", get)
    return get


def test_order_cap_dedup_and_metadata(cfg, monkeypatch):
    cfg.brave_max_searches = 20
    cfg.aliases = [cfg.group_name.upper(), *[f"Alias {i}" for i in range(15)]]
    hit = {"url":"https://publisher.org/story#section", "title":"Report", "description":"untrusted snippet"}
    cfg.brave_max_searches = 10
    get = setup_api(monkeypatch, [response(200, [hit])] * 10)
    links, errors = discovery.discover(cfg)
    assert links == {"https://publisher.org/story":"Report"} and not errors
    assert [c.kwargs["params"]["q"] for c in get.call_args_list] == [
        f'"{t}"' for t in [cfg.group_name, *cfg.aliases[1:10]]]
    assert all(c.kwargs["timeout"] == 15 and not c.kwargs["allow_redirects"] for c in get.call_args_list)


@pytest.mark.parametrize("status", [401, 403, 429])
def test_terminal_status(cfg, monkeypatch, status):
    get = setup_api(monkeypatch, [response(status)])
    assert discovery.discover(cfg) == ({}, [f"HTTP {status}"])
    assert get.call_count == 1


def test_server_retry_counts_toward_cap(cfg, monkeypatch):
    cfg.brave_max_searches = 2
    get = setup_api(monkeypatch, [response(503), response(200)])
    assert discovery.discover(cfg) == ({}, [])
    assert get.call_count == 2


def test_fetched_publisher_text_controls_match(cfg, monkeypatch):
    domain = "publisher.org"
    first, second = (f"https://{domain}/{n}" for n in ("one", "two"))
    cfg.brave_max_searches = 1
    setup_api(monkeypatch, [response(200, [{"url": url, "title": "Volt Typhoon",
                                             "description": "Volt Typhoon"} for url in (first, second)])])
    monkeypatch.setattr(discovery, "public_host", lambda url: domain)
    template = ('<meta property="article:published_time" content="2026-12-05T10:00:00+00:00">'
                "<main><h1>Independent report</h1><p>{} published an extended review of malware and "
                "espionage activity across several networks.</p></main>")
    reader = FakeReader({first: template.format("Researchers").encode(),
                         second: template.format("Volt Typhoon").encode()})
    articles, rows = collect(cfg, reader, Seen(), DATE)
    assert [a.url for a in articles] == [second]
    assert articles[0].source == "Brave Search"
    assert (rows[-1].listed, rows[-1].collected, rows[-1].matched) == (2, 2, 1)


@pytest.mark.parametrize("term,expected", [
    ("Lazarus Group", True), ("Hidden Cobra", True), ("APT38", True), ("TA444", True), ("UNC4899", True),
    ("DEV-0391", True), ("BlueNoroff", True), ("TraderTraitor", True),
    ("Lazarus", False), ("Plutonium", False), ("Copernicium", False), ("Stonefly", False), ("G0032", False)])
def test_searchable(term, expected):
    assert discovery.searchable(term) is expected


def test_queries_are_quoted_and_skip_ambiguous_names(cfg):
    cfg.group_name, cfg.aliases = "Lazarus Group", ["Lazarus", "Hidden Cobra", "G0032", "APT38", "lazarus group"]
    assert discovery.queries(cfg) == ['"Lazarus Group"', '"Hidden Cobra"', '"APT38"']


@pytest.mark.parametrize("host,expected", [
    ("en.wikipedia.org", True), ("www.youtube.com", True), ("cronoslazaruswiki.wiki", True),
    ("stardewvalleywiki.com", True), ("store.steampowered.com", True),
    ("unit42.paloaltonetworks.com", False), ("thehackernews.com", False), ("securelist.com", False)])
def test_blocked_hosts(host, expected):
    assert discovery.blocked(host) is expected


def search_page(body, dated=True):
    meta = '<meta property="article:published_time" content="2026-12-05T10:00:00+00:00">' if dated else ""
    return f"{meta}<main><h1>Story</h1><p>{body}</p></main>".encode()


@pytest.mark.parametrize("html", [
    # Reference page with no publication date (encyclopedia, actor profile).
    search_page("Volt Typhoon is a state-sponsored hacking group known for espionage and malware.", dated=False),
    # Dated, names the group, but isn't threat reporting.
    search_page("Volt Typhoon is the new expansion for a racing game, out this week on consoles."),
])
def test_search_hits_need_date_and_threat_context(cfg, monkeypatch, html):
    url = "https://publisher.org/story"
    cfg.brave_max_searches = 1
    setup_api(monkeypatch, [response(200, [{"url": url, "title": "x"}])])
    monkeypatch.setattr(discovery, "public_host", lambda u: "publisher.org")
    articles, _ = collect(cfg, FakeReader({url: html}), Seen(), DATE)
    assert articles == []


def test_blocked_hits_are_never_fetched(cfg, monkeypatch):
    cfg.brave_max_searches = 1
    setup_api(monkeypatch, [response(200, [{"url": "https://en.wikipedia.org/wiki/Lazarus_Group"}])])
    reader = FakeReader({})
    assert collect(cfg, reader, Seen(), DATE)[0] == []
    assert not any("wikipedia" in u for u in reader.visited)
