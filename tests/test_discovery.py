from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest

from tracker import discovery
from tracker.collect import Seen, collect
from conftest import DATE, FakeReader


def test_freshness_is_the_exact_window():
    assert discovery.freshness(DATE - timedelta(days=30), DATE) == "2026-11-06to2026-12-06"


def test_queries_skip_covered_terms_and_qualify_lone_words():
    aliases = ["Lazarus", "TraderTraitor", "Jade Sleet", "APT38", "lazarus group", "Andariel"]
    assert discovery.queries("Lazarus Group", aliases, 10) == [
        '"Lazarus Group"', '"TraderTraitor" hackers', '"Jade Sleet"', '"APT38"', '"Andariel" hackers']
    assert len(discovery.queries("Group", [f"Alias {i}" for i in range(15)], 10)) == 10


def test_missing_key(cfg, caplog):
    with caplog.at_level("INFO"):
        assert discovery.discover(cfg) == ({}, [])
    assert "missing key" in caplog.text


def response(status, hits=()):
    value = Mock(status_code=status)
    value.json.return_value = {"type": "news", "results": list(hits)}
    return value


def setup_api(monkeypatch, replies):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "offline-marker")
    get = Mock(side_effect=replies)
    monkeypatch.setattr(discovery.requests, "get", get)
    return get


def test_order_cap_dedup_and_metadata(cfg, monkeypatch):
    cfg.brave_max_searches = 20
    cfg.aliases = [cfg.group_name.upper(), *[f"Alias {i}" for i in range(15)]]
    hit = {"url":"https://publisher.org/story#section", "title":"Report", "page_age": "2026-12-05T08:00:00"}
    get = setup_api(monkeypatch, [response(200, [hit])] * 10)
    links, errors = discovery.discover(cfg, DATE)
    assert links == {"https://publisher.org/story": datetime(2026, 12, 5, 8, tzinfo=UTC)} and not errors
    assert [c.kwargs["params"]["q"] for c in get.call_args_list] == [
        f'"{cfg.group_name}"', *(f'"{a}"' for a in cfg.aliases[1:10])]
    assert all(c.args[0].endswith("/news/search") for c in get.call_args_list)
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
    setup_api(monkeypatch, [response(200, [{"url": url, "title": "Volt Typhoon", "description": "Volt Typhoon",
                                             "page_age": "2026-12-05T08:00:00"} for url in (first, second)])])
    monkeypatch.setattr(discovery, "public_host", lambda url: domain)
    template = "<main><h1>Independent report</h1><p>{} published an extended review of changes to infrastructure across several networks.</p></main>"
    reader = FakeReader({first: template.format("Researchers").encode(),
                         second: template.format("Volt Typhoon").encode()})
    articles, rows = collect(cfg, reader, Seen(), DATE)
    assert [a.url for a in articles] == [second]
    assert articles[0].source == "Brave Search"
    assert (rows[-1].listed, rows[-1].collected, rows[-1].matched) == (2, 2, 1)


def page(text: str, date: str = '<meta property="article:published_time" content="2026-12-05T08:00:00+00:00">') -> bytes:
    return f"<html><head>{date}</head><body><main><h1>Report</h1><p>{text}</p></main></body></html>".encode()


def test_search_hits_need_a_date_and_more_than_one_ambiguous_alias(cfg, monkeypatch):
    # Seen in run 25: Wikipedia and wikis (undated), a game DLC that only says "Lazarus",
    # and the Jedi page that only says "Guardians of Peace".
    urls = {name: f"https://publisher.org/{name}" for name in ("wiki", "game", "jedi", "news", "profile")}
    cfg.group_name = "Lazarus Group"
    cfg.aliases = ["Lazarus", "Guardians of Peace", "Andariel", "Jade Sleet"]
    cfg.brave_max_searches = 1
    setup_api(monkeypatch, [response(200, [{"url": u} for u in urls.values()])])
    monkeypatch.setattr(discovery, "public_host", lambda url: "publisher.org")
    filler = " Reviewers compared the details with earlier public reporting on the same campaign."
    reader = FakeReader({
        urls["wiki"]: page("The Lazarus Group is a cybercrime group." + filler, date=""),
        urls["game"]: page("Cronos: Lazarus expands the story of the Warden." + filler),
        urls["jedi"]: page("The Jedi were guardians of peace in the galaxy." + filler),
        urls["news"]: page("Andariel and Jade Sleet targeted defense contractors." + filler),
        urls["profile"]: page("Lazarus abused a driver." + filler, date=""),
    })
    articles, rows = collect(cfg, reader, Seen(), DATE)
    assert [a.url for a in articles] == [urls["news"]]
    assert (rows[-1].undated, rows[-1].weak, rows[-1].collected) == (2, 2, 3)


def test_feeds_still_accept_a_single_alias(cfg):
    from tracker.config import Source
    from conftest import URL
    cfg.group_name, cfg.aliases = "Lazarus Group", ["Lazarus"]
    cfg.sources = [Source(name="Publisher", url=URL, kind="article")]
    (article,), _ = collect(cfg, FakeReader({URL: page("The technique was first employed by the Lazarus APT group.")}),
                            Seen(), DATE)
    assert article.aliases == ["Lazarus"]
