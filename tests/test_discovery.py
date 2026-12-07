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
    get = setup_api(monkeypatch, [response(200, [hit])] * 10)
    links, errors = discovery.discover(cfg)
    assert links == {"https://publisher.org/story":"Report"} and not errors
    assert [c.kwargs["params"]["q"] for c in get.call_args_list] == [cfg.group_name, *cfg.aliases[1:10]]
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
    template = "<main><h1>Independent report</h1><p>{} published an extended review of changes to infrastructure across several networks.</p></main>"
    reader = FakeReader({first: template.format("Researchers").encode(),
                         second: template.format("Volt Typhoon").encode()})
    articles, rows = collect(cfg, reader, Seen(), DATE)
    assert [a.url for a in articles] == [second]
    assert articles[0].source == "Brave Search"
    assert (rows[-1].listed, rows[-1].collected, rows[-1].matched) == (2, 2, 1)
