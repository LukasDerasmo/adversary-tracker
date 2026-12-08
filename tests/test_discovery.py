from datetime import UTC, datetime, timedelta
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest

from tracker import discovery
from tracker.collect import Seen, collect
from conftest import DATE, FakeReader


def test_freshness_is_the_exact_window():
    assert discovery.freshness(DATE - timedelta(days=30), DATE) == "2026-11-06to2026-12-06"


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
    cfg.brave_max_searches = 10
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
    ("stardewvalleywiki.com", True), ("store.steampowered.com", True), ("zerohour.day", True),
    ("news.google.com", True),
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
        urls["news"]: page("Andariel and Jade Sleet targeted defense contractors with malware and phishing." + filler),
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


def test_search_hits_may_redirect_between_bare_and_www_hosts(cfg, monkeypatch):
    # Run 47927371581 lost 20 hits: koreatimes.co.kr's robots.txt redirects to www.koreatimes.co.kr.
    url = "https://publisher.org/story"
    cfg.brave_max_searches = 1
    setup_api(monkeypatch, [response(200, [{"url": url}])])
    monkeypatch.setattr(discovery, "public_host", lambda u: urlsplit(u).hostname)
    seen_hosts = []
    reader = FakeReader({url: page("Andariel and Jade Sleet targeted defense contractors with malware and phishing.")})
    original = reader.get
    def get(u, hosts):
        if u == url:
            seen_hosts.append(set(hosts))
        return original(u, hosts)
    reader.get = get
    collect(cfg, reader, Seen(), DATE)
    assert seen_hosts == [{"publisher.org", "www.publisher.org"}]


def test_spare_requests_go_to_learned_terms_then_next_pages(cfg, monkeypatch):
    cfg.group_name, cfg.aliases = "Volt Typhoon", ["DEV-0391"]
    cfg.brave_max_searches, cfg.brave_results_per_search = 5, 2
    full = response(200, [{"url": "https://publisher.org/a"}, {"url": "https://publisher.org/b"}])
    get = setup_api(monkeypatch, [full, response(200, []), response(200, []), full, full])
    discovery.discover(cfg, DATE, ["VersaMem"])
    asked = [(c.kwargs["params"]["q"], c.kwargs["params"]["offset"]) for c in get.call_args_list]
    assert asked == [('"Volt Typhoon"', 0), ('"DEV-0391"', 0), ('"VersaMem"', 0), ('"Volt Typhoon"', 1), ('"Volt Typhoon"', 2)]


def test_hits_are_interleaved_across_names():
    ranked = [[("a1", None), ("a2", None), ("a3", None)], [("b1", None), ("a2", None)], []]
    assert list(discovery.interleave(ranked)) == ["a1", "b1", "a2", "a3"]


def test_search_hits_are_not_read_past_the_article_limit(cfg, monkeypatch):
    urls = [f"https://publisher.org/{n}" for n in range(3)]
    cfg.brave_max_searches, cfg.max_articles_per_run = 1, 1
    cfg.sources = []
    setup_api(monkeypatch, [response(200, [{"url": u} for u in urls])])
    monkeypatch.setattr(discovery, "public_host", lambda u: "publisher.org")
    text = "Andariel and Jade Sleet targeted defense contractors with malware and phishing."
    reader = FakeReader({u: page(text + f" Case {n}.") for n, u in enumerate(urls)})
    cfg.aliases = ["Andariel", "Jade Sleet"]
    articles, rows = collect(cfg, reader, Seen(), DATE)
    assert len(articles) == 1 and reader.visited == urls[:1] and rows[-1].unread == 2


def test_search_hit_on_a_page_builder_site_without_article_or_main(cfg, monkeypatch):
    # Arctic Wolf's BlueNoroff post (2026-11-12) is in Elementor <div>s; it failed as "could not
    # identify article text" in every eval run until search hits fell back to the densest block.
    url = "https://publisher.org/story"
    cfg.brave_max_searches = 1
    setup_api(monkeypatch, [response(200, [{"url": url}])])
    monkeypatch.setattr(discovery, "public_host", lambda u: "publisher.org")
    para = "<p>BlueNoroff and Sapphire Sleet changed their fake meeting lures to target venture capital staff with malware in a North Korean intrusion campaign.</p>"
    html = ('<html><head><title>Still in the meeting</title><meta property="article:published_time" content="2026-12-05T08:00:00+00:00"></head><body>'
            '<div class="nav"><p>Home</p></div><div class="elementor-widget-container">' + para * 6 + "</div></body></html>")
    cfg.aliases = ["BlueNoroff", "Sapphire Sleet"]
    (article,), _ = collect(cfg, FakeReader({url: html.encode()}), Seen(), DATE)
    assert "fake meeting lures" in article.body and "Home" not in article.body


def test_requests_the_news_index_leaves_unused_search_the_web_index(cfg, monkeypatch):
    cfg.group_name, cfg.aliases = "Volt Typhoon", ["Silent Train"]
    cfg.brave_max_searches, cfg.brave_results_per_search = 4, 20
    web = Mock(status_code=200)
    web.json.return_value = {"type": "search", "web": {"results": [{"url": "https://thinktank.org/report"}]}}
    get = setup_api(monkeypatch, [response(200, [{"url": "https://publisher.org/a"}]), response(200, []), web, web])
    found, errors = discovery.discover(cfg, DATE)
    asked = [(c.args[0].rsplit("/", 2)[-2], c.kwargs["params"]["q"]) for c in get.call_args_list]
    assert asked == [("news", '"Volt Typhoon"'), ("news", '"Silent Train"'),
                     ("web", '"Volt Typhoon"'), ("web", '"Silent Train"')]
    assert list(found) == ["https://publisher.org/a", "https://thinktank.org/report"] and not errors


def test_search_hits_from_research_are_read_before_syndicated_copies(cfg, monkeypatch):
    # Draft 2026-12-08: biggo.com and coin-turk copies of the Binance story used article slots.
    copy, research = "https://finance.biggo.com/news/1", "https://filigran.io/blog/binance-heist"
    cfg.brave_max_searches, cfg.max_articles_per_run = 1, 1
    cfg.sources = []
    setup_api(monkeypatch, [response(200, [{"url": copy}, {"url": research}])])
    monkeypatch.setattr(discovery, "public_host", lambda u: urlsplit(u).hostname)
    text = "Andariel and Jade Sleet targeted defense contractors with malware and phishing."
    reader = FakeReader({copy: page(text + " Copy."), research: page(text + " Research.")})
    cfg.aliases = ["Andariel", "Jade Sleet"]
    (article,), rows = collect(cfg, reader, Seen(), DATE)
    assert "Research." in article.body and rows[-1].unread == 1


@pytest.mark.parametrize("url,tier", [
    ("https://www.justice.gov/opa/pr/x", discovery.OFFICIAL), ("https://www.ic3.gov/PSA/x", discovery.OFFICIAL),
    ("https://filigran.io/blog/x", discovery.RESEARCH), ("https://unit42.paloaltonetworks.com/x", discovery.RESEARCH),
    ("https://cyberscoop.com/x", discovery.PRESS), ("https://somecryptoblog.net/x", discovery.OTHER),
    ("https://finance.biggo.com/news/x", discovery.SYNDICATION), ("https://en.coin-turk.com/x", discovery.SYNDICATION)])
def test_source_tiers(url, tier):
    assert discovery.source_tier(url) == tier


def test_opinion_pages_are_recognized_by_their_path():
    assert discovery.opinion("https://www.koreatimes.co.kr/opinion/20261207/kim-jong-un")
    assert not discovery.opinion("https://www.koreatimes.co.kr/business/20261207/opinion-polls")
