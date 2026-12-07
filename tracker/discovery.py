"""Discover candidate news articles. Only fetched publisher text is evidence."""
import ipaddress
import logging
import os
import re
import socket
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import requests

from .config import Config
from .http import allowed_url, suffixes

NAME = "Brave Search"
# The news index returns dated articles; the web index returned undated reference pages
# (Wikipedia, wikis, actor profiles) that every alias matches.
ENDPOINT = "https://api.search.brave.com/res/v1/news/search"
# Requests the news index leaves unused go to the web index, which also holds think-tank, government
# and policy pages (a Volt Typhoon month: 19 news hits for 10 names, none of the 4 gold stories).
WEB_ENDPOINT = "https://api.search.brave.com/res/v1/web/search"
log = logging.getLogger(__name__)
# Requests the most recent discover() call sent, retries included (reported per run).
last_requests = 0


def freshness(start: datetime, now: datetime) -> str:
    return f"{start:%Y-%m-%d}to{now:%Y-%m-%d}"


def public_host(url: str) -> str:
    host = urlsplit(url).hostname or ""
    if not allowed_url(url, {host}) or not suffixes(host).suffix:
        raise ValueError("not a public publisher URL")
    addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
        raise ValueError("non-public publisher address")
    return host


# Hosts whose pages are never threat reporting: encyclopedias, video, social, stores, games.
# Search hits on them were all noise (Lazarus of Bethany, Cronos: Lazarus, Star Wars, Glock G34).
BLOCKED_HOSTS = {"wikipedia.org", "wikimedia.org", "youtube.com", "youtu.be", "x.com", "twitter.com",
                 "reddit.com", "facebook.com", "instagram.com", "tiktok.com", "linkedin.com",
                 "steampowered.com", "epicgames.com", "imdb.com", "fandom.com", "britannica.com",
                 "boardgamegeek.com", "opencritic.com", "amazon.com", "ebay.com", "pinterest.com"}
# Headline aggregators: their item pages restate another outlet's article (often as an AI summary)
# with no reporting of their own; the original is the source worth reading.
AGGREGATOR_HOSTS = {"zerohour.day", "news.google.com", "flipboard.com", "ground.news", "newsnow.co.uk",
                    "techmeme.com", "allsides.com", "feedly.com", "inoreader.com", "newsbreak.com",
                    "headtopics.com", "threadlinqs.com"}


def blocked(host: str) -> bool:
    host = host.lower().rstrip(".")
    return (host.endswith(".wiki") or "wiki" in host.split(".")[0]
            or any(host == b or host.endswith("." + b) for b in BLOCKED_HOSTS | AGGREGATOR_HOSTS))


MITRE_ID = re.compile(r"G\d{4}", re.I)
CODE_NAME = re.compile(r"[A-Za-z]+-?\d+")  # APT38, TA444, UNC4899, DEV-0391
CAMEL = re.compile(r"[A-Z][a-z]+[A-Z]\w*")  # BlueNoroff, TraderTraitor


def sibling_hosts(host: str) -> list[str]:
    """The bare and www. forms of a search hit's host. Publishers redirect between them, robots.txt
    included, and a redirect to a host the reader wasn't given counts as leaving the site."""
    bare = host.removeprefix("www.")
    found = []
    for name in sorted({bare, "www." + bare} - {host}):
        try:
            found.append(public_host(f"https://{name}/"))
        except (ValueError, OSError):
            pass
    return found


def searchable(term: str) -> bool:
    """Names distinctive enough to search on their own. A bare dictionary word ("Lazarus",
    "Plutonium", "Stonefly") returns Bible pages, chemistry and video games, and a MITRE group ID
    ("G0032") returns gun listings. Those still count when they appear in a fetched article."""
    if MITRE_ID.fullmatch(term):
        return False
    return len(term.split()) > 1 or bool(CODE_NAME.fullmatch(term) or CAMEL.fullmatch(term))


def queries(cfg: Config, extra: list[str] = ()) -> list[str]:
    """The group's distinctive names first, then learned terms (its own malware and campaigns)."""
    terms: dict[str, str] = {}
    for term in [cfg.group_name, *cfg.aliases, *extra]:
        term = " ".join(term.split())
        if term and searchable(term):
            terms.setdefault(term.casefold(), term)
    # Quoted, so "Hidden Cobra" means the group and not snakes.
    return [f'"{t}"' for t in terms.values()]


def published(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        stamp = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC)).astimezone(UTC)


def discover(cfg: Config, now: datetime | None = None,
             extra: list[str] = ()) -> tuple[dict[str, datetime | None], list[str]]:
    """Returns {article URL: publication time from Brave, if given} and request errors.

    One news request per name, in order; requests left in the budget fetch the next page for names
    whose first page was full (busy names like "Lazarus Group" over a 30-day window), then search
    the web index for each name, same window."""
    key = os.environ.get("BRAVE_SEARCH_API_KEY", "").strip()
    global last_requests
    last_requests = 0
    if not key or not cfg.brave_max_searches:
        log.info("Brave Search skipped (%s)", "missing key" if not key else "disabled")
        return {}, []
    now = now or datetime.now(UTC)
    window = freshness(now - timedelta(days=cfg.lookback_days), now)
    # Hits per request, in rank order; interleaved at the end so a limited reading budget
    # takes every name's best results before any name's tail.
    ranked: list[list[tuple[str, datetime | None]]] = []
    errors: list[str] = []
    cap = cfg.brave_max_searches
    # Count retries against the request budget as well.
    remaining = cap
    names = queries(cfg, extra)
    plan = [(term, 0, ENDPOINT) for term in names[:cap]]
    full: list[tuple[str, int, str]] = []
    web = [(term, 0, WEB_ENDPOINT) for term in names]
    while plan:
        term, page, endpoint = plan.pop(0)
        for attempt in range(2):
            if not remaining:
                return interleave(ranked), errors
            remaining -= 1
            last_requests += 1
            try:
                resp = requests.get(endpoint, headers={"Accept": "application/json", "X-Subscription-Token": key},
                                    params={"q": term, "count": cfg.brave_results_per_search, "offset": page,
                                            "freshness": window, "spellcheck": "false"},
                                    timeout=15, allow_redirects=False)
                status = resp.status_code
                if status in {401, 403, 429}:
                    return interleave(ranked), [*errors, f"HTTP {status}"]
                if 500 <= status < 600 and attempt == 0 and remaining:
                    continue
                if status != 200:
                    errors.append(f"HTTP {status}")
                    break
                body = resp.json()
                hits = (body.get("web") or {}).get("results", []) if endpoint == WEB_ENDPOINT else body.get("results", [])
                if not isinstance(hits, list):
                    raise ValueError("invalid results")
                if endpoint == ENDPOINT and len(hits) >= cfg.brave_results_per_search and page < 4:
                    full.append((term, page + 1, endpoint))
                ranked.append([(hit["url"].split("#", 1)[0], published(hit.get("page_age")))
                               for hit in hits[:cfg.brave_results_per_search]
                               if isinstance(hit, dict) and isinstance(hit.get("url"), str)
                               and not blocked(urlsplit(hit["url"]).hostname or "")])
            except (requests.RequestException, ValueError, AttributeError):
                errors.append("search request or response unavailable")
            break
        if not plan and full and remaining:
            plan, full = full, []
        elif not plan and web and remaining:
            plan, web = web, []
    return interleave(ranked), errors


def interleave(ranked: list[list[tuple[str, datetime | None]]]) -> dict[str, datetime | None]:
    """First hit of every request, then every second hit, and so on; first sighting wins."""
    results: dict[str, datetime | None] = {}
    for position in range(max((len(r) for r in ranked), default=0)):
        for hits in ranked:
            if position < len(hits):
                results.setdefault(*hits[position])
    return results
