"""Discover candidate pages. Only fetched publisher text is evidence."""
import ipaddress
import logging
import os
import re
import socket
from urllib.parse import urlsplit

import requests

from .config import Config
from .http import allowed_url, suffixes

NAME = "Brave Search"
ENDPOINT = "https://api.search.brave.com/res/v1/web/search"
log = logging.getLogger(__name__)


def freshness(days: int) -> str:
    if days == 1:
        return "pd"
    if days <= 7:
        return "pw"
    return "pm" if days <= 31 else "py"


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


def blocked(host: str) -> bool:
    host = host.lower().rstrip(".")
    return (host.endswith(".wiki") or "wiki" in host.split(".")[0]
            or any(host == b or host.endswith("." + b) for b in BLOCKED_HOSTS))


MITRE_ID = re.compile(r"G\d{4}", re.I)
CODE_NAME = re.compile(r"[A-Za-z]+-?\d+")  # APT38, TA444, UNC4899, DEV-0391
CAMEL = re.compile(r"[A-Z][a-z]+[A-Z]\w*")  # BlueNoroff, TraderTraitor


def searchable(term: str) -> bool:
    """Names distinctive enough to search on their own. A bare dictionary word ("Lazarus",
    "Plutonium", "Stonefly") returns Bible pages, chemistry and video games, and a MITRE group ID
    ("G0032") returns gun listings. Those still count when they appear in a fetched article."""
    if MITRE_ID.fullmatch(term):
        return False
    return len(term.split()) > 1 or bool(CODE_NAME.fullmatch(term) or CAMEL.fullmatch(term))


def queries(cfg: Config) -> list[str]:
    terms: dict[str, str] = {}
    for term in [cfg.group_name, *cfg.aliases]:
        term = " ".join(term.split())
        if term and searchable(term):
            terms.setdefault(term.casefold(), term)
    # Quoted, so "Hidden Cobra" means the group and not snakes.
    return [f'"{t}"' for t in terms.values()]


def discover(cfg: Config) -> tuple[dict[str, str], list[str]]:
    key = os.environ.get("BRAVE_SEARCH_API_KEY", "").strip()
    if not key or not cfg.brave_max_searches:
        log.info("Brave Search skipped (%s)", "missing key" if not key else "disabled")
        return {}, []
    terms = queries(cfg)
    results: dict[str, str] = {}
    errors: list[str] = []
    cap = cfg.brave_max_searches
    # Count retries against the request budget as well.
    remaining = cap
    for term in terms[:cap]:
        for attempt in range(2):
            if not remaining:
                return results, errors
            remaining -= 1
            try:
                resp = requests.get(ENDPOINT, headers={"Accept": "application/json", "X-Subscription-Token": key},
                                    params={"q": term, "count": cfg.brave_results_per_search,
                                            "freshness": freshness(cfg.lookback_days)},
                                    timeout=15, allow_redirects=False)
                status = resp.status_code
                if status in {401, 403, 429}:
                    return results, [*errors, f"HTTP {status}"]
                if 500 <= status < 600 and attempt == 0 and remaining:
                    continue
                if status != 200:
                    errors.append(f"HTTP {status}")
                    break
                hits = resp.json().get("web", {}).get("results", [])
                if not isinstance(hits, list):
                    raise ValueError("invalid results")
                for hit in hits[:cfg.brave_results_per_search]:
                    if (isinstance(hit, dict) and isinstance(hit.get("url"), str)
                            and not blocked(urlsplit(hit["url"]).hostname or "")):
                        results.setdefault(hit["url"].split("#", 1)[0], str(hit.get("title") or ""))
            except (requests.RequestException, ValueError, AttributeError):
                errors.append("search request or response unavailable")
            break
    return results, errors
