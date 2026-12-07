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
CONTEXT = "hackers"
log = logging.getLogger(__name__)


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


def queries(group: str, aliases: list[str], cap: int) -> list[str]:
    """Group name first, then aliases in config order. A term already inside an earlier one
    ("Lazarus" in "Lazarus Group") adds nothing. A lone word ("Andariel", "Plutonium") also names
    games, shows and chemistry, so it gets a cyber context word."""
    chosen: list[str] = []
    for term in [group, *aliases]:
        term = " ".join(term.split())
        folded = term.casefold()
        if not term or any(re.search(r"(?<!\w)" + re.escape(folded) + r"(?!\w)", c.casefold()) for c in chosen):
            continue
        chosen.append(term)
    return [f'"{t}" {CONTEXT}' if re.fullmatch(r"[^\W\d_]+", t) else f'"{t}"' for t in chosen[:cap]]


def published(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        stamp = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC)).astimezone(UTC)


def discover(cfg: Config, now: datetime | None = None) -> tuple[dict[str, datetime | None], list[str]]:
    """Returns {article URL: publication time from Brave, if given} and request errors."""
    key = os.environ.get("BRAVE_SEARCH_API_KEY", "").strip()
    if not key or not cfg.brave_max_searches:
        log.info("Brave Search skipped (%s)", "missing key" if not key else "disabled")
        return {}, []
    now = now or datetime.now(UTC)
    window = freshness(now - timedelta(days=cfg.lookback_days), now)
    results: dict[str, datetime | None] = {}
    errors: list[str] = []
    cap = min(10, cfg.brave_max_searches)
    # Count retries against the request budget as well.
    remaining = cap
    for query in queries(cfg.group_name, cfg.aliases, cap):
        for attempt in range(2):
            if not remaining:
                return results, errors
            remaining -= 1
            try:
                resp = requests.get(ENDPOINT, headers={"Accept": "application/json", "X-Subscription-Token": key},
                                    params={"q": query, "count": cfg.brave_results_per_search,
                                            "freshness": window, "spellcheck": "false"},
                                    timeout=15, allow_redirects=False)
                status = resp.status_code
                if status in {401, 403, 429}:
                    return results, [*errors, f"HTTP {status}"]
                if 500 <= status < 600 and attempt == 0 and remaining:
                    continue
                if status != 200:
                    errors.append(f"HTTP {status}")
                    break
                hits = resp.json().get("results", [])
                if not isinstance(hits, list):
                    raise ValueError("invalid results")
                for hit in hits[:cfg.brave_results_per_search]:
                    if isinstance(hit, dict) and isinstance(hit.get("url"), str):
                        results.setdefault(hit["url"].split("#", 1)[0], published(hit.get("page_age")))
            except (requests.RequestException, ValueError, AttributeError):
                errors.append("search request or response unavailable")
            break
    return results, errors
