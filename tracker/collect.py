import calendar
import hashlib
import logging
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import feedparser
from bs4 import BeautifulSoup
from soupsieve import SelectorSyntaxError

from .config import Config, Source
from .http import FetchError, Reader, allowed_url

log = logging.getLogger(__name__)


def normalized(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def title_key(title: str) -> str:
    return " ".join(re.findall(r"\w+", normalized(title)))


def url_key(url: str) -> str:
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
             if not k.lower().startswith("utm_") and k.lower() not in {"fbclid", "gclid"}]
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", urlencode(query), ""))


def match_aliases(text: str, names: list[str]) -> list[str]:
    haystack = normalized(text)
    return [name for name in dict.fromkeys(names) if name.strip() and re.search(
        r"(?<!\w)" + re.escape(normalized(name)) + r"(?!\w)", haystack)]


@dataclass
class Entry:
    url: str
    title: str = ""
    published: datetime | None = None
    feed_text: str = ""


@dataclass
class Article:
    source: str
    url: str
    title: str
    body: str
    published: str | None
    aliases: list[str]
    entry_url: str = ""
    text_origin: str = "article page"

    @property
    def digest(self) -> str:
        return hashlib.sha256(normalized(self.body).encode()).hexdigest()


@dataclass
class Seen:
    urls: set[str] = field(default_factory=set)
    titles: set[str] = field(default_factory=set)
    hashes: set[str] = field(default_factory=set)

    def duplicate(self, article: Article) -> bool:
        return (article.url in self.urls or title_key(article.title) in self.titles
                or article.digest in self.hashes)

    def add(self, article: Article) -> None:
        self.urls.update((article.url, article.entry_url))
        self.titles.add(title_key(article.title))
        self.hashes.add(article.digest)


@dataclass
class Coverage:
    source: str
    listed: int = 0
    collected: int = 0
    old: int = 0
    duplicates: int = 0
    matched: int = 0
    deferred: int = 0
    feed_copies: int = 0
    errors: list[str] = field(default_factory=list)


def entries(source: Source, reader: Reader) -> list[Entry]:
    if source.kind == "article":
        return [Entry(source.url)]
    page = reader.get(source.url, source.hosts)
    if source.kind == "page":
        soup = BeautifulSoup(page.body, "html.parser")
        links = [Entry(urljoin(page.url, str(a["href"])), a.get_text(" ", strip=True))
                 for a in soup.select(source.link_selector) if a.get("href")]
        if not links:
            raise FetchError("listing has no matching article links")
        return links
    feed = feedparser.parse(page.body)
    if not feed.version or (feed.bozo and not feed.entries):
        raise FetchError("response is not a readable RSS/Atom feed")
    result = []
    for item in feed.entries:
        stamp = item.get("published_parsed") or item.get("updated_parsed")
        try:
            published = datetime.fromtimestamp(calendar.timegm(stamp), UTC) if stamp else None
        except (ValueError, TypeError, OverflowError, OSError):
            published = None
        if item.get("link"):
            feed_text = ""
            for part in item.get("content", []):
                markup = part.get("value", "")
                if part.get("type") in {"text/html", "text/plain", "application/xhtml+xml"} and markup != item.get("summary"):
                    embedded = BeautifulSoup(markup, "html.parser")
                    for node in embedded.select("script, style, nav, footer"):
                        node.decompose()
                    candidate = block_text(embedded)
                    if len(candidate) >= 200 and not candidate.endswith(("…", "...", "[…]")):
                        feed_text = candidate
                        break
            result.append(Entry(urljoin(page.url, item.link), item.get("title", ""), published, feed_text))
    return result


def block_text(node) -> str:
    # Paragraph boundaries distinguish complete sentences from title and byline text.
    for block in node.select("p, h1, h2, h3, h4, h5, h6, li, tr, td, th, dt, dd, pre, blockquote, "
                             "figcaption, section, article, div, br"):
        block.insert_before("\n")
        block.insert_after("\n")
    # Join with "" so inline links keep the page's own spacing ("Lazarus Group, tracked by"
    # rather than "Lazarus Group , tracked by"); model quotes are checked against this text.
    return "\n".join(" ".join(line.split()) for line in node.get_text("").splitlines() if line.strip())


def read_article(source: Source, item: Entry, reader: Reader, names: list[str]) -> Article:
    page = reader.get(item.url, source.hosts)
    soup = BeautifulSoup(page.body, "html.parser")
    title_node = soup.find("h1") or soup.title
    title = title_node.get_text(" ", strip=True) if title_node else item.title
    stamp = item.published
    if stamp is None:
        node = soup.select_one('meta[property="article:published_time"], meta[itemprop="datePublished"], time[datetime]')
        if node:
            try:
                stamp = datetime.fromisoformat(str(node.get("content") or node.get("datetime")))
                stamp = (stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC)).astimezone(UTC)
            except ValueError:
                pass
    container = soup.select_one(source.body_selector)
    if not container:
        raise FetchError("could not identify article text")
    for node in container.select("script, style, nav, aside, header nav, footer, form, noscript, [hidden], .related-posts"):
        node.decompose()
    body = block_text(container)
    if not title or len(body) < 60:
        raise FetchError("article title or full text unavailable")
    url = url_key(page.url)
    return Article(source.name, url, title, body, stamp.isoformat() if stamp else None,
                   match_aliases(title + "\n" + body, names), url_key(item.url))


def collect(cfg: Config, reader: Reader, seen: Seen, now: datetime) -> tuple[list[Article], list[Coverage]]:
    start = now - timedelta(days=cfg.lookback_days)
    kept: list[Article] = []
    coverage: list[Coverage] = []
    visited: set[str] = set()
    for source in cfg.sources:
        row = Coverage(source.name)
        coverage.append(row)
        try:
            items = entries(source, reader)
            row.listed = len(items)
            for item in items:
                try:
                    if not allowed_url(item.url, source.hosts):
                        raise FetchError("link outside configured publisher hosts")
                    key = url_key(item.url)
                    if key in seen.urls or key in visited:
                        row.duplicates += 1
                        continue
                    if item.published and not start <= item.published <= now:
                        row.old += 1
                        continue
                    names = [cfg.group_name, *cfg.aliases]
                    try:
                        article = read_article(source, item, reader, names)
                    except FetchError as exc:
                        if not item.feed_text or not item.title:
                            raise
                        row.feed_copies += 1
                        log.info("%s | used publisher's embedded feed text | %s | %s", source.name, exc, key)
                        article = Article(source.name, key, item.title, item.feed_text,
                                          item.published.isoformat() if item.published else None,
                                          match_aliases(item.title + "\n" + item.feed_text, names),
                                          key, "publisher feed")
                    visited.add(key)
                    if article.published and not start <= datetime.fromisoformat(article.published) <= now:
                        row.old += 1
                        continue
                    row.collected += 1
                    if not article.aliases:
                        continue
                    if seen.duplicate(article):
                        row.duplicates += 1
                        continue
                    seen.add(article)
                    row.matched += 1
                    if len(kept) >= cfg.max_articles_per_run:
                        row.deferred += 1
                        continue
                    kept.append(article)
                    log.info("MATCH %s | %s | %s", source.name, ", ".join(article.aliases), article.url)
                except (FetchError, ValueError, SelectorSyntaxError) as exc:
                    row.errors.append(f"{item.url} — {exc}")
        except (FetchError, ValueError, TypeError, SelectorSyntaxError) as exc:
            row.errors.append(str(exc))
        log.info("%s | %s | listed=%d read=%d outside-window=%d duplicates=%d matched=%d over-limit=%d",
                 source.name, "partial/failed" if row.errors else "OK",
                 row.listed, row.collected, row.old, row.duplicates, row.matched, row.deferred)
        for error in row.errors:
            log.warning("%s | %s", source.name, error)
    return kept, coverage
