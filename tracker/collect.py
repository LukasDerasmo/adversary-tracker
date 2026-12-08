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

from . import discovery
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


# A page found by web search counts only if it reads as threat reporting. Two different terms,
# so one passing "hack" in a game review isn't enough.
CONTEXT = re.compile(r"(?i)\b(malware|threat actors?|APT\d*|hack(?:er|ers|ing|ed)|cyber\w*|ransomware|phishing|"
                     r"exploit\w*|vulnerabilit\w+|backdoor|espionage|intrusions?|state-sponsored|North Korea\w*|"
                     r"DPRK|China-nexus|Russia-nexus|Iran-nexus|indicators of compromise|IOCs?|C2|command[- ]and[- ]control)\b")


def threat_context(text: str) -> bool:
    return len({m.casefold() for m in CONTEXT.findall(text)}) >= 2


def match_aliases(text: str, names: list[str]) -> list[str]:
    haystack = normalized(text)
    return [name for name in dict.fromkeys(names) if name.strip() and re.search(
        r"(?<!\w)" + re.escape(normalized(name)) + r"(?!\w)", haystack)]


def passing_mention(text: str, names: list[str], lead: float = 1 / 3, passage: int = 400) -> bool:
    """True when every mention of the group sits in one short passage after the opening third of the
    page: context in a story about something else. Run 47952380594 kept an MSTFinance exploit report
    that recalled the Binance theft in one line and an FBI ARTEX alert that repeated Microsoft's list
    of actors; run 47979025944 kept a ShinyHunters story whose two attribution sentences sat together."""
    haystack = normalized(text)
    starts = sorted(m.start() for name in dict.fromkeys(names) if name.strip() for m in re.finditer(
        r"(?<!\w)" + re.escape(normalized(name)) + r"(?!\w)", haystack))
    return bool(starts) and starts[0] > len(haystack) * lead and starts[-1] - starts[0] <= passage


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
    learned: list[str] = field(default_factory=list)  # learned terms matched when no alias was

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
    undated: int = 0
    requests: int = 0
    weak: int = 0
    unread: int = 0  # search hits not read because the article limit was full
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
                    strip_boilerplate(embedded)
                    candidate = block_text(embedded)
                    if len(candidate) >= 200 and not candidate.endswith(("…", "...", "[…]")):
                        feed_text = candidate
                        break
            result.append(Entry(urljoin(page.url, item.link), item.get("title", ""), published, feed_text))
    return result


BOILERPLATE_TAGS = ("script, style, nav, aside, header nav, footer, form, noscript, [hidden], "
                    "[role=navigation], [role=complementary], [aria-hidden=true]")
# Words in class/id names that mark page furniture: related-post lists, previous/next links,
# tables of contents, share bars. Their link text names other reports (and other groups), so
# leaving them in made unrelated articles match. Compared as whole words of the name.
BOILERPLATE_WORDS = {"related", "nav", "navigation", "toc", "breadcrumb", "breadcrumbs", "pagination",
                     "share", "sharing", "social", "newsletter", "subscribe", "comments", "recommended"}
# WordPress query loops ("wp-block-query", "wp-block-post-template") are grids of other posts;
# Microsoft's teaser cards there named Onyx Sleet on unrelated articles.
BOILERPLATE_PAIRS = [{"post", "nav"}, {"table", "contents"}, {"read", "more"}, {"more", "stories"},
                     {"block", "query"}, {"post", "template"}]


def boilerplate(tag) -> bool:
    if tag.name in {"article", "main", "body"}:
        return False
    # Blogs label posts with taxonomy classes ("tag-threat-source-newsletter", "category-social").
    # Those describe the topic, not page furniture.
    names = [n for n in [*(tag.get("class") or []), tag.get("id") or ""]
             if not re.match(r"(?:tag|category|topic|series|format|type|post-type)[-_]", str(n).lower())]
    words = {w for name in names for w in re.split(r"[^a-z0-9]+", str(name).lower()) if w}
    return bool(words & BOILERPLATE_WORDS) or any(pair <= words for pair in BOILERPLATE_PAIRS)


LINK_LINE = re.compile(r"(?i)^\s*(?:related|read more|also read|see also|recommended|more from \w+)\s*:")


def link_line(tag) -> bool:
    """'Related: <headline of another article>' paragraphs inside the body (SecurityWeek)."""
    if tag.name not in {"p", "li", "div", "h4", "h5"} or not tag.find("a"):
        return False
    text = tag.get_text(" ", strip=True)
    linked = sum(len(a.get_text(" ", strip=True)) for a in tag.find_all("a"))
    return bool(LINK_LINE.match(text)) and linked >= len(text) / 2


def strip_boilerplate(node) -> None:
    for tag in node.select(BOILERPLATE_TAGS):
        tag.decompose()
    for tag in node.find_all(link_line):
        if not tag.decomposed:
            tag.decompose()
    total = len(node.get_text(" ", strip=True)) or 1
    for tag in node.find_all(boilerplate):
        # A block holding most of the page is the article itself, whatever its class says.
        if not tag.decomposed and len(tag.get_text(" ", strip=True)) < total / 2:
            tag.decompose()


def block_text(node) -> str:
    # Paragraph boundaries distinguish complete sentences from title and byline text.
    for block in node.select("p, h1, h2, h3, h4, h5, h6, li, tr, td, th, dt, dd, pre, blockquote, "
                             "figcaption, section, article, div, br"):
        block.insert_before("\n")
        block.insert_after("\n")
    # Inline links keep the page's own spacing ("Lazarus Group, tracked by", not "Lazarus Group ,
    # tracked by"); model quotes are checked against this text. But card layouts put separate values
    # in adjacent elements with no space ("<span>CVE-2021-21551</span><span>6 evidence</span>"), so
    # a letter or digit meeting another across elements is split, except after a one-letter drop cap.
    text, previous = "", ""
    for piece in map(str, node.strings):
        if (text and piece and text[-1].isalnum() and piece[0].isalnum()
                and len(previous.strip()) != 1):
            text += " "
        text += piece
        previous = piece
    return "\n".join(" ".join(line.split()) for line in text.splitlines() if line.strip())


def densest(soup):
    """The block holding the most paragraph text: at least 3 paragraphs and 600 characters."""
    best, score = None, 0
    for block in soup.find_all(["div", "section"]):
        paragraphs = block.find_all("p", recursive=False)
        size = sum(len(p.get_text(" ", strip=True)) for p in paragraphs)
        if len(paragraphs) >= 3 and size >= 600 and size > score:
            best, score = block, size
    return best


def page_title(soup) -> str:
    """The <h1> that the page's own title names. The first <h1> can be site navigation (Talos:
    "Intelligence Center") and one inside the body can be a section heading (AhnLab: "Purpose and Scope")."""
    og = soup.select_one('meta[property="og:title"][content]')
    reference = " ".join(filter(None, [og["content"] if og else "", soup.title.get_text(" ") if soup.title else ""]))
    headings = [h.get_text(" ", strip=True) for h in soup.find_all("h1")]
    for text in headings:
        if text and normalized(text) in normalized(reference):
            return text
    if og and og["content"].strip():
        return og["content"].strip()
    return next((t for t in headings if t), soup.title.get_text(" ", strip=True) if soup.title else "")


def read_article(source: Source, item: Entry, reader: Reader, names: list[str]) -> Article:
    page = reader.get(item.url, source.hosts)
    soup = BeautifulSoup(page.body, "html.parser")
    container = soup.select_one(source.body_selector)
    title = page_title(soup) or item.title
    stamp = item.published
    if stamp is None:
        node = soup.select_one('meta[property="article:published_time"], meta[itemprop="datePublished"], time[datetime]')
        if node:
            try:
                stamp = datetime.fromisoformat(str(node.get("content") or node.get("datetime")))
                stamp = (stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC)).astimezone(UTC)
            except ValueError:
                pass
    if not container and source.name == discovery.NAME:
        # Search hits come from any site; page builders (Elementor, Divi) often have no <article>
        # or <main>. Configured sources keep their exact selector, so a broken one still fails loudly.
        container = densest(soup)
    if not container:
        raise FetchError("could not identify article text")
    strip_boilerplate(container)
    body = block_text(container)
    if not title or len(body) < 60:
        raise FetchError("article title or full text unavailable")
    url = url_key(page.url)
    return Article(source.name, url, title, body, stamp.isoformat() if stamp else None,
                   match_aliases(title + "\n" + body, names), url_key(item.url))


# Per-URL funnel for the current collect() call: where each candidate stopped and why.
funnel_events: list[dict] = []


def note(source: str, url: str, stage: str, reason: str = "") -> None:
    funnel_events.append({"source": source, "url": url, "stage": stage, "reason": reason[:300]})


def strong_match(found: list[str], group: str) -> bool:
    """Search results come from anywhere, so an ambiguous alias alone is not enough: "Lazarus"
    names a Bible figure, a TV series and a game. Keep the hit if it names the group, a
    distinctive alias (TraderTraitor, Jade Sleet), or two different aliases."""
    folded = [n.casefold() for n in found]
    if group.casefold() in folded or any(discovery.searchable(n) for n in found):
        return True
    distinct = [n for n in folded if not any(n != o and re.search(r"(?<!\w)" + re.escape(n) + r"(?!\w)", o)
                                             for o in folded)]
    return len(distinct) >= 2


def collect(cfg: Config, reader: Reader, seen: Seen, now: datetime,
            learned: dict[str, str] | None = None) -> tuple[list[Article], list[Coverage]]:
    """learned: {term: provenance} for the group's own malware and campaign names (see terms.py)."""
    start = now - timedelta(days=cfg.lookback_days)
    kept: list[Article] = []
    coverage: list[Coverage] = []
    visited: set[str] = set()
    funnel_events.clear()
    for configured in [*cfg.sources, None]:
        row = Coverage(configured.name if configured else discovery.NAME)
        coverage.append(row)
        try:
            if configured:
                items = entries(configured, reader)
            else:
                hits, errors = discovery.discover(cfg, now, list(learned or {}))
                row.requests = discovery.last_requests
                row.errors.extend(errors)
                # Search titles are not publisher evidence; Brave's publication date is a first filter.
                # Read the best sources first, so syndicated copies only take article slots left over.
                items = sorted((Entry(url, published=stamp) for url, stamp in hits.items()),
                               key=lambda e: discovery.source_tier(e.url))
            row.listed = len(items)
            for item in items:
                note(row.source, item.url, "discovered")
                try:
                    source = configured
                    if source is None:
                        if discovery.blocked(urlsplit(item.url).hostname or ""):
                            note(row.source, item.url, "blocked-host", "encyclopedia/social/game host")
                            continue
                        host = discovery.public_host(item.url)
                        source = Source(name=discovery.NAME, url=f"https://{host}", kind="article",
                                        article_hosts=discovery.sibling_hosts(host))
                    if not allowed_url(item.url, source.hosts):
                        raise FetchError("link outside configured publisher hosts")
                    if configured is None and len(kept) >= cfg.max_articles_per_run:
                        # Search hits are only candidates; reading more of them can't change this run.
                        row.unread += 1
                        note(row.source, item.url, "over-limit", "article limit reached; not read")
                        continue
                    key = url_key(item.url)
                    if key in seen.urls or key in visited:
                        row.duplicates += 1
                        note(row.source, item.url, "duplicate", "URL already seen")
                        continue
                    if item.published and not start <= item.published <= now:
                        row.old += 1
                        note(row.source, item.url, "outside-window", f"listed date {item.published.date()}")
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
                    note(row.source, item.url, "fetched", article.text_origin)
                    if article.published and not start <= datetime.fromisoformat(article.published) <= now:
                        row.old += 1
                        note(row.source, item.url, "outside-window", f"page date {article.published[:10]}")
                        continue
                    if configured is None and not article.published:
                        # Undated pages from search are reference pages (wikis, profiles), not news.
                        row.undated += 1
                        note(row.source, item.url, "undated", "search hit without a publication date")
                        continue
                    row.collected += 1
                    if not article.aliases:
                        article.learned = match_aliases(article.title + "\n" + article.body, list(learned or {}))
                        if not article.learned:
                            note(row.source, item.url, "no-alias-match", article.title[:120])
                            continue
                    if configured is None and not threat_context(article.title + "\n" + article.body):
                        row.weak += 1
                        log.info("%s | not threat reporting | %s", row.source, key)
                        note(row.source, item.url, "not-threat-reporting", ", ".join(article.aliases))
                        continue
                    if configured is None and not article.learned and not strong_match(article.aliases, cfg.group_name):
                        row.weak += 1
                        log.info("%s | only %s named, skipped | %s", row.source, ", ".join(article.aliases), key)
                        note(row.source, item.url, "ambiguous-alias-only", ", ".join(article.aliases))
                        continue
                    if seen.duplicate(article):
                        row.duplicates += 1
                        note(row.source, item.url, "duplicate", "same title or text already seen")
                        continue
                    seen.add(article)
                    row.matched += 1
                    if len(kept) >= cfg.max_articles_per_run:
                        row.deferred += 1
                        note(row.source, item.url, "over-limit", f"max_articles_per_run={cfg.max_articles_per_run}")
                        continue
                    note(row.source, item.url, "matched", ", ".join(article.aliases) or
                         "learned: " + "; ".join(f"{t} ({(learned or {})[t]})" for t in article.learned))
                    kept.append(article)
                    log.info("MATCH %s | %s | %s", source.name, ", ".join(article.aliases), article.url)
                except (FetchError, ValueError, OSError, SelectorSyntaxError) as exc:
                    row.errors.append(f"{item.url} — {exc}")
                    note(row.source, item.url, "fetch-error", str(exc))
        except (FetchError, ValueError, TypeError, SelectorSyntaxError) as exc:
            row.errors.append(str(exc))
        extra = f" undated={row.undated} single-alias={row.weak}" if configured is None else ""
        log.info("%s | %s | listed=%d read=%d outside-window=%d duplicates=%d matched=%d over-limit=%d%s",
                 row.source, "partial/failed" if row.errors else "OK",
                 row.listed, row.collected, row.old, row.duplicates, row.matched, row.deferred, extra)
        for error in row.errors:
            log.warning("%s | %s", row.source, error)
    return kept, coverage
