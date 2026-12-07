"""All publisher traffic, including redirects and retries, goes through one gate."""
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit

import requests
import tldextract
from protego import Protego

from .config import Config

# Use the packaged public suffix list. Looking at an indicator never causes a lookup.
suffixes = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


class FetchError(Exception):
    pass


def allowed_url(url: str, hosts: set[str]) -> bool:
    try:
        bits = urlsplit(url)
        return (bits.scheme in {"http", "https"} and bits.hostname in hosts
                and bits.username is None and bits.port in {None, 80, 443}
                and not any(c.isspace() or ord(c) < 32 or c == "\\" for c in url))
    except ValueError:
        return False


@dataclass
class Page:
    url: str
    body: bytes
    status: int
    location: str = ""


class Reader:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.session = requests.Session()
        self.session.headers["User-Agent"] = cfg.user_agent
        self.rules: dict[str, Protego | None] = {}
        self.next_allowed: dict[str, float] = {}

    def request(self, url: str, delay: float) -> Page:
        domain = suffixes(url).top_domain_under_public_suffix or urlsplit(url).netloc
        for attempt in range(self.cfg.retries + 1):
            wait_for_domain = self.next_allowed.get(domain, 0) - time.monotonic()
            if wait_for_domain > 30:
                raise FetchError("publisher requested a later retry")
            time.sleep(max(0, wait_for_domain))
            self.next_allowed[domain] = time.monotonic() + max(delay, self.cfg.request_interval_seconds)
            try:
                with self.session.get(url, timeout=self.cfg.timeout_seconds, stream=True,
                                      allow_redirects=False) as response:
                    status = response.status_code
                    if status in {429, 503}:
                        retry = response.headers.get("Retry-After", "2")
                        try:
                            wait = float(retry) if retry.isdigit() else parsedate_to_datetime(retry).timestamp() - time.time()
                        except (ValueError, TypeError, OverflowError):
                            wait = 2
                        self.next_allowed[domain] = max(self.next_allowed[domain], time.monotonic() + wait)
                        if wait > 30:
                            raise FetchError(f"HTTP {status}, publisher requested a later retry")
                    if (status == 429 or status >= 500) and attempt < self.cfg.retries:
                        continue
                    body = bytearray()
                    if status == 200:
                        for chunk in response.iter_content(65536):
                            body.extend(chunk)
                            if len(body) > 12_000_000:
                                raise FetchError("publisher response too large")
                    return Page(url, bytes(body), status, response.headers.get("Location", ""))
            except requests.RequestException as exc:
                if attempt == self.cfg.retries:
                    raise FetchError(type(exc).__name__) from None
        raise FetchError("retries exhausted")

    def robots(self, origin: str, hosts: set[str]) -> Protego:
        if origin not in self.rules:
            self.rules[origin] = None
            url = origin + "/robots.txt"
            for _ in range(6):
                if not allowed_url(url, hosts):
                    break
                page = self.request(url, self.cfg.request_interval_seconds)
                if page.status in {301, 302, 303, 307, 308} and page.location:
                    url = urljoin(url, page.location)
                    continue
                if page.status in {404, 410}:
                    self.rules[origin] = Protego.parse("")
                elif page.status == 200:
                    self.rules[origin] = Protego.parse(page.body.decode("utf-8-sig", errors="replace"))
                else:
                    raise FetchError(f"robots.txt HTTP {page.status}")
                break
        rules = self.rules[origin]
        if rules is None:
            raise FetchError("robots.txt unavailable")
        return rules

    def get(self, url: str, hosts: set[str]) -> Page:
        for _ in range(6):
            if not allowed_url(url, hosts):
                raise FetchError("link outside configured publisher hosts")
            bits = urlsplit(url)
            rules = self.robots(f"{bits.scheme}://{bits.netloc}", hosts)
            if not rules.can_fetch(url, self.cfg.user_agent):
                raise FetchError("disallowed by robots.txt")
            pause = rules.crawl_delay(self.cfg.user_agent) or 0
            # Honor a newly discovered crawl-delay after the robots request too.
            domain = suffixes(url).top_domain_under_public_suffix or bits.netloc
            if pause > self.cfg.request_interval_seconds and domain in self.next_allowed:
                time.sleep(pause)
            if self.next_allowed.get(domain, 0) - time.monotonic() > 30:
                raise FetchError("publisher requested a later retry")
            page = self.request(url, pause)
            if page.status in {301, 302, 303, 307, 308} and page.location:
                url = urljoin(url, page.location)
                continue
            if page.status != 200:
                raise FetchError(f"HTTP {page.status}")
            return page
        raise FetchError("too many redirects")
