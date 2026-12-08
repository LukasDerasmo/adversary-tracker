"""Recognize visible text. Never resolve, request, or visit indicator values."""
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .http import suffixes

DOT = r"(?:\.|\[\.\])"
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
V4 = rf"(?:\d{{1,3}}{DOT}){{3}}\d{{1,3}}"
DOMAIN = rf"(?:{LABEL}{DOT})+[a-z]{{2,63}}"
PATTERN = re.compile(
    rf"(?P<url>(?:https?|hxxps?)(?::|\[:\])//[^\s<>\"'|]+)"
    rf"|(?<![\w.-])(?P<ipv6>(?:[0-9a-f]{{0,4}}:){{2,}}(?:{V4}|[0-9a-f]{{0,4}}))(?![\w:])"
    rf"|(?<![\w.-])(?P<ipv4>{V4})(?![\w-]|\.\d)"
    rf"|(?<![\w.@-])(?P<domain>{DOMAIN})(?![\w-]|\.[a-z0-9])"
    r"|(?<![\w-])(?P<cve>CVE-\d{4}-\d{4,})(?![\w-])"
    r"|(?<![\w])(?P<digest>[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![\w])", re.I)


@dataclass(frozen=True)
class Indicator:
    kind: str
    value: str
    raw: str
    start: int


def public_host(host: str, publisher: str) -> bool:
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_global and not addr.is_multicast and not addr.is_reserved
    except ValueError:
        info = suffixes(host)
        return (bool(info.domain and info.suffix)
                and info.top_domain_under_public_suffix != suffixes(publisher).top_domain_under_public_suffix
                and info.top_domain_under_public_suffix not in {"example.com", "example.net", "example.org"}
                and re.fullmatch(rf"(?:{LABEL}\.)+[a-z]{{2,63}}", host, re.I) is not None)


# Legitimate platforms attackers abuse (code hosting, file sharing, webhooks, cloud storage).
# A report naming them is describing tradecraft, not giving a blockable indicator, so they are
# listed separately as abused services instead of in the IOC table.
ABUSED_SERVICES = {
    "github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org", "google.com",
    "googleapis.com", "googleusercontent.com", "drive.google.com", "docs.google.com", "microsoft.com",
    "live.com", "office.com", "sharepoint.com", "onedrive.com", "azurewebsites.net", "windows.net",
    "amazonaws.com", "cloudfront.net", "dropbox.com", "dropboxusercontent.com", "box.com", "mega.nz",
    "gofile.io", "pastebin.com", "telegram.org", "t.me", "discord.com", "discordapp.com", "slack.com",
    "notion.so", "webhook.site", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "workers.dev",
    "pages.dev", "vercel.app", "netlify.app", "herokuapp.com", "npmjs.com", "pypi.org", "docker.com",
    "apple.com", "icloud.com", "zoom.us", "linkedin.com", "facebook.com", "twitter.com", "x.com",
    "youtube.com", "wikipedia.org", "cloudflare.com", "ipinfo.io", "ipwhois.app", "ip-api.com",
    "api.ipify.org", "ipify.org", "solana.com", "etherscan.io", "tronscan.org", "blockchain.info",
}


def abused_service(value: str) -> bool:
    """True for a domain or URL on a well-known legitimate platform (or its subdomains)."""
    text = value.replace("[.]", ".").replace("hxxp", "http").replace("[:]", ":")
    host = (urlsplit(text).hostname if "://" in text else text.split("/")[0]) or ""
    host = host.lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in ABUSED_SERVICES)


PLACEHOLDER = re.compile(r"(?:^|\.)your[-_]|(?:^|[.-])(?:example|placeholder)(?:[.-]|$)", re.I)


def noise(kind: str, raw: str, after: str) -> bool:
    """Text that has the shape of an indicator but isn't one, by how the article writes it."""
    if kind == "domain" and "[" not in raw and raw != raw.lower():
        # Product and file names in prose: "ASP.NET", "SystemHelper.py". Authors write real
        # infrastructure in lower case and usually defang it.
        return True
    if kind == "domain" and PLACEHOLDER.search(raw.replace("[.]", ".")):
        return True  # "your-c2[.]com", "c2.example-host.net"
    if kind == "ipv4":
        last = raw.replace("[.]", ".").rsplit(".", 1)[-1]
        # "185.82.73[.]0/24" or "88.80.150[.]0 – .255" name a range, not a host.
        return re.match(r"\s*/\d", after) is not None or last in {"0", "255"}
    return False


def extract(body: str, article_url: str) -> list[Indicator]:
    found: dict[tuple[str, str], Indicator] = {}
    publisher = urlsplit(article_url).hostname or ""
    for match in PATTERN.finditer(body):
        raw = match[0]
        kind = match.lastgroup or ""
        if noise(kind, raw, body[match.end():match.end() + 4]):
            continue
        if kind == "url":
            raw = raw.rstrip(".,;!?")
            for left, right in [("(", ")"), ("[", "]")]:
                while raw.endswith(right) and raw.count(right) > raw.count(left):
                    raw = raw[:-1]
        value = raw.replace("[.]", ".").replace("[:]", ":")
        if kind in {"ipv4", "ipv6", "domain"}:
            value = value.lower()
            if not public_host(value, publisher):
                continue
            if kind != "domain":
                value = str(ipaddress.ip_address(value))
            value = value.replace(".", "[.]").replace(":", "[:]")
        elif kind == "url":
            value = re.sub(r"^hxxp", "http", value, flags=re.I)
            try:
                parts = urlsplit(value)
                if not public_host(parts.hostname or "", publisher) or parts.username or parts.password:
                    continue
                _ = parts.port
            except ValueError:
                continue
            value = re.sub(r"^http", "hxxp", value, flags=re.I).replace(".", "[.]")
        elif kind == "digest":
            kind = {32: "md5", 40: "sha1", 64: "sha256"}[len(value)]
            value = value.lower()
        elif kind == "cve":
            value = value.upper()
        found.setdefault((kind, value), Indicator(kind, value, raw, match.start()))
    return list(found.values())
