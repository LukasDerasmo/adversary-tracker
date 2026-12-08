"""Recognize visible text. Never resolve, request, or visit indicator values."""
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .http import suffixes

# Defanged forms vendors use: 1.2.3[.]4, evil(.)com, evil[dot]com, evil{.}com, hxxps[:]//, hxxps[://].
DOT = r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))"
UNDEFANG = re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I)
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
V4 = rf"(?:\d{{1,3}}{DOT}){{3}}\d{{1,3}}"
DOMAIN = rf"(?:{LABEL}{DOT})+[a-z]{{2,63}}"
PATTERN = re.compile(
    rf"(?P<url>(?:https?|hxxps?)(?::|\[:\])//[^\s<>\"'|]+|(?:https?|hxxps?)\[://\][^\s<>\"'|]+)"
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


# Publishers of original research and government notices. Links to them in an article are
# citations, not indicators. Not group-specific; configured source hosts are added at run time.
REFERENCE_HOSTS = {
    "unit42.paloaltonetworks.com", "paloaltonetworks.com", "talosintelligence.com", "cisco.com", "ahnlab.com",
    "securelist.com", "kaspersky.com", "mandiant.com", "proofpoint.com", "security.com", "broadcom.com",
    "symantec.com", "recordedfuture.com", "welivesecurity.com", "eset.com", "sentinelone.com", "crowdstrike.com",
    "jamf.com", "checkpoint.com", "trendmicro.com", "fortinet.com", "volexity.com", "huntress.com", "zscaler.com",
    "elastic.co", "lumen.com", "mitre.org", "attack.mitre.org", "virustotal.com", "nvd.nist.gov", "cve.org",
    "first.org", "ncsc.gov.uk", "nis.go.kr", "jpcert.or.jp", "europa.eu", "bleepingcomputer.com",
    "thehackernews.com", "therecord.media", "securityweek.com", "cyberscoop.com", "theregister.com",
    "darkreading.com", "securityaffairs.com", "helpnetsecurity.com", "reuters.com", "bloomberg.com",
    "wired.com", "techcrunch.com", "nytimes.com", "washingtonpost.com", "wsj.com", "bbc.co.uk", "bbc.com",
}


def reference_host(value: str, extra: set[str] = frozenset()) -> bool:
    """True for a link to a government site or a research/news publisher (a citation, not an indicator)."""
    host = host_of(value)
    if re.search(r"\.(?:gov|mil)(?:\.[a-z]{2})?$|\.go\.kr$|\.go\.jp$|\.gc\.ca$", host):
        return True
    return any(host == s or host.endswith("." + s) for s in REFERENCE_HOSTS | set(extra))


def host_of(value: str) -> str:
    text = UNDEFANG.sub(".", value).replace("[:]", ":").replace("[://]", "://")
    text = re.sub(r"^hxxp", "http", text, flags=re.I)
    host = (urlsplit(text).hostname if "://" in text else text.split("/")[0]) or ""
    return host.lower().rstrip(".")


def abused_service(value: str) -> bool:
    """True for a domain or URL on a well-known legitimate platform (or its subdomains)."""
    host = host_of(value)
    return any(host == s or host.endswith("." + s) for s in ABUSED_SERVICES)


PLACEHOLDER = re.compile(r"(?:^|\.)your[-_]|(?:^|[.-])(?:example|placeholder)(?:[.-]|$)", re.I)


# Hashes that fingerprint infrastructure, not files: TLS certificates, HTTP response bodies (Go's
# default 404 page hashes the same on thousands of servers), JARM/JA3, favicons, page scripts.
# Run 47948563219 listed four certificate hashes and a 404-body hash as file SHA-256s.
FINGERPRINT = re.compile(r"certificate|\bcert\b|fingerprint|\btls\b|\bssl\b|\bjarm\b|\bja[34]s?\b|favicon"
                         r"|body (?:sha|hash|bytes)|response body|javascript hash|\btcp/\d+", re.I)


def noise(kind: str, raw: str, after: str, before: str = "") -> bool:
    """Text that has the shape of an indicator but isn't one, by how the article writes it."""
    if kind == "digest" and (len(set(raw.lower())) < 6 or raw.isdigit()):
        return True  # all-zero or repeated placeholders, and long decimal numbers
    if (kind == "ipv4" and "[" not in raw
            and re.search(r"\b(?:version|ver\.?|build|release|update|firmware|patch)\s*$", before, re.I)):
        return True  # "version 2.1.0.3" is a version number, not a host
    if kind == "domain" and "[" not in raw and raw != raw.lower():
        # Product and file names in prose: "ASP.NET", "SystemHelper.py". Authors write real
        # infrastructure in lower case and usually defang it.
        return True
    if kind == "domain" and PLACEHOLDER.search(UNDEFANG.sub(".", raw)):
        return True  # "your-c2[.]com", "c2.example-host.net"
    if kind == "ipv4":
        last = UNDEFANG.sub(".", raw).rsplit(".", 1)[-1]
        # "185.82.73[.]0/24" or "88.80.150[.]0 – .255" name a range, not a host.
        return re.match(r"\s*/\d", after) is not None or last in {"0", "255"}
    return False


def extract(body: str, article_url: str, references: set[str] = frozenset()) -> list[Indicator]:
    found: dict[tuple[str, str], Indicator] = {}
    fingerprints: set[str] = set()
    publisher = urlsplit(article_url).hostname or ""
    for match in PATTERN.finditer(body):
        raw = match[0]
        kind = match.lastgroup or ""
        if noise(kind, raw, body[match.end():match.end() + 4], body[max(0, match.start() - 12):match.start()]):
            continue
        if kind == "digest" and FINGERPRINT.search(body[max(0, match.start() - 200):match.start()]):
            fingerprints.add(raw.lower())  # also where the same value is mentioned again later
            continue
        if kind in {"url", "domain"} and reference_host(raw, references):
            continue
        if kind == "url":
            raw = raw.rstrip(".,;!?")
            for left, right in [("(", ")"), ("[", "]")]:
                while raw.endswith(right) and raw.count(right) > raw.count(left):
                    raw = raw[:-1]
        value = UNDEFANG.sub(".", raw).replace("[://]", "://").replace("[:]", ":")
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
    found = {k: i for k, i in found.items() if i.raw.lower() not in fingerprints}
    # An article that defangs its indicators writes the plain links it keeps as citations and
    # bylines ("Read the full report at rapid7.com", "Originally published at ...").
    if any(defanged(i.raw) for i in found.values()):
        return [i for i in found.values() if i.kind not in {"url", "domain"} or defanged(i.raw)]
    return list(found.values())


def defanged(raw: str) -> bool:
    return bool(UNDEFANG.search(raw)) or "[:" in raw or raw.lower().startswith("hxxp")
