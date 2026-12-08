"""Recognize visible text. Never resolve, request, or visit indicator values."""
import hashlib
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
    r"|(?<![\w])(?P<digest>[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![\w])"
    # Crypto wallets, the indicators of a heist. Each shape is confirmed by its checksum below, so a
    # word or number that merely looks like an address is dropped. Hashes are matched first.
    r"|(?<![\w])(?P<eth>0x[0-9a-f]{40})(?![0-9a-z])"
    # The pattern is case-insensitive, so Base58 shapes accept every letter; base58check() rejects 0, O, I and l.
    r"|(?<![\w])(?P<btc>bc1[02-9ac-hj-np-z]{11,71}|[13][1-9a-z]{25,34})(?![\w])"
    r"|(?<![\w])(?P<tron>T[1-9a-z]{33})(?![\w])", re.I)
WALLETS = {"eth", "btc", "tron"}
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def base58check(address: str, versions: set[int]) -> bool:
    """A Base58Check address (Bitcoin 1.../3..., TRON T...): 25 bytes whose last 4 are a double SHA-256 checksum."""
    number = 0
    for char in address:
        if char not in BASE58:
            return False
        number = number * 58 + BASE58.index(char)
    data = b"\0" * (len(address) - len(address.lstrip("1"))) + number.to_bytes((number.bit_length() + 7) // 8, "big")
    return (len(data) == 25 and data[0] in versions
            and hashlib.sha256(hashlib.sha256(data[:-4]).digest()).digest()[:4] == data[-4:])


def bech32_address(address: str) -> bool:
    """A Bitcoin bc1... address with a valid Bech32 or Bech32m checksum (BIP 173 and 350)."""
    if address not in {address.lower(), address.upper()}:
        return False
    hrp, _, data = address.lower().rpartition("1")
    if hrp != "bc" or len(data) < 7 or any(c not in BECH32 for c in data):
        return False
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + [BECH32.index(c) for c in data]
    check = 1
    for value in values:
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for i, gen in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            check ^= gen if (top >> i) & 1 else 0
    return check in {1, 0x2BC830A3}


def wallet(kind: str, raw: str) -> str | None:
    """The address as listed, or None when its checksum or shape says it isn't one."""
    if kind == "eth":
        value = raw.lower()
        return value if len(set(value[2:])) >= 6 else None  # 0x000...0 and similar are burn or placeholder values
    if kind == "btc":
        if raw.lower().startswith("bc1"):
            return raw.lower() if bech32_address(raw) else None
        return raw if base58check(raw, {0x00, 0x05}) else None
    return raw if base58check(raw, {0x41}) else None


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


# Sites news articles name as sources, data or venues, never as attacker infrastructure: crypto and
# general news, block explorers and chain analytics, exchanges, and CDNs or page plumbing. Draft
# 2026-12-08 listed en.coinotag.com (a crypto news site) and mempool.space (a block explorer) as IOCs.
BENIGN_HOSTS = {
    "coinotag.com", "coindesk.com", "cointelegraph.com", "theblock.co", "decrypt.co", "cryptonews.net",
    "cryptonews.com", "crypto.news", "cryptopotato.com", "coin-turk.com", "bitcoinist.com", "newsbtc.com",
    "u.today", "beincrypto.com", "dlnews.com", "protos.com", "cryptoslate.com", "coingape.com",
    "thecurrencyanalytics.com", "cryptotimes.io", "biggo.com", "mallory.ai", "coinmarketcap.com", "coingecko.com",
    "mempool.space", "blockstream.info", "blockchair.com", "blockcypher.com", "btcscan.org", "bscscan.com",
    "polygonscan.com", "arbiscan.io", "basescan.org", "snowtrace.io", "solscan.io", "oklink.com", "tronscan.io",
    "arkhamintelligence.com", "arkm.com", "debank.com", "dune.com", "chainalysis.com", "elliptic.co",
    "trmlabs.com", "bitok.org", "binance.com", "bybit.com", "coinbase.com", "kraken.com", "okx.com",
    "apnews.com", "cnn.com", "cnbc.com", "theguardian.com", "ft.com", "forbes.com", "yahoo.com", "msn.com",
    "latimes.com", "koreatimes.co.kr", "koreaherald.com", "yna.co.kr", "nknews.org", "infosecurity-magazine.com",
    "techtimes.com", "bankinfosecurity.com", "cybersecuritynews.com", "hackread.com", "gbhackers.com",
    "medium.com", "substack.com", "akamaized.net", "fastly.net", "jsdelivr.net", "unpkg.com", "gstatic.com",
    "googletagmanager.com", "google-analytics.com", "doubleclick.net", "w3.org", "schema.org",
}

# A plain (not defanged) domain or URL in an article is a citation or a venue unless the article
# presents it as infrastructure: under an indicator heading, or next to wording like "C2" or "phishing".
IOC_HEADING = re.compile(r"(?im)^[#\s]*(?:indicators?\s+of\s+compromise|iocs?|network\s+indicators)\b")
IOC_CONTEXT = re.compile(r"\bC2\b|command[- ]and[- ]control|malicious|phishing|attacker[- ](?:controlled|owned)"
                         r"|\blure\b|payload|exfiltrat|beacon|callback|spoof|typosquat|look-?alike|fake\s+(?:site|domain|website)"
                         r"|impersonat|staging|dropper|loader|backdoor|domains?\s*:|urls?\s*:", re.I)


def reference_host(value: str, extra: set[str] = frozenset()) -> bool:
    """True for a link to a government site or a research/news publisher (a citation, not an indicator)."""
    host = host_of(value)
    if re.search(r"\.(?:gov|mil)(?:\.[a-z]{2})?$|\.go\.kr$|\.go\.jp$|\.gc\.ca$", host):
        return True
    return any(host == s or host.endswith("." + s) for s in REFERENCE_HOSTS | BENIGN_HOSTS | set(extra))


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


def extract(body: str, article_url: str, references: set[str] = frozenset(), context: bool = True) -> list[Indicator]:
    """Indicators in the text. With context=False (making a quoted sentence inert for display),
    plain domains and URLs are kept without asking whether the article presents them as infrastructure."""
    found: dict[tuple[str, str], Indicator] = {}
    fingerprints: set[str] = set()
    publisher = urlsplit(article_url).hostname or ""
    heading = IOC_HEADING.search(body)
    for match in PATTERN.finditer(body):
        raw = match[0]
        kind = match.lastgroup or ""
        if kind in WALLETS:
            value = wallet(kind, raw)
            if value:
                found.setdefault((kind, value), Indicator(kind, value, raw, match.start()))
            continue
        if (context and kind in {"url", "domain"} and not defanged(raw)
                and not (heading and heading.start() < match.start())
                and not IOC_CONTEXT.search(body[max(0, match.start() - 80):match.start()])):
            continue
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
