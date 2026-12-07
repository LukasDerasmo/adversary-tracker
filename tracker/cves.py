"""Check CVE IDs against the official CVE list before they reach the IOC appendix.

A CVE that the CVE Program never assigned is an extraction error (a footnote or badge digit glued
onto a real ID, like CVE-2021-215516 for CVE-2021-21551), so it is dropped. Answers are cached,
since an assigned ID never stops existing.
"""
import json
import logging
import re
from pathlib import Path

import requests

from .indicators import Indicator

log = logging.getLogger(__name__)
# The CVE Program's own record repository, one JSON file per published CVE.
RECORD = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"


def record_url(cve: str) -> str:
    year, number = re.fullmatch(r"CVE-(\d{4})-(\d+)", cve).groups()
    return RECORD.format(year=year, bucket=int(number) // 1000, cve=cve)


def lookup(cve: str, user_agent: str) -> bool | None:
    """True if published, False if the CVE list has no such record, None if the check failed."""
    try:
        response = requests.head(record_url(cve), timeout=10, allow_redirects=True,
                                 headers={"User-Agent": user_agent})
    except requests.RequestException:
        return None
    if response.status_code == 200:
        return True
    return False if response.status_code == 404 else None


def verified(indicators: list[Indicator], cache: Path, user_agent: str) -> list[Indicator]:
    known: dict[str, bool] = {}
    if cache.is_file():
        try:
            known = json.loads(cache.read_text(encoding="utf-8"))
        except ValueError:
            known = {}
    kept, changed = [], False
    for indicator in indicators:
        if indicator.kind != "cve":
            kept.append(indicator)
            continue
        if indicator.value not in known:
            answer = lookup(indicator.value, user_agent)
            if answer is None:
                # Can't tell right now: keep it rather than lose a real CVE to a network error.
                log.warning("Could not check %s against the CVE list; kept unverified", indicator.value)
                kept.append(indicator)
                continue
            known[indicator.value] = answer
            changed = True
        if known[indicator.value]:
            kept.append(indicator)
        else:
            log.warning("Dropped %s: not in the official CVE list (extraction error)", indicator.value)
    if changed:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(known, sort_keys=True, indent=0), encoding="utf-8")
    return kept
