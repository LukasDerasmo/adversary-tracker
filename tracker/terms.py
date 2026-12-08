"""Names that point at a group without naming it: its own malware and campaigns.

Reporting often says "AppleJeus" or "Operation Dream Job" without "Lazarus". These terms come
from two places and are stored with where they came from:
- MITRE ATT&CK: malware that ATT&CK links to this group and no other, and campaigns ATT&CK
  attributes to it. Shared tools (Mimikatz, netsh) never qualify.
- The group's own kept articles: a cluster name the article itself used, copied verbatim.
An article that matches only a learned term still has to pass the model's relevance check.
"""
import json
import sqlite3
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from .discovery import searchable


def mitre_id(obj: dict) -> str:
    return next((r.get("external_id", "") for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), "")


def attack_terms(bundle: dict, names: list[str]) -> dict[str, str]:
    """{term: provenance} for the intrusion set whose name or alias is one of names."""
    wanted = {n.casefold() for n in names}
    objects = {o["id"]: o for o in bundle.get("objects", []) if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    groups = [o for o in objects.values() if o["type"] == "intrusion-set"
              and wanted & {a.casefold() for a in [o["name"], *o.get("aliases", [])]}]
    if not groups:
        return {}
    links = [r for r in objects.values() if r["type"] == "relationship"]
    ids = {g["id"]: g["name"] for g in groups}
    # Who uses each piece of software. The group's aliases can match several ATT&CK entries
    # (Lazarus Group, APT38, Andariel); software only those entries use is still distinctive.
    users: dict[str, set[str]] = {}
    for r in links:
        if r["relationship_type"] == "uses" and r["source_ref"].startswith("intrusion-set--"):
            users.setdefault(r["target_ref"], set()).add(r["source_ref"])
    found: dict[str, str] = {}
    for r in links:
        if r["relationship_type"] == "uses" and r["source_ref"] in ids and r["target_ref"] in objects:
            target = objects[r["target_ref"]]
            if target["type"] == "malware" and users.get(target["id"], set()) <= set(ids):
                owners = ", ".join(sorted(ids[u] for u in users[target["id"]]))
                for term in [target["name"], *target.get("x_mitre_aliases", [])]:
                    found.setdefault(term, f"MITRE ATT&CK {mitre_id(target)}: malware used only by {owners}")
        elif r["relationship_type"] == "attributed-to" and r["target_ref"] in ids and r["source_ref"] in objects:
            campaign = objects[r["source_ref"]]
            for term in [campaign["name"], *campaign.get("aliases", [])]:
                found.setdefault(term, f"MITRE ATT&CK {mitre_id(campaign)}: campaign attributed to {ids[r['target_ref']]}")
    known = wanted
    # Distinctive: multi-word, CamelCase or code names (searchable), or an all-caps malware name
    # of six letters or more (FALLCHILL, BLINDINGCAN). Short or ordinary words would match prose.
    return {t: p for t, p in found.items() if t.casefold() not in known and len(t) >= 5
            and (searchable(t) or (t.isupper() and len(t) >= 6))}


def from_cache(path: Path, names: list[str]) -> dict[str, str]:
    try:
        return attack_terms(json.loads(path.read_bytes()), names)
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def stored(db: sqlite3.Connection, group: str) -> dict[str, str]:
    return {r["term"]: r["provenance"] for r in db.execute("SELECT term, provenance FROM terms WHERE grp=?", (group,))}


def save(db: sqlite3.Connection, group: str, terms: dict[str, str], origin: str) -> None:
    now = datetime.now(UTC).isoformat()
    db.executemany("INSERT OR IGNORE INTO terms(grp, term, origin, provenance, added) VALUES (?,?,?,?,?)",
                   [(group, term, origin, provenance, now) for term, provenance in terms.items()])


def from_clusters(kept: list[dict], names: list[str]) -> dict[str, str]:
    """Cluster names the group's kept articles used (verified verbatim), e.g. "UAT-12643"."""
    known = {n.casefold() for n in names}
    return {k["cluster"]: f"named in kept article {k['url']}" for k in kept
            if k.get("cluster") and k["cluster"].casefold() not in known and searchable(k["cluster"])}
