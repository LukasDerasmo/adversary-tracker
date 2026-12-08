import html
import json
import re
import sqlite3
import tempfile
import unicodedata
from pathlib import Path
from urllib.parse import quote, urlsplit

import yaml

from .config import Config
from .indicators import abused_service, extract


def slug(group: str) -> str:
    letters = unicodedata.normalize("NFKD", group).casefold()
    return re.sub(r"[^\w]+", "-", letters).strip("-") or "group"


def plain(value: str) -> str:
    # Prevent source text from creating Markdown links, raw HTML, or site template tags.
    line = html.escape(" ".join(value.split()), quote=False)
    return re.sub(r"([\\\[\]()|*_~\x60{}#!])", r"\\\1", line)


def link(url: str, label: str) -> str:
    return "[" + plain(label) + "](" + quote(url, safe=":/?&=%+#@!$,*;~-._") + ")"


def display_sentence(sentence: str, url: str) -> str:
    # Store the original quote and make any embedded indicators inert on display.
    replacements = {i.raw: i.value for i in extract(sentence, url) if i.raw != i.value}
    if replacements:
        tokens = re.compile("|".join(re.escape(raw) for raw in sorted(replacements, key=len, reverse=True)))
        sentence = tokens.sub(lambda m: replacements[m[0]], sentence)
    return plain(sentence)


# Original research and government notices, listed before news coverage of them. Not group-specific.
PRIMARY_HOSTS = ("unit42.paloaltonetworks.com", "microsoft.com", "talosintelligence.com", "ahnlab.com",
                 "securelist.com", "kaspersky.com", "cloud.google.com", "mandiant.com", "justice.gov", "fbi.gov",
                 "ic3.gov", "cisa.gov", "treasury.gov", "state.gov", "ncsc.gov.uk", "proofpoint.com", "security.com",
                 "broadcom.com", "recordedfuture.com", "welivesecurity.com", "eset.com", "sentinelone.com",
                 "crowdstrike.com", "jamf.com", "checkpoint.com", "trendmicro.com", "fortinet.com", "volexity.com",
                 "huntress.com", "zscaler.com", "elastic.co", "lumen.com", "nis.go.kr", "jpcert.or.jp")


def primary(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    return any(host == h or host.endswith("." + h) for h in PRIMARY_HOSTS)


def story_lines(db: sqlite3.Connection, stories: list[dict], articles: list, urls: dict[str, str]) -> list[str]:
    by_url = {a["url"]: a for a in articles}
    lines = []
    for story in stories:
        members = sorted((u for u in story["urls"] if u in by_url),
                         key=lambda u: (not primary(u), by_url[u]["published"] or "9999"))
        if not members:
            continue
        ids = [by_url[u]["id"] for u in members]
        marks = ",".join("?" * len(ids))
        clusters = []
        for row in db.execute(f"SELECT analysis FROM summaries WHERE article IN ({marks})", ids):
            name = json.loads(row["analysis"]).get("cluster", "")
            if name and name.casefold() not in {c.casefold() for c in clusters}:
                clusters.append(name)
        techniques = [r["id"] for r in db.execute(
            f"SELECT DISTINCT id FROM techniques WHERE article IN ({marks}) ORDER BY id", ids)]
        iocs = len({(r["type"], r["value"]) for r in db.execute(
            f"SELECT type, value FROM iocs WHERE article IN ({marks})", ids)
            if not (r["type"] in {"domain", "url"} and abused_service(r["value"]))})
        lines += [f"### {plain(story['label'])}", ""]
        lines += [f'- “{display_sentence(c["sentence"], c["url"])}” {urls[c["url"]]}'
                  for c in story["sentences"] if c["url"] in urls]
        lines.append("")
        if clusters:
            lines.append("Named in reporting: " + "; ".join(plain(c) for c in clusters) + "  ")
        lines.append("Sources (primary first): " + ", ".join(urls[u] for u in members) + "  ")
        lines.append(f"ATT&CK: {', '.join(techniques) if techniques else 'none validated'} · IOCs: {iocs}")
        lines.append("")
    return lines


def bluf_lines(stories: list[dict], urls: dict[str, str]) -> list[str]:
    """One verified sentence per story, most-reported first. Nothing here is written by the model:
    each line is a story label and a sentence copied from that story's source."""
    lines = []
    ranked = sorted(stories, key=lambda s: -len(s["urls"]))
    for story in ranked[:5]:
        cited = next((c for c in story["sentences"] if c["url"] in urls), None)
        if cited:
            lines.append(f'- {plain(story["label"])}: “{display_sentence(cited["sentence"], cited["url"])}” {urls[cited["url"]]}')
    if not lines:
        return []
    if len(ranked) > 5:
        lines.append(f"- {len(ranked) - 5} more stories under What's New This Week.")
    return ["Auto-filled: one sentence per story, copied word for word from its cited source. "
            "Edit before publishing.", "", *lines, ""]


def render(db: sqlite3.Connection, group: str, day: str) -> str:
    runs = db.execute("SELECT * FROM runs WHERE grp=? AND day=? ORDER BY id", (group, day)).fetchall()
    if not runs:
        raise ValueError(f"No stored run for {group} on {day}.")
    join = " FROM articles a JOIN runs r ON r.id=a.run WHERE r.grp=? AND r.day=?"
    articles = db.execute("SELECT a.*" + join + " ORDER BY a.id", (group, day)).fetchall()
    urls = {a["url"]: link(a["url"], f"Source {i}") for i, a in enumerate(articles, 1)}
    errors = db.execute("""SELECT m.kind, COUNT(*) AS n FROM model_errors m JOIN runs r ON m.run=r.id
                           WHERE r.grp=? AND r.day=? GROUP BY m.kind""", (group, day)).fetchall()
    counts = {e["kind"]: e["n"] for e in errors}
    coverage = [item for r in runs for item in json.loads(r["coverage"])]
    gaps = sorted({row["source"] for row in coverage if row["errors"]})
    problems = [error for r in runs for error in json.loads(r["errors"])]
    claims = [c for r in runs for c in json.loads(r["claims"])]
    # Say which window was searched, so a 7-day draft isn't compared with a 30-day backfill.
    days = max((r["lookback_days"] or 0 for r in runs if "lookback_days" in r.keys()), default=0)
    period = f"the {days} days before {day}" if days else f"the window ending {day}"
    front = {"title": f"{group} weekly assessment — {day}", "date": day,
             "summary": f"Reporting on {group} published in {period}. New articles retained: {len(articles)}.",
             "tags": ["threat-intelligence", slug(group)], "draft": True}
    lines = ["---", yaml.safe_dump(front, sort_keys=False, allow_unicode=True).strip(), "---", "",
             "## Bottom Line Up Front", "", *bluf_lines([c for c in claims if "urls" in c], urls),
             "[ANALYST WRITES]", "", "## Key Judgments", "",
             "[ANALYST WRITES]", "", "Confidence scale — low / moderate / high.", "",
             "## What's New This Week", "", f"Covers articles published in {period}.", ""]
    stories = [c for c in claims if "urls" in c]
    if stories:
        lines.extend(story_lines(db, stories, articles, urls))
    if claims and not stories:
        # Runs stored before story grouping hold a flat list of cited sentences.
        lines.extend(f'- “{display_sentence(c["sentence"], c["url"])}” {urls[c["url"]]}' for c in claims)
    elif articles and not stories:
        lines.append("New sources were retained. The weekly synthesis needs analyst review.")
    elif not articles and (problems or any(r["status"] == "failed" for r in runs)):
        lines.append("Analysis was incomplete. See the AI Note for coverage.")
    elif not articles:
        checked = len({row["source"] for row in coverage if not row["errors"] and (row.get("listed") or row.get("collected"))})
        lines.append(f"Quiet this week: no new reporting on {plain(group)} was found in the {checked} sources "
                     "checked successfully." + (" Some sources could not be read; see the AI Note." if gaps else ""))
    lines += ["", "| ID | Name | Source |", "| --- | --- | --- |"]
    techniques = db.execute("""SELECT t.id,t.name,a.url FROM techniques t JOIN articles a ON a.id=t.article
        JOIN runs r ON r.id=a.run WHERE r.grp=? AND r.day=? ORDER BY t.id,a.id""", (group, day)).fetchall()
    for t in techniques:
        lines.append(f'| {t["id"]} | {plain(t["name"])} | {urls[t["url"]]} |')
    if not techniques:
        lines.append("| — | No validated techniques | — |")
    lines += ["", "## Outlook", "", "[ANALYST WRITES]", "", "## IOC Appendix", "",
              "| Type | Value | Source |", "| --- | --- | --- |"]
    iocs = db.execute("""SELECT i.type,i.value,a.url FROM iocs i JOIN articles a ON a.id=i.article
        JOIN runs r ON r.id=a.run WHERE r.grp=? AND r.day=? ORDER BY i.type,i.value,a.id""", (group, day)).fetchall()
    services = [i for i in iocs if i["type"] in {"domain", "url"} and abused_service(i["value"])]
    iocs = [i for i in iocs if i not in services]
    def code(value: str) -> str:
        # Code spans keep indicators inert. Encode punctuation that could end the table or span.
        return chr(96) + value.replace(chr(96), "%60").replace("|", "%7C") + chr(96)
    for i in iocs:
        lines.append(f'| {i["type"].upper()} | {code(i["value"])} | {urls[i["url"]]} |')
    if not iocs:
        lines.append("| — | No candidate indicators | — |")
    if services:
        # Legitimate platforms the reporting says were abused: tradecraft, not blockable indicators.
        lines += ["", "### Abused services", ""]
        lines.extend(f'- {code(i["value"])} {urls[i["url"]]}' for i in services)
    lines += ["", "## Sources", ""]
    lines.extend(f'{n}. {link(a["url"], a["title"])}' for n, a in enumerate(articles, 1))
    if not articles:
        lines.append("No articles retained.")
    lines += ["", "## AI Note", "", f'- Articles collected: {sum(r["collected"] for r in runs)}',
              f"- Articles kept: {len(articles)}", f"- Model errors: {sum(counts.values())}",
              f'- Technique IDs dropped: {counts.get("invalid_technique", 0) + counts.get("unsupported_technique", 0)}']
    if gaps:
        lines.append("- Incomplete source coverage: " + ", ".join(plain(name) for name in gaps))
    feed_copies = sum(row.get("feed_copies", 0) for row in coverage)
    if feed_copies:
        lines.append(f"- Article pages unavailable, publisher-supplied feed text reviewed: {feed_copies}")
    deferred = sum(row["deferred"] for row in coverage)
    if deferred:
        lines.append(f"- Matches beyond the configured limit: {deferred}")
    unread = sum(row.get("unread", 0) for row in coverage)
    if unread:
        lines.append(f"- Search results not read because the article limit was reached: {unread}")
    lines.extend(f"- {plain(message)}" for message in dict.fromkeys(problems))
    lines += ["", "[ANALYST WRITES] What did the tool get wrong?", ""]
    return "\n".join(lines)


def write_report(cfg: Config, day: str, content: str) -> Path:
    path = cfg.draft_directory / f"{day}-{slug(cfg.group_name)}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, encoding="utf-8", newline="\n",
                                     delete=False) as tmp:
        tmp.write(content)
    Path(tmp.name).replace(path)
    return path
