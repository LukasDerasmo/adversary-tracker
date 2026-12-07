import html
import json
import re
import sqlite3
import tempfile
import unicodedata
from pathlib import Path
from urllib.parse import quote

import yaml

from .config import Config
from .indicators import extract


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
             "## Bottom Line Up Front", "", "[ANALYST WRITES]", "", "## Key Judgments", "",
             "[ANALYST WRITES]", "", "Confidence scale — low / moderate / high.", "",
             "## What's New This Week", "", f"Covers articles published in {period}.", ""]
    if claims:
        lines.extend(f'- “{display_sentence(c["sentence"], c["url"])}” {urls[c["url"]]}' for c in claims)
    elif articles:
        lines.append("New sources were retained. The weekly synthesis needs analyst review.")
    elif problems or counts or any(r["status"] == "failed" for r in runs):
        lines.append("Analysis was incomplete. See the AI Note for coverage.")
    elif gaps:
        lines.append("No new matching reporting was found in the articles successfully checked.")
    else:
        lines.append("No new matching reporting was found in the configured sources.")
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
    for i in iocs:
        # Code spans keep indicators inert. Encode punctuation that could end the table or span.
        value = i["value"].replace(chr(96), "%60").replace("|", "%7C")
        lines.append(f'| {i["type"].upper()} | {chr(96)}{value}{chr(96)} | {urls[i["url"]]} |')
    if not iocs:
        lines.append("| — | No candidate indicators | — |")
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
