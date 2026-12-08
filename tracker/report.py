import html
import json
import re
import sqlite3
import tempfile
import unicodedata
from pathlib import Path
from urllib.parse import quote, urlsplit

import yaml

from .collect import match_aliases
from .config import Config
from .discovery import OTHER, opinion, source_tier
from .indicators import WALLETS, abused_service, extract, reference_host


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
    # Wallet addresses aren't links, so they stay exactly as quoted.
    replacements = {i.raw: i.value for i in extract(sentence, url, context=False)
                    if i.raw != i.value and i.kind not in WALLETS}
    if replacements:
        tokens = re.compile("|".join(re.escape(raw) for raw in sorted(replacements, key=len, reverse=True)))
        sentence = tokens.sub(lambda m: replacements[m[0]], sentence)
    return plain(sentence)


def clean_title(title: str) -> str:
    """A headline without the site name publishers append ("... | Filigran", "... - The Record")."""
    return re.sub(r"\s+[|–—-]\s+[^|–—]{2,40}$", "", title.strip()) or title.strip()


def rank(url: str) -> int:
    """Source tier for ordering; an opinion column ranks with unknown sites, below straight reporting."""
    tier = source_tier(url)
    return max(tier, OTHER) if opinion(url) else tier


def source_link(url: str, label: str) -> str:
    return label + (" (opinion)" if opinion(url) else "")


def acting_techniques(db: sqlite3.Connection, group: str, article_ids: list[int]) -> list[sqlite3.Row]:
    """Techniques the group itself carried out: from an article where it is the main actor, or quoted
    from a sentence that names it. Draft 2026-12-08 tagged Phishing, User Execution and Valid Accounts
    from a CSA study's generic discussion of AI agents."""
    if not article_ids:
        return []
    marks = ",".join("?" * len(article_ids))
    rows = db.execute(f"SELECT t.id, t.name, t.quote, a.url, a.id AS aid FROM techniques t JOIN articles a "
                      f"ON a.id=t.article WHERE a.id IN ({marks}) ORDER BY t.id, a.id", article_ids).fetchall()
    kept = []
    for r in rows:
        summary = db.execute("SELECT analysis FROM summaries WHERE article=?", (r["aid"],)).fetchone()
        main = bool(summary and json.loads(summary[0]).get("main"))
        names = [group, *(m[0] for m in db.execute("SELECT alias FROM matches WHERE article=?", (r["aid"],)))]
        if main or match_aliases(r["quote"] or "", names):
            kept.append(r)
    return kept


def arrange(db: sqlite3.Connection, group: str, stories: list[dict], articles: list) -> tuple[list[dict], list[dict]]:
    """Split stories into reporting on the group and passing mentions, and lead each with a sentence naming it.

    A story is reporting on the group only if one of its articles' verified summary sentences names the
    group or an alias it matched; otherwise it goes under "Mentioned in passing". Draft 2026-12-08 led a
    CSA deception study, whose summary never named Onyx Sleet, as a story. Its Unit 42 section opened
    with generic Kyber ransomware lines while the summary held the Selective Pisces sentence; a story's
    highlights now start with a sentence naming the group, and the BLUF quotes that one."""
    by_url = {a["url"]: a for a in articles}
    kept, passing = [], []
    for story in stories:
        members = [u for u in story["urls"] if u in by_url]
        names: dict[str, list[str]] = {}
        naming: list[dict] = []
        for url in members:
            article_id = by_url[url]["id"]
            names[url] = [group, *(r[0] for r in db.execute("SELECT alias FROM matches WHERE article=?", (article_id,)))]
            row = db.execute("SELECT analysis FROM summaries WHERE article=?", (article_id,)).fetchone()
            summary = json.loads(row[0]).get("summary", []) if row else []
            naming += [{"url": url, "sentence": s} for s in summary if match_aliases(s, names[url])]
        if not naming:
            passing.append(story)
            continue
        # The lead sentence comes from the best-ranked source that names the group.
        naming.sort(key=lambda c: rank(c["url"]))
        highlights = list(story["sentences"])
        names_it = sorted((c for c in highlights if match_aliases(c["sentence"], names.get(c["url"], [group]))),
                          key=lambda c: rank(c["url"]))
        if not names_it or rank(naming[0]["url"]) < rank(names_it[0]["url"]):
            names_it, highlights = [naming[0], *(c for c in names_it if c != naming[0])], highlights[:3]
        rest = [c for c in highlights if c not in names_it]
        kept.append({**story, "sentences": names_it + rest})
    return kept, passing


def story_lines(db: sqlite3.Connection, group: str, stories: list[dict], articles: list,
                urls: dict[str, str]) -> list[str]:
    by_url = {a["url"]: a for a in articles}
    lines = []
    for story in stories:
        members = sorted((u for u in story["urls"] if u in by_url),
                         key=lambda u: (rank(u), by_url[u]["published"] or "9999"))
        if not members:
            continue
        ids = [by_url[u]["id"] for u in members]
        marks = ",".join("?" * len(ids))
        clusters = []
        for row in db.execute(f"SELECT analysis FROM summaries WHERE article IN ({marks})", ids):
            name = json.loads(row["analysis"]).get("cluster", "")
            if name and name.casefold() not in {c.casefold() for c in clusters}:
                clusters.append(name)
        techniques = sorted({r["id"] for r in acting_techniques(db, group, ids)})
        iocs = len({(r["type"], r["value"]) for r in db.execute(
            f"SELECT type, value FROM iocs WHERE article IN ({marks})", ids)
            if not (r["type"] in {"domain", "url"} and abused_service(r["value"]))})
        lines += [f"### {plain(clean_title(story['label']))}", ""]
        lines += [f'- “{display_sentence(c["sentence"], c["url"])}” {source_link(c["url"], urls[c["url"]])}'
                  for c in story["sentences"] if c["url"] in urls]
        lines.append("")
        if clusters:
            lines.append("Named in reporting: " + "; ".join(plain(c) for c in clusters) + "  ")
        best, rest = members[:3], members[3:]
        lines.append("Sources (official, then research, then press): "
                     + ", ".join(source_link(u, urls[u]) for u in best) + "  ")
        if rest:
            lines.append("Also reported by: " + ", ".join(source_link(u, urls[u]) for u in rest) + "  ")
        lines.append(f"ATT&CK: {', '.join(techniques) if techniques else 'none validated'} · IOCs: {iocs}")
        lines.append("")
    return lines


def bluf_lines(stories: list[dict], urls: dict[str, str]) -> list[str]:
    """One verified sentence per story, most-reported first. Nothing here is written by the model:
    each line is a story label and a sentence copied from that story's source."""
    lines = []
    ranked = sorted(stories, key=lambda s: (-len(s["urls"]), min(map(rank, s["urls"]), default=OTHER)))
    for story in ranked[:5]:
        cited = next((c for c in story["sentences"] if c["url"] in urls), None)
        if cited:
            lines.append(f'- {plain(clean_title(story["label"]))}: “{display_sentence(cited["sentence"], cited["url"])}” '
                         f'{source_link(cited["url"], urls[cited["url"]])}')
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
    stories, passing = arrange(db, group, [c for c in claims if "urls" in c], articles)
    front = {"title": f"{group} weekly assessment — {day}", "date": day,
             "summary": f"Reporting on {group} published in {period}. New articles retained: {len(articles)}.",
             "tags": ["threat-intelligence", slug(group)], "draft": True}
    lines = ["---", yaml.safe_dump(front, sort_keys=False, allow_unicode=True).strip(), "---", "",
             "## Bottom Line Up Front", "", *bluf_lines(stories, urls),
             "[ANALYST WRITES]", "", "## Key Judgments", "",
             "[ANALYST WRITES]", "", "Confidence scale — low / moderate / high.", "",
             "## What's New This Week", "", f"Covers articles published in {period}.", ""]
    if stories:
        lines.extend(story_lines(db, group, stories, articles, urls))
    if passing:
        lines += ["### Mentioned in passing", "",
                  "These name the group, but none of their verified summary sentences does, so they aren't "
                  "counted as reporting on it.", ""]
        lines.extend(f'- {plain(clean_title(s["label"]))}: ' + ", ".join(urls[u] for u in s["urls"] if u in urls)
                     for s in passing)
        lines.append("")
    if claims and not stories and not passing:
        # Runs stored before story grouping hold a flat list of cited sentences.
        lines.extend(f'- “{display_sentence(c["sentence"], c["url"])}” {urls[c["url"]]}' for c in claims)
    elif articles and not stories and not passing:
        lines.append("New sources were retained. The weekly synthesis needs analyst review.")
    elif not articles and (problems or any(r["status"] == "failed" for r in runs)):
        lines.append("Analysis was incomplete. See the AI Note for coverage.")
    elif not articles:
        checked = len({row["source"] for row in coverage if not row["errors"] and (row.get("listed") or row.get("collected"))})
        lines.append(f"Quiet this week: no new reporting on {plain(group)} was found in the {checked} sources "
                     "checked successfully." + (" Some sources could not be read; see the AI Note." if gaps else ""))
    lines += ["", "| ID | Name | Sources |", "| --- | --- | --- |"]
    # One row per technique the group carried out; a passing mention's techniques are someone else's.
    aside = {u for s in passing for u in s["urls"]}
    acted = acting_techniques(db, group, [a["id"] for a in articles if a["url"] not in aside])
    by_id: dict[str, tuple[str, list[str]]] = {}
    for t in acted:
        name, sources = by_id.setdefault(t["id"], (t["name"], []))
        if urls[t["url"]] not in sources:
            sources.append(urls[t["url"]])
    for tid, (name, sources) in sorted(by_id.items()):
        lines.append(f"| {tid} | {plain(name)} | {', '.join(sources)} |")
    if not by_id:
        lines.append("| — | No validated techniques | — |")
    lines += ["", "## Outlook", "", "[ANALYST WRITES]", "", "## IOC Appendix", "",
              "| Type | Value | Source |", "| --- | --- | --- |"]
    # Stored rows can predate today's filters: a same-day rerun skips the articles an earlier run saved,
    # and draft 2026-12-08 listed a news site and a block explorer that way. Apply the filters again, and
    # leave out a passing mention's indicators, which are someone else's like its techniques.
    iocs = [i for i in db.execute("""SELECT i.type,i.value,a.url FROM iocs i JOIN articles a ON a.id=i.article
        JOIN runs r ON r.id=a.run WHERE r.grp=? AND r.day=? ORDER BY i.type,i.value,a.id""", (group, day))
        if i["url"] not in aside and not (i["type"] in {"domain", "url"} and reference_host(i["value"]))]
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
    lines.extend(f'{n}. {source_link(a["url"], link(a["url"], clean_title(a["title"])))}'
                 for n, a in enumerate(articles, 1))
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
