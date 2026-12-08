"""Score a run against a hand-built gold file: the FUNCTIONING SCORECARD.

Everything is computed from what the run stored (articles with their source text, IOCs, claims,
model-call counts, coverage) plus the gold and negatives files. Nothing here calls a model.
"""
import json
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import cves
from .indicators import abused_service
from .report import arrange, slug

TARGETS = {"recall": 0.80, "precision": 0.90, "error_rate": 0.15, "runtime_min": 15, "brave": 20}


def norm_url(url: str) -> str:
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower().removeprefix("www.")
    return host + (parts.path.rstrip("/") or "/")


@dataclass
class Story:
    id: str
    title: str
    urls: set[str]
    terms: list[list[str]]
    primary: str = ""

    def matches(self, url: str, text: str) -> bool:
        if norm_url(url) in self.urls:
            return True
        folded = text.casefold()
        return any(all(t.casefold() in folded for t in group) for group in self.terms if group)


@dataclass
class Gold:
    group: str
    aliases: list[str]
    stories: list[Story]
    labels: dict[str, dict] = field(default_factory=dict)
    unconfirmed: list[dict] = field(default_factory=list)
    excluded: list[dict] = field(default_factory=list)


def load_gold(path: Path) -> Gold:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    stories = []
    for s in data.get("stories", []):
        if s.get("status", "confirmed") != "confirmed":
            continue
        urls = {norm_url(s["primary"]["url"])} if s.get("primary") else set()
        urls |= {norm_url(x["url"]) for x in s.get("secondary") or []}
        stories.append(Story(s["id"], s.get("title", ""), urls, s.get("match_any") or [],
                             (s.get("primary") or {}).get("url", "")))
    labels = {norm_url(item["url"]): item for item in data.get("labels") or []}
    return Gold(data["group"], data.get("aliases", []), stories, labels,
                data.get("unconfirmed") or [], data.get("excluded") or [])


def load_negatives(path: Path | None) -> list[re.Pattern]:
    if not path or not path.is_file():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return [re.compile(item["pattern"], re.I) for item in data.get("negatives", [])]


def pct(n: int, d: int) -> str:
    return f"{100 * n / d:.0f}%" if d else "n/a"


def ioc_table(draft) -> list[str]:
    """Values in the draft's IOC Appendix table (not its Abused services list)."""
    if not draft or not Path(draft).is_file():
        return []
    text = Path(draft).read_text(encoding="utf-8")
    if "## IOC Appendix" not in text:
        return []
    section = text.split("## IOC Appendix", 1)[1].split("\n## ", 1)[0].split("### ", 1)[0]
    return [m.replace("%60", chr(96)).replace("%7C", "|") for m in re.findall(r"^\| [A-Z0-9]+ \| `([^`]*)` \|", section, re.M)]


def evaluate(gold: Gold, db_path: Path, negatives: list[re.Pattern], draft: Path | None = None,
             cve_cache: Path | None = None, user_agent: str = "TrackerEval/1.0",
             funnel: Path | None = None) -> tuple[str, dict]:
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        runs = db.execute("SELECT * FROM runs WHERE grp=? ORDER BY id", (gold.group,)).fetchall()
        if not runs:
            raise ValueError(f"No runs for {gold.group} in {db_path}")
        run_ids = [r["id"] for r in runs]
        marks = ",".join("?" * len(run_ids))
        cols = {r[1] for r in db.execute("PRAGMA table_info(articles)")}
        body_col = "a.body" if "body" in cols else "NULL AS body"
        articles = db.execute(f"SELECT a.id,a.url,a.title,{body_col},s.name AS source FROM articles a "
                              f"JOIN sources s ON s.id=a.source WHERE a.run IN ({marks}) ORDER BY a.id",
                              run_ids).fetchall()
        iocs = db.execute(f"SELECT i.*, a.url FROM iocs i JOIN articles a ON a.id=i.article "
                          f"WHERE a.run IN ({marks})", run_ids).fetchall()
        problems = [p for r in runs for p in json.loads(r["errors"] or "[]")]
        claims = [c for r in runs for c in json.loads(r["claims"] or "[]")]
        # Score What's New as the draft shows it: passing mentions are listed there without a quote.
        reported, _ = arrange(db, gold.group, [c for c in claims if "urls" in c], articles)
        claims = reported + [c for c in claims if "urls" not in c]
        coverage = [c for r in runs for c in json.loads(r["coverage"] or "[]")]
        calls = sum(r["attempts"] or 0 for r in runs)
        flagged = sum(r["flagged_calls"] or 0 for r in runs)
        errors_by_kind = dict(db.execute(f"SELECT kind, COUNT(*) FROM model_errors WHERE run IN ({marks}) "
                                         f"GROUP BY kind", run_ids).fetchall())
        starts = [datetime.fromisoformat(r["started"]) for r in runs]
        ends = [datetime.fromisoformat(r["ended"]) for r in runs if r["ended"]]
        lookback = max((r["lookback_days"] or 0) for r in runs) if "lookback_days" in runs[0].keys() else 0

    # Recall and precision.
    story_of: dict[int, list[str]] = {}
    for a in articles:
        text = (a["title"] or "") + "\n" + (a["body"] or "")
        listed = [s.id for s in gold.stories if norm_url(a["url"]) in s.urls]
        # A hand label outranks a keyword match: the independent reviews of runs 47944104804 and
        # 47948563219 found explainers, restatements and articles quoting an earlier report credited
        # to gold stories only because they named the campaign. A labeled article counts for a story
        # only if the story lists its URL.
        label = gold.labels.get(norm_url(a["url"]))
        keyword = [s.id for s in gold.stories if s.id not in listed and s.matches("", text)]
        story_of[a["id"]] = listed + ([] if label is not None else keyword)
    kept_stories = {sid for ids in story_of.values() for sid in ids}
    rows, relevant, unlabeled, negative_hits = [], 0, [], []
    for a in articles:
        label = gold.labels.get(norm_url(a["url"]))
        neg = any(p.search(a["url"]) for p in negatives)
        if neg:
            negative_hits.append(a["url"])
        if story_of[a["id"]]:
            verdict = "gold: " + ", ".join(story_of[a["id"]])
            ok = not neg
        elif label is not None:
            ok = bool(label.get("relevant")) and not neg
            verdict = ("relevant" if ok else "NOT relevant") + (f" ({label.get('note')})" if label.get("note") else "")
        else:
            ok = False
            verdict = "UNLABELED (counted as not relevant until reviewed)"
            unlabeled.append(a["url"])
        relevant += ok
        rows.append((a["source"], a["title"], a["url"], verdict))

    # IOC integrity.
    body = {a["url"]: a["body"] for a in articles}
    verbatim = sum(1 for i in iocs if body.get(i["url"]) and i["raw"] in body[i["url"]])
    no_text = sum(1 for i in iocs if not body.get(i["url"]))
    cve_rows = [i for i in iocs if i["type"] == "cve"]
    cve_cache = cve_cache or db_path.with_name("eval-cves.json")
    known = json.loads(cve_cache.read_text()) if cve_cache.is_file() else {}
    missing_cves, unchecked = [], []
    for i in cve_rows:
        if i["value"] not in known:
            answer = cves.lookup(i["value"], user_agent)
            if answer is None:
                unchecked.append(i["value"])
                continue
            known[i["value"]] = answer
        if not known[i["value"]]:
            missing_cves.append(i["value"])
    cve_cache.write_text(json.dumps(known, indent=0, sort_keys=True))
    # Benign platforms may be stored (the report lists them as abused services) but must not
    # reach the draft's IOC table.
    benign = sorted({v for v in ioc_table(draft) if abused_service(v)})
    ioc_ok = (verbatim == len(iocs) and not missing_cves and not unchecked and not benign)

    # Model reliability.
    error_rate = flagged / calls if calls else 0.0
    lost = [p for p in problems if "two invalid model responses" in p]

    # What's New coverage: each kept gold story has a verified sentence from one of its articles.
    url_story = {a["url"]: story_of[a["id"]] for a in articles}
    # Stories store their cited sentences; older runs stored a flat list of {url, sentence}.
    cited = [x for c in claims for x in c.get("sentences", [c])]
    covered = {sid for c in cited for sid in url_story.get(c.get("url"), [])}
    draft_text = draft.read_text(encoding="utf-8") if draft and draft.is_file() else ""
    whats_new = draft_text.split("## What's New", 1)[1].split("\n## ", 1)[0] if "## What's New" in draft_text else ""
    # Headings alone don't show grouping: when the grouping step fails, every article still gets one.
    grouped = bool(re.search(r"^### ", whats_new, re.M)) and not any("story grouping" in p for p in problems)

    # Cost and time.
    runtime = (max(ends) - min(starts)).total_seconds() / 60 if ends else float("nan")
    brave = sum(c.get("requests", 0) for c in coverage if c.get("source") == "Brave Search")

    recall = len(kept_stories) / len(gold.stories) if gold.stories else 0.0
    precision = relevant / len(articles) if articles else 0.0
    result = {
        "recall": recall >= TARGETS["recall"],
        "precision": precision >= TARGETS["precision"] and not negative_hits,
        "ioc": ioc_ok,
        "model": error_rate < TARGETS["error_rate"] and not lost,
        "whats_new": bool(kept_stories) and kept_stories <= covered and grouped,
        "cost": runtime < TARGETS["runtime_min"] and brave <= TARGETS["brave"],
    }
    mark = lambda ok: "PASS" if ok else "FAIL"
    missed = [s for s in gold.stories if s.id not in kept_stories]
    out = [f"# Scorecard: {gold.group}", "",
           f"Database: `{db_path.name}` · runs: {len(runs)} · window: {lookback or '?'} days · "
           f"generated {datetime.now().isoformat(timespec='minutes')}", "",
           "| Check | Result | Value | Target |", "| --- | --- | --- | --- |",
           f"| Recall | {mark(result['recall'])} | {len(kept_stories)}/{len(gold.stories)} gold stories "
           f"({pct(len(kept_stories), len(gold.stories))}) | ≥ 80% |",
           f"| Precision | {mark(result['precision'])} | {relevant}/{len(articles)} kept articles relevant "
           f"({pct(relevant, len(articles))}); negatives kept: {len(negative_hits)}; unlabeled: {len(unlabeled)} | ≥ 90%, 0 negatives |",
           f"| IOC integrity | {mark(result['ioc'])} | {verbatim}/{len(iocs)} verbatim ({no_text} without stored text); "
           f"CVEs not in CVE list: {len(missing_cves)}; unchecked: {len(unchecked)}; benign platforms in IOC table: {len(benign)} | 100%, 0, 0 |",
           f"| Model errors | {mark(result['model'])} | {flagged}/{calls} calls rejected ({pct(flagged, calls)}); "
           f"articles lost to two invalid responses: {len(lost)} | < 15%, 0 lost |",
           f"| What's New | {mark(result['whats_new'])} | {len(kept_stories & covered)}/{len(kept_stories)} kept stories "
           f"have a verified sentence; grouped by story: {'yes' if grouped else 'no'} | all, grouped |",
           f"| Runtime & budget | {mark(result['cost'])} | {runtime:.1f} min; Brave requests: {brave}; "
           f"Gemini calls: {calls} | < 15 min, ≤ 20 Brave |", ""]
    out += ["## Gold stories", ""]
    for s in gold.stories:
        hits = [a["url"] for a in articles if s.id in story_of[a["id"]]]
        status = "kept" if hits else "MISSED"
        cov = " · in What's New" if s.id in covered else ""
        out.append(f"- **{s.id}** — {status}{cov}: {s.title}" + "".join(f"\n  - {u}" for u in hits))
    if missed and funnel and funnel.is_file():
        out += ["", "## Where missed gold stories died", ""]
        events = [json.loads(line) for line in funnel.read_text(encoding="utf-8").splitlines() if line.strip()]
        for s in missed:
            seen = [e for e in events if s.matches(e.get("url", ""), "")]
            if not seen:
                out.append(f"- **{s.id}**: never discovered (no source listed any of its URLs)")
            for e in seen[:4]:
                out.append(f"- **{s.id}**: `{e['url']}` stopped at **{e['stage']}** — {e.get('reason', '')}")
    out += ["", "## Kept articles", "", "| Source | Title | Verdict |", "| --- | --- | --- |"]
    out += [f"| {src} | [{(t or '')[:80].replace('|', '/')}]({u}) | {v} |" for src, t, u, v in rows]
    if negative_hits:
        out += ["", "## Negatives kept (must be zero)", ""] + [f"- {u}" for u in negative_hits]
    if missing_cves or unchecked or benign:
        out += ["", "## IOC problems", ""] + [f"- CVE not in list: {c}" for c in missing_cves] + \
               [f"- CVE unchecked: {c}" for c in unchecked] + [f"- Benign platform: {b}" for b in benign]
    out += ["", "## Model errors by kind", ""] + [f"- {k}: {n}" for k, n in sorted(errors_by_kind.items())]
    if lost:
        out += [""] + [f"- {p}" for p in lost]
    out += ["", "## Coverage", "", "| Source | Listed | Read | Matched | Errors |", "| --- | --- | --- | --- | --- |"]
    out += [f"| {c['source']} | {c['listed']} | {c['collected']} | {c['matched']} | {len(c['errors'])} |" for c in coverage]
    return "\n".join(out) + "\n", {**result, "recall_value": recall, "precision_value": precision,
                                   "error_rate": error_rate, "runtime_min": runtime, "brave": brave, "calls": calls}


def write_scorecard(text: str, out_dir: Path, group: str, day: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{day}-{slug(group)}.md"
    path.write_text(text, encoding="utf-8")
    return path
