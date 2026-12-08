import json
from concurrent.futures import ThreadPoolExecutor
import logging
from contextlib import closing
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import cves, discovery, store, terms
from .analysis import Ask, analyze, gemini, load_catalog, rollup, sentences, stale_event
from .collect import Seen, collect, funnel_events, note, passing_mention
from .config import Config
from .http import Reader
from .indicators import extract
from .report import render, write_report

log = logging.getLogger(__name__)


def indicators(cfg: Config, article):
    # Links to any configured publisher are citations of other reporting, not indicators.
    references = {host for source in cfg.sources for host in source.hosts if host}
    return cves.verified(extract(article.body, article.url, references), cfg.attack_cache.with_name("cves.json"),
                         cfg.user_agent)


def write_funnel(cfg: Config, day: str) -> Path:
    """One JSON line per candidate URL and stage, next to the database (not committed)."""
    path = cfg.database.with_name(f"funnel-{day}.jsonl")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(e) + "\n" for e in funnel_events), encoding="utf-8")
    return path


def run(cfg: Config, dry: bool = False, *, reader: Reader | None = None, ask: Ask | None = None,
        now: datetime | None = None) -> Path | None:
    now = now or datetime.now(UTC)
    day = now.date().isoformat()
    reader = reader or Reader(cfg)
    names = [cfg.group_name, *cfg.aliases]
    try:
        if dry:
            seen, learned = Seen(), terms.from_cache(cfg.attack_cache, names)
            if cfg.database.is_file():
                with closing(store.connect(cfg.database, readonly=True)) as db:
                    seen = store.seen_articles(db, cfg.group_name)
                    if db.execute("PRAGMA user_version").fetchone()[0] >= 4:
                        learned.update(terms.stored(db, cfg.group_name))
            articles, _ = collect(cfg, reader, seen, now, learned)
            for a in articles:
                log.info("Would retain %s | aliases=%s | IOCs=%s", a.url, ", ".join(a.aliases),
                         [(i.kind, i.value) for i in indicators(cfg, a)])
            log.info("Dry run complete: %d new matches. No model calls or database writes.", len(articles))
            return None

        with closing(store.connect(cfg.database)) as db, db:
            # Serialize runs so two collectors cannot both pay to analyze the same article.
            db.execute("BEGIN IMMEDIATE")
            key = db.execute("INSERT INTO runs(grp,day,started,lookback_days) VALUES (?,?,?,?)",
                             (cfg.group_name, day, now.isoformat(), cfg.lookback_days)).lastrowid
            for source in cfg.sources:
                db.execute("INSERT INTO sources(name,url) VALUES (?,?) ON CONFLICT(url) DO UPDATE SET name=excluded.name",
                           (source.name, source.url))
            db.execute("INSERT OR IGNORE INTO sources(name,url) VALUES (?,?)", (discovery.NAME, discovery.ENDPOINT))
            sources = {s["name"]: s["id"] for s in db.execute("SELECT id,name FROM sources ORDER BY id")}
            try:
                # Load (or refresh) ATT&CK before collecting, so even a first run has learned terms.
                load_catalog(cfg)
            except RuntimeError as exc:
                log.warning("%s Collecting with stored learned terms only.", exc)
            learned = {**terms.from_cache(cfg.attack_cache, names), **terms.stored(db, cfg.group_name)}
            log.info("Learned terms in use: %d", len(learned))
            articles, coverage = collect(cfg, reader, store.seen_articles(db, cfg.group_name), now, learned)
            kept: list[dict] = []
            problems: list[str] = []
            claims = []
            calls = 0
            bad_calls: set[int] = set()

            def record(kind: str, url: str, detail: str) -> None:
                db.execute("INSERT INTO model_errors(run,kind,url,detail) VALUES (?,?,?,?)",
                           (key, kind, url, detail))
                log.warning("Model output rejected | %s | %s | %s", kind, url, detail)

            def issue(kind: str, url: str, detail: str) -> None:
                bad_calls.add(calls)
                record(kind, url, detail)

            def counted(system: str, payload: str, schema=None) -> str:
                nonlocal calls
                calls += 1
                return model(system, payload, schema)

            def analyze_one(article):
                """Runs in a worker thread: model calls only. Issues are written by the main thread."""
                tally = {"calls": 0, "bad": set(), "issues": []}
                def ask_counted(system: str, payload: str, schema=None) -> str:
                    tally["calls"] += 1
                    return model(system, payload, schema)
                def note_issue(kind: str, url: str, detail: str) -> None:
                    tally["bad"].add(tally["calls"])
                    tally["issues"].append((kind, url, detail))
                try:
                    result = analyze(article, cfg, ask_counted, catalog, note_issue)
                    # Search hits and learned-term-only matches are kept only if a second, independent
                    # reading agrees they are about the group: one reading's verdict on the same page
                    # flipped between runs (Latin Times: rejected in 47944104804, kept in 47948563219).
                    if result and result.about_group and (article.source == discovery.NAME or not article.aliases):
                        second = analyze(article, cfg, ask_counted, catalog, note_issue)
                        if second is not None and not second.about_group:
                            result = result.model_copy(update={
                                "about_group": False, "event": "second reading: " + second.event,
                                "reason": second.reason})
                    return tally, result, None
                except RuntimeError as exc:
                    return tally, None, exc

            failed = False
            if articles:
                try:
                    model = ask or gemini(cfg)
                    catalog = load_catalog(cfg)
                    usable = []
                    for article in articles:
                        if not sentences(article.body[:cfg.max_chars_per_article]):
                            # Nothing a summary could cite, e.g. a page of links or a video embed.
                            problems.append(f"Skipped an article with no complete sentences in its text: {article.url}")
                            note(article.source, article.url, "analysis-failed", "no complete sentences")
                        else:
                            usable.append(article)
                    # A few articles at a time: each call waits on the model, not on this machine.
                    with ThreadPoolExecutor(max_workers=cfg.model_workers) as pool:
                        outcomes = list(pool.map(analyze_one, usable))
                    for article, (tally, result, error) in zip(usable, outcomes):
                        bad_calls.update(calls + n for n in tally["bad"])
                        calls += tally["calls"]
                        for item in tally["issues"]:
                            record(*item)
                        if error:
                            raise error
                        if not result:
                            problems.append(f"Skipped an article after two invalid model responses: {article.url}")
                            note(article.source, article.url, "analysis-failed", "two invalid model responses")
                            continue
                        # Configured publishers are curated security sources and a named alias there has
                        # held up in every eval. Search hits and learned-term-only matches come from anywhere,
                        # so they must be recent reporting in which the group is an actor.
                        gated = article.source == discovery.NAME or not article.aliases
                        stale = gated and stale_event(result.event, (now - timedelta(days=cfg.lookback_days)).date())
                        passing = bool(gated and article.aliases and passing_mention(
                            article.title + "\n" + article.body, article.aliases))
                        if gated and (not result.about_group or stale or passing):
                            note(article.source, article.url, "relevance-gate",
                                 ("dated before the window: " if stale else "")
                                 + ("group named only in one late passage: " if passing else "")
                                 + "main event: " + (result.event or "?") + " | group: " + (result.reason or "?"))
                            continue
                        note(article.source, article.url, "kept", f"{len(result.summary)} verified sentences")
                        # Indicators in an article where the group is one actor among several, or
                        # background, belong to the others (run 47944104804: Kyber ransomware hashes).
                        store.save_article(db, key, cfg.group_name, article, sources[article.source],
                                           result, indicators(cfg, article) if result.main else [], catalog)
                        kept.append({"url": article.url, "title": article.title, "cluster": result.cluster,
                                     "summary": result.summary})
                    # Remember the group's own malware and campaign names, and cluster names its kept
                    # articles used, with where each came from.
                    terms.save(db, cfg.group_name, terms.from_cache(cfg.attack_cache, names), "attack")
                    terms.save(db, cfg.group_name, terms.from_clusters(kept, names), "kept-article")
                    if kept:
                        claims, grouped = rollup(counted, kept, issue)
                        if not grouped:
                            problems.append("The story grouping could not be verified; each article is listed on its own.")
                except RuntimeError as exc:
                    problems.append(str(exc))
                    failed = True
            if not any(c.listed or (c.source != discovery.NAME and not c.errors) for c in coverage):
                problems.append("Every configured publisher was unavailable.")
                failed = True
            db.execute("""UPDATE runs SET ended=?,status=?,collected=?,kept=?,coverage=?,errors=?,
                          claims=?,attempts=?,flagged_calls=? WHERE id=?""",
                       (datetime.now(UTC).isoformat(), "failed" if failed else ("partial" if problems or
                        any(c.errors for c in coverage) else "ok"), sum(c.collected for c in coverage),
                        len(kept), json.dumps([asdict(c) for c in coverage]), json.dumps(problems),
                        json.dumps(claims), calls, len(bad_calls), key))
            content = render(db, cfg.group_name, day)
            write_funnel(cfg, day)
        # The database is durable before the file is written. 'report' can recover the draft.
        path = write_report(cfg, day, content)
        log.info("Draft written: %s", path)
        if failed:
            raise RuntimeError(" ".join(problems))
        return path
    finally:
        reader.session.close()
