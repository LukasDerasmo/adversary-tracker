"""Versioned SQLite storage. Each successful analysis and its evidence commit together."""
import sqlite3
from pathlib import Path

from .analysis import Analysis
from .collect import Article, Seen, title_key
from .indicators import Indicator

MIGRATIONS = ["""
CREATE TABLE sources (id INTEGER PRIMARY KEY, name TEXT NOT NULL, url TEXT UNIQUE NOT NULL);
CREATE TABLE runs (id INTEGER PRIMARY KEY, grp TEXT NOT NULL, day TEXT NOT NULL, started TEXT NOT NULL,
    ended TEXT, status TEXT NOT NULL DEFAULT 'running', collected INTEGER DEFAULT 0,
    kept INTEGER DEFAULT 0, attempts INTEGER DEFAULT 0, flagged_calls INTEGER DEFAULT 0, coverage TEXT DEFAULT '[]',
    errors TEXT DEFAULT '[]', claims TEXT DEFAULT '[]');
CREATE INDEX runs_by_day ON runs(grp, day);
CREATE TABLE articles (id INTEGER PRIMARY KEY, grp TEXT NOT NULL, run INTEGER REFERENCES runs,
    source INTEGER REFERENCES sources, url TEXT NOT NULL, entry_url TEXT NOT NULL, title TEXT NOT NULL,
    title_key TEXT NOT NULL, content_hash TEXT NOT NULL, published TEXT, text_origin TEXT NOT NULL,
    UNIQUE(grp, url), UNIQUE(grp, title_key), UNIQUE(grp, content_hash));
CREATE TABLE matches (article INTEGER REFERENCES articles, alias TEXT, PRIMARY KEY(article, alias));
CREATE TABLE iocs (article INTEGER REFERENCES articles, type TEXT, value TEXT, raw TEXT NOT NULL,
    offset INTEGER NOT NULL, PRIMARY KEY(article, type, value));
CREATE TABLE techniques (article INTEGER REFERENCES articles, id TEXT, name TEXT, quote TEXT,
    PRIMARY KEY(article, id));
CREATE TABLE summaries (article INTEGER PRIMARY KEY REFERENCES articles, analysis TEXT NOT NULL);
CREATE TABLE model_errors (id INTEGER PRIMARY KEY, run INTEGER REFERENCES runs, kind TEXT NOT NULL,
    url TEXT NOT NULL, detail TEXT NOT NULL);
""", """
ALTER TABLE runs ADD COLUMN lookback_days INTEGER;
""", """
ALTER TABLE articles ADD COLUMN body TEXT;
""", """
CREATE TABLE terms (grp TEXT NOT NULL, term TEXT NOT NULL, origin TEXT NOT NULL, provenance TEXT NOT NULL,
    added TEXT NOT NULL, PRIMARY KEY(grp, term));
"""]


def connect(path: Path, readonly: bool = False) -> sqlite3.Connection:
    if readonly:
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(path, timeout=60)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    version = db.execute("PRAGMA user_version").fetchone()[0]
    # Read-only callers (dry runs, report rebuilds) can't migrate; older layouts only lack new columns.
    if version > len(MIGRATIONS) or (readonly and version < 1):
        db.close()
        raise RuntimeError("Database schema does not match this Tracker version.")
    for i, sql in enumerate([] if readonly else MIGRATIONS[version:], version + 1):
        db.executescript(f"BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version={i};\nCOMMIT;")
    return db


def seen_articles(db: sqlite3.Connection, group: str) -> Seen:
    seen = Seen()
    for row in db.execute("SELECT url,entry_url,title_key,content_hash FROM articles WHERE grp=?", (group,)):
        seen.urls.update((row["url"], row["entry_url"]))
        seen.titles.add(row["title_key"])
        seen.hashes.add(row["content_hash"])
    return seen


def save_article(db: sqlite3.Connection, run: int, group: str, article: Article, source_id: int,
                 result: Analysis, indicators: list[Indicator], catalog: dict[str, str]) -> None:
    # The source text is stored so every quote and indicator can be re-verified later.
    cursor = db.execute("""INSERT INTO articles(grp,run,source,url,entry_url,title,title_key,content_hash,published,
        text_origin,body) VALUES (?,?,?,?,?,?,?,?,?,?,?)""", (group, run, source_id, article.url, article.entry_url,
        article.title, title_key(article.title), article.digest, article.published, article.text_origin, article.body))
    key = cursor.lastrowid
    db.executemany("INSERT INTO matches VALUES (?,?)", [(key, name) for name in article.aliases])
    db.executemany("INSERT INTO iocs VALUES (?,?,?,?,?)",
                   [(key, i.kind, i.value, i.raw, i.start) for i in indicators])
    db.executemany("INSERT INTO techniques VALUES (?,?,?,?)",
                   [(key, t.id, catalog[t.id], t.quote) for t in result.techniques])
    db.execute("INSERT INTO summaries VALUES (?,?)", (key, result.model_dump_json()))
