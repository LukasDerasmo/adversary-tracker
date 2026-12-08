from contextlib import closing
import hashlib
import json
import re
import sqlite3
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml

from tracker import analysis
from tracker.collect import Seen, collect
from tracker.config import Source
from tracker.http import FetchError, Page, Reader
from tracker.pipeline import run
from tracker.report import render
from tracker.store import connect
from conftest import BODY, DATE, HTML, SENTENCES, URL, FakeReader, article_json, fake_ask


def test_full_draft_and_persistent_dedupe(cfg, reader):
    path = run(cfg, ask=fake_ask, reader=reader, now=DATE)
    text = path.read_text(encoding="utf-8")
    front = yaml.safe_load(text.split("---", 2)[1])
    assert set(front) == {"title", "date", "summary", "tags", "draft"} and front["draft"] is True
    assert re.findall(r"^## (.+)$", text, re.M) == ["Bottom Line Up Front", "Key Judgments", "What's New This Week",
                                                   "Outlook", "IOC Appendix", "Sources", "AI Note"]
    assert text.count("[ANALYST WRITES]") == 4
    assert "Confidence scale — low / moderate / high." in text
    assert f"Covers articles published in the {cfg.lookback_days} days before {DATE.date()}." in text
    claim = next(line for line in text.splitlines() if line.startswith("- “"))
    assert SENTENCES[0] in claim and URL in claim
    assert "### Volt Typhoon" in text and "ATT&CK: T1082 · IOCs: 2" in text
    bluf = text.split("## Bottom Line Up Front", 1)[1].split("## Key Judgments", 1)[0]
    assert "Auto-filled" in bluf and f"- Volt Typhoon: “{SENTENCES[0]}”" in bluf and "[ANALYST WRITES]" in bluf
    assert "T1082" in text and "T9999" not in text
    assert "Model errors: 1" in text and "Technique IDs dropped: 1" in text
    with closing(connect(cfg.database, True)) as db:
        assert render(db, cfg.group_name, DATE.date().isoformat()) == text
        assert db.execute("SELECT COUNT(*) FROM matches").fetchone()[0] == 1
        assert db.execute("SELECT detail FROM model_errors").fetchone()[0] == "T9999"
        assert db.execute("SELECT quote FROM techniques").fetchone()[0] in BODY
        assert all(i["raw"] in BODY for i in db.execute("SELECT raw FROM iocs"))
        cov = json.loads(db.execute("SELECT coverage FROM runs").fetchone()[0])
        assert cov[0]["errors"] and cov[1]["matched"] == 1
    reader.visited.clear()
    run(cfg, reader=reader, now=DATE, ask=lambda *_: pytest.fail("duplicate model call"))
    assert URL not in reader.visited
    with closing(connect(cfg.database, True)) as db:
        assert db.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 1
        assert db.execute("SELECT SUM(flagged_calls),SUM(attempts) FROM runs").fetchone()[:] == (1, 2)


def test_dry_run_empty_and_existing_db(cfg, reader):
    run(cfg, dry=True, reader=reader, now=DATE)
    assert not cfg.database.exists() and not cfg.draft_directory.exists()
    run(cfg, ask=fake_ask, reader=reader, now=DATE)
    before = hashlib.sha256(cfg.database.read_bytes()).digest()
    run(cfg, dry=True, reader=reader, now=DATE)
    assert before == hashlib.sha256(cfg.database.read_bytes()).digest()


def test_config_only_group_change(cfg, reader):
    cfg.group_name, cfg.aliases = "Different group", ["fictional analyst"]
    run(cfg, reader=reader, ask=fake_ask, now=DATE)
    with closing(connect(cfg.database, True)) as db:
        assert db.execute("SELECT grp FROM articles").fetchone()[0] == cfg.group_name
        assert db.execute("SELECT alias FROM matches").fetchone()[0] == cfg.aliases[0]


def test_no_matches_needs_no_key_and_writes_draft(cfg, reader):
    cfg.group_name, cfg.aliases = "Absent", []
    path = run(cfg, reader=reader, now=DATE)
    assert "Quiet this week: no new reporting on Absent was found in the 1 sources" in path.read_text(encoding="utf-8")
    assert "Incomplete source coverage" in path.read_text(encoding="utf-8")


def test_missing_key_is_recoverable(cfg, reader):
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY"):
        run(cfg, reader=reader, now=DATE)
    run(cfg, reader=reader, ask=fake_ask, now=DATE)
    with closing(connect(cfg.database, True)) as db:
        assert db.execute("SELECT kept FROM runs ORDER BY id").fetchall()[1][0] == 1


def test_bad_feed_then_page_body_only_match(cfg):
    root = "https://bulletin.test/index"
    cfg.sources = [Source(name="junk", url="https://broken.test/feed"),
                   Source(name="list", url=root, kind="page", link_selector="article a")]
    reader = FakeReader({"https://broken.test/feed": b"<html>not RSS</html>",
                         root: b'<article><a href="/training">Neutral label</a></article>', URL: HTML})
    kept, coverage = collect(cfg, reader, Seen(), DATE)
    assert coverage[0].errors and kept[0].aliases == ["Volt Typhoon"]


def test_robots_redirect_gate(cfg, monkeypatch):
    reader = Reader(cfg)
    host = "https://bulletin.test"
    pages = {host + "/robots.txt": Page("", b"User-agent: *\nDisallow: /private\n", 200),
             host + "/public": Page("", b"", 302, "/private")}
    calls = []
    def request(url, delay):
        calls.append(url)
        return pages[url]
    monkeypatch.setattr(reader, "request", request)
    with pytest.raises(FetchError, match="robots"):
        reader.get(host+"/public", {"bulletin.test"})
    assert calls == [host+"/robots.txt", host+"/public"]
    with pytest.raises(FetchError, match="outside"):
        reader.get("file:///etc/passwd", {"bulletin.test"})


def test_gemini_sdk_uses_env_and_hides_error_details(cfg, monkeypatch, caplog):
    marker = "offline-test-marker"
    monkeypatch.setenv("GEMINI_API_KEY", marker)
    client = MagicMock()
    sdk = MagicMock(return_value=client)
    monkeypatch.setattr(analysis.genai, "Client", sdk)
    request = client.__enter__.return_value.models.generate_content
    request.return_value = SimpleNamespace(text="{}")
    ask = analysis.gemini(cfg)
    assert ask("system", "body", analysis.Selection) == "{}"
    assert sdk.call_args.kwargs["api_key"] == marker
    assert request.call_args.kwargs["model"] == cfg.model
    schema = request.call_args.kwargs["config"].response_json_schema
    assert "summary" in schema["properties"] and request.call_args.kwargs["config"].response_mime_type == "application/json"
    request.side_effect = OSError(marker)
    with pytest.raises(RuntimeError) as exc:
        ask("system", "body")
    assert marker not in str(exc.value) + caplog.text


def test_workflow_triggers():
    from pathlib import Path
    path = Path(__file__).resolve().parents[1] / ".github/workflows/weekly.yml"
    workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert workflow["on"]["schedule"] == [{"cron": "0 13 * * 1"}]
    rerun = workflow["on"]["workflow_dispatch"]["inputs"]["force_rerun"]
    assert rerun["type"] == "boolean"
    assert rerun["default"] == "false"
    assert workflow["concurrency"] == {"group": "tracker-weekly", "cancel-in-progress": "false"}


def test_relevance_gate_applies_to_learned_term_and_search_matches(cfg, reader, monkeypatch):
    from conftest import article_json
    from tracker import terms
    from tracker.collect import funnel_events
    def ask(system, payload, schema=None):
        return json.dumps(dict(article_json(), role="background or example only", reason=2))
    # A configured publisher naming an alias is kept; the model's role is recorded, not used as a gate.
    run(cfg, reader=reader, ask=ask, now=DATE)
    with closing(connect(cfg.database, True)) as db:
        assert db.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 1
    # The same text reached only through a learned term must pass the gate, and doesn't.
    cfg.database = cfg.database.with_name("other.db")
    cfg.aliases = ["Not In The Text"]
    cfg.group_name = "Absent Group"
    monkeypatch.setattr(terms, "from_cache", lambda path, names: {"fictional analyst": "test provenance"})
    path = run(cfg, reader=reader, ask=ask, now=DATE)
    assert any(e["stage"] == "relevance-gate" and SENTENCES[1] in e["reason"] for e in funnel_events)
    with closing(connect(cfg.database, True)) as db:
        assert db.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 0
        assert db.execute("SELECT provenance FROM terms WHERE term='fictional analyst'").fetchone()[0] == "test provenance"
    assert "Quiet this week" in path.read_text(encoding="utf-8")


def test_parallel_analysis_counts_calls_and_rejections(cfg):
    from conftest import fake_ask
    from tracker.config import Source
    second = URL + "/second"
    cfg.sources = [Source(name="Training publisher", url=URL, kind="article"),
                   Source(name="Second publisher", url=second, kind="article")]
    page = HTML.replace(b"Training fixture", b"Second fixture")
    first_try = {"Second fixture": True}
    def ask(system, payload, schema=None):
        data = json.loads(payload)
        if data.get("title") == "Second fixture" and first_try.pop("Second fixture", False):
            return "{}"  # one invalid response, then a valid one
        return fake_ask(system, payload, schema)
    run(cfg, reader=FakeReader({URL: HTML, second: page}), ask=ask, now=DATE)
    with closing(connect(cfg.database, True)) as db:
        # 2 articles (one retried) + 1 grouping call = 4 calls; flagged: the invalid response and
        # one dropped technique ID per article.
        assert db.execute("SELECT attempts, flagged_calls, kept FROM runs").fetchone()[:] == (4, 3, 2)


@pytest.mark.parametrize("role,expected", [("main actor", True), ("one of several actors in the reported event", False)])
def test_indicators_are_kept_only_where_the_group_is_the_main_actor(cfg, reader, role, expected):
    def ask(system, payload, schema=None):
        if "sentences" in json.loads(payload):
            return json.dumps(dict(article_json(), role=role))
        return fake_ask(system, payload, schema)
    run(cfg, ask=ask, reader=reader, now=DATE)
    db = sqlite3.connect(cfg.database)
    assert bool(db.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]) is expected


@pytest.mark.parametrize("second_role,kept", [("main actor", 1), ("background or example only", 0)])
def test_a_gated_article_needs_a_second_reading_to_agree(cfg, reader, monkeypatch, second_role, kept):
    from tracker import terms
    readings = []
    def ask(system, payload, schema=None):
        if "sentences" not in json.loads(payload):
            return fake_ask(system, payload, schema)
        readings.append(payload)
        role = "main actor" if len(readings) == 1 else second_role
        return json.dumps(dict(article_json(), role=role))
    cfg.aliases, cfg.group_name = ["Not In The Text"], "Absent Group"
    monkeypatch.setattr(terms, "from_cache", lambda path, names: {"fictional analyst": "test provenance"})
    run(cfg, reader=reader, ask=ask, now=DATE)
    with closing(connect(cfg.database, True)) as db:
        assert db.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == kept
    assert len(readings) == 2


def test_a_configured_source_naming_an_alias_gets_one_reading(cfg, reader):
    readings = []
    def ask(system, payload, schema=None):
        if "sentences" in json.loads(payload):
            readings.append(payload)
        return fake_ask(system, payload, schema)
    run(cfg, reader=reader, ask=ask, now=DATE)
    assert len(readings) == 1


def test_a_story_whose_summary_never_names_the_group_is_a_passing_mention(cfg, reader):
    def ask(system, payload, schema=None):
        if "sentences" in json.loads(payload):
            return json.dumps(dict(article_json(), summary=[2, 3]))  # sentence 1 is the one naming the group
        return fake_ask(system, payload, schema)
    text = run(cfg, ask=ask, reader=reader, now=DATE).read_text(encoding="utf-8")
    whats_new = text.split("## What's New", 1)[1].split("\n## ", 1)[0]
    assert "### Mentioned in passing" in whats_new and "### Volt Typhoon" not in whats_new
    assert "T1082" not in text.split("## Outlook", 1)[0].split("## What's New", 1)[1]  # its techniques stay out too
    assert "Auto-filled" not in text
    assert "| — | No candidate indicators | — |" in text  # and so do its indicators


def test_stored_indicators_are_filtered_again_when_drawn(cfg, reader):
    # A same-day rerun draws rows an earlier run saved; filters added since must still apply.
    run(cfg, ask=fake_ask, reader=reader, now=DATE)
    with closing(connect(cfg.database)) as db, db:
        article = db.execute("SELECT id FROM articles").fetchone()[0]
        db.executemany("INSERT INTO iocs VALUES (?,?,?,?,?)", [
            (article, "domain", "mempool[.]space", "mempool.space", 0),
            (article, "url", "hxxps://en[.]coinotag[.]com/x", "https://en.coinotag.com/x", 0)])
        text = render(db, cfg.group_name, DATE.date().isoformat())
    table = text.split("## IOC Appendix", 1)[1].split("## Sources", 1)[0]
    assert "mempool" not in table and "coinotag" not in table and len([r for r in table.splitlines() if r.startswith("| ")]) == 4  # header, rule, 2 kept


def test_a_story_leads_with_a_sentence_naming_the_group(cfg, reader):
    def ask(system, payload, schema=None):
        if "sentences" in json.loads(payload):
            return json.dumps(dict(article_json(), summary=[2, 3, 1]))
        return fake_ask(system, payload, schema)  # the grouping highlights summary sentence 1: SENTENCES[1]
    text = run(cfg, ask=ask, reader=reader, now=DATE).read_text(encoding="utf-8")
    bluf = text.split("## Bottom Line Up Front", 1)[1].split("## Key Judgments", 1)[0]
    story = text.split("### Volt Typhoon", 1)[1]
    assert SENTENCES[0] in bluf and SENTENCES[1] not in bluf
    assert story.index(SENTENCES[0]) < story.index(SENTENCES[1])


@pytest.mark.parametrize("technique_sentence,listed", [(2, False), (1, True)])
def test_techniques_need_the_group_as_actor(cfg, reader, technique_sentence, listed):
    # Sentence 1 names Volt Typhoon; sentence 2 doesn't. The group is one of several actors, so only a
    # technique quoted from a sentence naming it is the group's own.
    def ask(system, payload, schema=None):
        if "sentences" in json.loads(payload):
            return json.dumps(dict(article_json(), role="one of several actors in the reported event",
                                   techniques=[{"id": "T1082", "sentence": technique_sentence}]))
        return fake_ask(system, payload, schema)
    text = run(cfg, ask=ask, reader=reader, now=DATE).read_text(encoding="utf-8")
    table = text.split("| ID | Name | Sources |", 1)[1].split("## Outlook", 1)[0]
    assert ("| T1082 | System Information Discovery |" in table) is listed


@pytest.mark.parametrize("title,clean", [
    ("Binance heist: Inside an OpenCTI investigation graph | Filigran", "Binance heist: Inside an OpenCTI investigation graph"),
    ("US seizes North Korean infrastructure - The Record", "US seizes North Korean infrastructure"),
    ("Kim Jong-un is counting on us not to flinch", "Kim Jong-un is counting on us not to flinch")])
def test_site_names_are_stripped_from_titles(title, clean):
    from tracker.report import clean_title
    assert clean_title(title) == clean
