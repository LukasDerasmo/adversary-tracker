import json

import pytest

from tracker import cves
from tracker.evaluate import evaluate, load_gold, load_negatives, norm_url
from tracker.indicators import abused_service
from tracker.pipeline import run
from conftest import DATE, URL, fake_ask


def gold_file(tmp_path, extra=""):
    path = tmp_path / "gold.yaml"
    path.write_text(f"""
group: Volt Typhoon
aliases: ["DEV-0391"]
stories:
  - id: fixture
    title: Training fixture story
    status: confirmed
    primary: {{url: {URL}, publisher: Bulletin, date: 2026-12-05}}
    match_any: []
  - id: never-found
    title: A story the run did not collect
    status: confirmed
    primary: {{url: https://elsewhere.test/story, publisher: Other, date: 2026-12-01}}
    match_any: [["NoSuchCampaignName"]]
  - id: unconfirmed-story
    title: Not counted
    status: unconfirmed
{extra}""", encoding="utf-8")
    return path


def test_scorecard_from_a_real_run(cfg, reader, tmp_path, monkeypatch):
    monkeypatch.setattr(cves, "lookup", lambda cve, ua: True)
    draft = run(cfg, ask=fake_ask, reader=reader, now=DATE)
    funnel = cfg.database.with_name(f"funnel-{DATE.date()}.jsonl")
    events = [json.loads(line) for line in funnel.read_text().splitlines()]
    assert [e["stage"] for e in events if e["url"] == URL][-2:] == ["matched", "kept"]
    negatives = tmp_path / "neg.yaml"
    negatives.write_text('negatives:\n  - {pattern: "wikipedia\\\\.org/"}\n')
    text, result = evaluate(load_gold(gold_file(tmp_path)), cfg.database, load_negatives(negatives), draft,
                            funnel=funnel)
    assert "| Recall | FAIL | 1/2 gold stories (50%)" in text
    assert result["precision_value"] == 1.0 and result["precision"]
    assert result["ioc"]  # every stored IOC is verbatim in the stored article text
    assert "never-found**: never discovered" in text
    assert result["brave"] == 0 and result["calls"] == 2


def test_unlabeled_and_negative_articles_fail_precision(cfg, reader, tmp_path, monkeypatch):
    monkeypatch.setattr(cves, "lookup", lambda cve, ua: True)
    run(cfg, ask=fake_ask, reader=reader, now=DATE)
    gold = load_gold(gold_file(tmp_path))
    gold.stories = [s for s in gold.stories if s.id != "fixture"]
    negatives = tmp_path / "neg.yaml"
    negatives.write_text('negatives:\n  - {pattern: "bulletin\\\\.test/"}\n')
    text, result = evaluate(gold, cfg.database, load_negatives(negatives))
    assert not result["precision"] and "negatives kept: 1" in text


def test_a_failed_grouping_step_fails_whats_new(cfg, reader, tmp_path, monkeypatch):
    # Run 47944104804: grouping hit HTTP 400, each article got its own heading, and the old check passed.
    from tracker.analysis import Stories
    monkeypatch.setattr(cves, "lookup", lambda cve, ua: True)
    def ask(system, payload, schema=None):
        if schema is Stories:
            raise RuntimeError("Gemini API returned HTTP 400.")
        return fake_ask(system, payload, schema)
    draft = run(cfg, ask=ask, reader=reader, now=DATE)
    text, result = evaluate(load_gold(gold_file(tmp_path)), cfg.database, [], draft)
    assert "grouped by story: no" in text and not result["whats_new"]


def test_labels_count_as_relevant(cfg, reader, tmp_path, monkeypatch):
    monkeypatch.setattr(cves, "lookup", lambda cve, ua: True)
    run(cfg, ask=fake_ask, reader=reader, now=DATE)
    path = gold_file(tmp_path, f"labels:\n  - {{url: {URL}, relevant: true, note: checked by hand}}\n")
    gold = load_gold(path)
    gold.stories = [s for s in gold.stories if s.id != "fixture"]
    _, result = evaluate(gold, cfg.database, [])
    assert result["precision_value"] == 1.0


@pytest.mark.parametrize("value,expected", [
    ("api[.]github[.]com", True), ("hxxps://upload[.]gofile[.]io/uploadFile", True), ("webhook[.]site", True),
    ("raw.githubusercontent.com", True), ("evil-github[.]com", False), ("manybot[.]io", False),
    ("41[.]216[.]188[.]11", False)])
def test_abused_services(value, expected):
    assert abused_service(value) is expected


def test_norm_url():
    assert norm_url("https://www.Example.com/a/b/") == norm_url("http://example.com/a/b")


def test_abused_services_are_listed_outside_the_ioc_table(cfg, tmp_path):
    from conftest import BODY, DATE, FakeReader
    from tracker.evaluate import ioc_table
    html = f"<main><h1>Training fixture</h1><p>{BODY} It pulled code from hxxps://raw[.]githubusercontent[.]com/x/y today.</p></main>"
    draft = run(cfg, ask=fake_ask, reader=FakeReader({URL: html.encode()}), now=DATE)
    table = ioc_table(draft)
    assert "hxxps://indicator[.]net/path" in table and not any("github" in v for v in table)
    abused = draft.read_text(encoding="utf-8").split("### Abused services", 1)[1].split("\n## ", 1)[0]
    assert "`hxxps://raw[.]githubusercontent[.]com/x/y`" in abused
    _, result = evaluate(load_gold(gold_file(tmp_path)), cfg.database, [], draft)
    assert result["ioc"]


def test_a_label_outranks_a_keyword_match_but_not_a_listed_url(cfg, reader, tmp_path, monkeypatch):
    monkeypatch.setattr(cves, "lookup", lambda cve, ua: True)
    run(cfg, ask=fake_ask, reader=reader, now=DATE)
    keyword = ("  - id: keyword-only\n    title: Matched by name only\n    status: confirmed\n"
               "    primary: {url: https://elsewhere.test/k, publisher: Other, date: 2026-12-01}\n"
               "    match_any: [[\"Volt Typhoon\"]]\n")
    label = f"labels:\n  - {{url: {URL}, relevant: false, note: explainer}}\n"
    # The fixture story lists the URL, so it still counts; the keyword-only story does not.
    text, _ = evaluate(load_gold(gold_file(tmp_path, keyword + label)), cfg.database, [])
    assert "| gold: fixture |" in text and "keyword-only** — MISSED" in text
    text, _ = evaluate(load_gold(gold_file(tmp_path, keyword)), cfg.database, [])
    assert "| gold: fixture, keyword-only |" in text
