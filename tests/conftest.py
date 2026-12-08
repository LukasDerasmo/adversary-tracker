import json
import socket
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from tracker.config import Source, read_config
from tracker.http import FetchError, Page

URL = "https://bulletin.test/training"
DATE = datetime(2026, 12, 6, 18, tzinfo=UTC)
# Synthetic offline training data. No live intelligence is asserted.
SENTENCES = [
    "The exercise used the name Volt Typhoon for a fictional incident.",
    "The fictional analyst reviewed a system inventory.",
    "The training team recorded its observations in a worksheet.",
]
BODY = " ".join(SENTENCES) + " Training strings: hxxps://indicator[.]net/path and CVE-2024-12345."
HTML = f"<main><h1>Training fixture</h1><p>{BODY}</p></main>".encode()
BUNDLE = {"objects": [{"type": "attack-pattern", "name": "System Information Discovery",
                       "external_references": [{"source_name": "mitre-attack", "external_id": "T1082"}]}]}
ICS_BUNDLE = {"objects": [{"type": "attack-pattern", "name": "Internet Accessible Device",
                           "external_references": [{"source_name": "mitre-attack", "external_id": "T0883"}]}]}


class FakeReader:
    def __init__(self, mapping):
        self.mapping = mapping
        self.session = SimpleNamespace(close=lambda: None)
        self.visited = []

    def get(self, url, hosts):
        self.visited.append(url)
        if url not in self.mapping:
            raise FetchError("fixture simulates HTTP 503")
        return Page(url, self.mapping[url], 200)


def article_json():
    return {"summary": list(SENTENCES), "sectors": [], "countries": [],
            "activity": [{"value": "reviewed a system inventory", "quote": SENTENCES[1]}],
            "techniques": [{"id": "T1082", "quote": SENTENCES[1]},
                           {"id": "T9999", "quote": SENTENCES[1]}]}


def fake_ask(system, payload):
    if "source_text" in json.loads(payload):
        return json.dumps(article_json())
    return json.dumps({"claims": [{"url": URL, "sentence": SENTENCES[0]}]})


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def blocked(*args, **kwargs):
        pytest.fail("Unexpected network access in an offline test")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.delenv("BRAVE_SEARCH_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    # Treat every CVE as published unless a test says otherwise.
    from tracker import cves
    monkeypatch.setattr(cves, "lookup", lambda cve, user_agent: True)


@pytest.fixture
def cfg(tmp_path):
    result = read_config(Path(__file__).resolve().parents[1] / "config.yaml")
    # The dashboard edits these terms in config.yaml; pin the ones the fixtures mention
    # so tests don't break whenever someone tracks a different group.
    result.group_name = "Volt Typhoon"
    result.aliases = ["Volt Typhoon", "DEV-0391", "UNC3236"]
    result.database = tmp_path / "data/tracker.db"
    result.draft_directory = tmp_path / "reports/drafts"
    result.attack_cache = tmp_path / "attack.json"
    result.attack_cache.write_text(json.dumps(BUNDLE))
    result.attack_cache.with_name("ics-attack.json").write_text(json.dumps(ICS_BUNDLE))
    result.sources = [Source(name="Unavailable publisher", url="https://unavailable.test/rss"),
                      Source(name="Training publisher", url=URL, kind="article")]
    return result


@pytest.fixture
def reader():
    return FakeReader({URL: HTML})
