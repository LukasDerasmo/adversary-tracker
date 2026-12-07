from datetime import timedelta
from types import SimpleNamespace

from tracker.collect import Seen, collect
from tracker.config import Source
from tracker.http import Reader
from conftest import BODY, DATE, HTML, URL, FakeReader


def test_embedded_feed_evidence_survives_page_failure(cfg):
    feed = "https://bulletin.test/feed"
    embedded = (f'<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>'
                f'<item><link>{URL}</link><title>Exercise</title><description>Teaser</description>'
                f'<content:encoded><![CDATA[<p>{BODY}</p>]]></content:encoded></item></channel></rss>')
    cfg.sources = [Source(name="Publisher", url=feed)]
    articles, rows = collect(cfg, FakeReader({feed: embedded.encode()}), Seen(), DATE)
    assert rows[0].feed_copies == 1
    assert articles[0].body == BODY and articles[0].text_origin == "publisher feed"


def test_recent_window_and_article_cap(cfg):
    root = "https://bulletin.test/"
    cfg.sources = [Source(name="test", url=root+"feed")]
    cfg.max_articles_per_run = 1
    stamp = (DATE - timedelta(days=10)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    feed = (f'<rss version="2.0"><channel><item><link>{root}old</link><pubDate>{stamp}</pubDate></item>'
            f'<item><link>{root}one</link></item><item><link>{root}two</link></item></channel></rss>')
    reader = FakeReader({root+"feed": feed.encode(), root+"one": HTML,
                         root+"two": HTML.replace(b"Training fixture", b"Second exercise")})
    articles, rows = collect(cfg, reader, Seen(), DATE)
    assert rows[0].old == 1 and root+"old" not in reader.visited
    assert len(articles) == 1 and rows[0].deferred == 1


def test_request_spacing_includes_retries(cfg, monkeypatch):
    clock = [100.0]
    def advance(seconds):
        clock[0] += seconds
    monkeypatch.setattr("tracker.http.time.sleep", advance)
    monkeypatch.setattr("tracker.http.time.monotonic", lambda: clock[0])
    reader = Reader(cfg)
    responses = iter([503, 200, 200])
    times = []
    class Response:
        headers = {}
        def __enter__(self):
            self.status_code = next(responses)
            return self
        def __exit__(self, *args):
            pass
        def iter_content(self, size):
            yield b"payload"
    def get(*args, **kwargs):
        times.append(clock[0])
        return Response()
    monkeypatch.setattr(reader.session, "get", get)
    reader.request("https://www.publisher.com/feed", 2)
    reader.request("https://blog.publisher.com/story", 2)
    assert times == [100.0, 102.0, 104.0]
