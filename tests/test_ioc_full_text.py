"""IOC는 본문 제한(20,000자)과 상관없이 원문 전체에서 뽑는다 — 연구 글은 IOC 표를 맨 끝에 붙인다."""
import json
from datetime import datetime, timezone

from bs4 import BeautifulSoup

import asec_notifier
import ioc_backfill
import ioc_feed
import rss_collector

H1 = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
H2 = "fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9"
LONG = "analysis " * 3000          # 27,000자: 본문 제한을 넘긴다
TAIL = " Indicators of compromise SHA-256 " + H1


def test_rss_full_text_keeps_the_ioc_table_that_the_body_limit_cuts_off():
    article = {"link": "https://blog.example/a", "content_html": "<p>" + LONG + TAIL + "</p>"}
    body = rss_collector.resolve_body({"name": "microsoft_security"}, article)
    assert len(body) == rss_collector.BODY_MAX_CHARS and H1 not in body
    assert article["body_source"] == "rss_content" and H1 in article["ioc_text"]
    assert H1 in [row["value"] for row in ioc_feed.article_iocs(article["ioc_text"], article["link"])]


def test_scraped_page_full_text_is_kept_for_iocs(monkeypatch):
    html = "<html><body><main><p>" + LONG + TAIL + "</p></main></body></html>"

    class Response:
        status_code = 200
        content = html.encode()
        text = html

        def raise_for_status(self):
            return None

    monkeypatch.setattr(rss_collector.requests, "get", lambda *a, **k: Response())
    monkeypatch.setattr(rss_collector.ioc_image_ocr, "article_images", lambda containers, url: [])
    article = {"link": "https://blog.example/b"}
    body = rss_collector.resolve_body({"name": "x", "fetch_body": True}, article)
    assert article["body_source"] == "article" and len(body) == rss_collector.BODY_MAX_CHARS
    assert H1 in article["ioc_text"]


def test_related_post_cards_are_not_taken_for_the_article_body():
    cards = "".join("<article><a>Related post {}</a></article>".format(i) for i in range(4))
    soup = BeautifulSoup("<main>" + cards + "<div class='entry-content'>" + LONG + "</div></main>", "html.parser")
    assert rss_collector.main_content_node(soup).name == "main"
    soup = BeautifulSoup("<main><nav>menu</nav><article>" + LONG + "</article></main>", "html.parser")
    assert rss_collector.main_content_node(soup).name == "article"
    assert rss_collector.main_content_node(BeautifulSoup("<div>x</div>", "html.parser")) is None


def test_hashes_after_many_defanged_hosts_survive():
    hosts = " ".join("c2-{}[.]example-bad[.]net".format(i) for i in range(120))
    rows = ioc_feed.article_iocs("C2 servers: " + hosts + " Hashes: " + H1 + " " + H2, "https://blog.example/c")
    values = [row["value"] for row in rows]
    assert H1 in values and H2 in values


def test_backfill_rereads_capped_articles_once_with_full_text():
    cap = rss_collector.BODY_MAX_CHARS
    events = [
        {"source": "microsoft_security", "url": "https://m/1", "ioc_article": [], "body_chars": cap},
        {"source": "microsoft_security", "url": "https://m/2", "ioc_article": [], "body_chars": cap},
        {"source": "thehackernews", "url": "https://t/3", "ioc_article": [], "body_chars": cap},
        {"source": "microsoft_security", "url": "https://m/4", "ioc_article": [], "body_chars": 9000},
        {"source": "unit42", "url": "https://u/5", "body_chars": cap},
    ]
    done = {"https://m/2": {"full_text": True}, "https://u/5": {"body_chars": 9000}}
    assert [event["url"] for event in ioc_backfill.candidates(events, done)] == ["https://m/1", "https://t/3", "https://u/5"]


def test_full_text_backfill_replaces_iocs_taken_from_a_cut_body(tmp_path):
    events = tmp_path / "events.jsonl"
    events.write_text(json.dumps({
        "source": "microsoft_security", "url": "https://m/1", "title": "a", "fetched_at": "2026-12-14T19:30:00+00:00",
        "body_chars": rss_collector.BODY_MAX_CHARS, "ioc_article": [{"type": "domain", "value": "bad.example"}],
    }) + "\n" + json.dumps({
        "source": "talos", "url": "https://t/2", "title": "b", "fetched_at": "2026-12-14T20:00:00+00:00",
        "ioc_article": [{"type": "sha256", "value": H2}],
    }) + "\n", encoding="utf-8")
    (tmp_path / "ioc_backfill.jsonl").write_text("\n".join(json.dumps(row) for row in [
        {"url": "https://m/1", "body_chars": 35000, "full_text": True,
         "ioc_article": [{"type": "domain", "value": "bad.example"}, {"type": "sha256", "value": H1}]},
        {"url": "https://t/2", "body_chars": 9000, "ioc_article": []},   # 예전 형식 보강은 새 형식 값을 덮지 않는다
    ]) + "\n", encoding="utf-8")
    rows = {row["url"]: row for row in ioc_feed.records(events, datetime(2026, 12, 1, tzinfo=timezone.utc))}
    assert [row["value"] for row in rows["https://m/1"]["ioc_article"]] == ["bad.example", H1]
    assert rows["https://t/2"]["ioc_article"] == [{"type": "sha256", "value": H2}]


def test_asec_post_body_is_returned_whole_for_iocs(monkeypatch):
    html = "<div class='entry-content'>" + LONG + TAIL + "</div>"

    class Response:
        text = html

        def raise_for_status(self):
            return None

    monkeypatch.setattr(asec_notifier.requests, "get", lambda *a, **k: Response())
    text = asec_notifier.fetch_post_body("https://asec.example/1")
    assert len(text) > asec_notifier.POST_BODY_MAX_CHARS and H1 in text
