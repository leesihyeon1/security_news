"""최신 기사 소스 정비(2026-11-20) — 피드 설정·제목 정리·최신 기사 제외 규칙."""
import json
from pathlib import Path

import common_utils
import rss_collector

FEEDS = {feed["name"]: feed for feed in json.loads(
    (Path(__file__).resolve().parents[1] / "assets" / "feeds.json").read_text(encoding="utf-8"))}


def test_broken_or_blocked_feeds_are_off_with_a_reason():
    for name in ("inca_isarc", "reddit_netsec", "sophos", "trendmicro"):
        assert FEEDS[name]["enabled"] is False
        assert "2026-11-20" in FEEDS[name]["note"]


def test_bleepingcomputer_comes_from_the_public_aggregator_without_page_fetches():
    feed = FEEDS["bleepingcomputer"]
    assert feed["enabled"] is True
    assert feed["rss_url"].startswith("https://news.google.com/rss/search?q=site:www.bleepingcomputer.com/news/")
    assert feed["fetch_body"] is False and "body_selector" not in feed
    assert feed["max_age_days"] == 2


def test_rce_research_and_vendor_sources_are_registered():
    for name in ("watchtowr", "horizon3", "zdi_blog", "zdi_published", "ivanti_psirt"):
        assert FEEDS[name]["enabled"] is True
        assert common_utils.source_label(name) != name
    assert {"zdi_published", "ivanti_psirt"} <= common_utils.NON_NEWS_SOURCES
    assert not {"watchtowr", "horizon3", "zdi_blog"} & common_utils.NON_NEWS_SOURCES


def test_aggregator_title_suffix_is_removed(monkeypatch):
    xml = ("<rss><channel><item><title>Drupal patches critical RCE flaw - BleepingComputer</title>"
           "<link>https://news.google.com/rss/articles/x</link><pubDate>Thu, 19 Nov 2026 13:08:08 GMT</pubDate>"
           '<source url="https://www.bleepingcomputer.com">BleepingComputer</source>'
           '<description>&lt;img src="https://news.google.com/default.png"&gt;</description>'
           "</item></channel></rss>").encode()

    class Response:
        content = xml

        def raise_for_status(self):
            return None

    monkeypatch.setattr(rss_collector.requests, "get", lambda *a, **k: Response())
    items = rss_collector.fetch_feed_items(FEEDS["bleepingcomputer"])
    assert items[0]["title"] == "Drupal patches critical RCE flaw"
    assert items[0]["image_url"] == ""


def test_bleepingcomputer_filters_off_topic_results_before_sorting(monkeypatch):
    def item(ref, title, hour, source="https://www.bleepingcomputer.com"):
        return (
            f"<item><title>{title} - BleepingComputer</title>"
            f"<link>https://news.google.com/rss/articles/{ref}</link>"
            f"<pubDate>Thu, 19 Nov 2026 {hour}:08:08 GMT</pubDate>"
            f'<source url="{source}">Publisher</source></item>'
        )

    xml = "<rss><channel>" + "".join([
        item("older", "Researchers report a breach", 12),
        item("topic", "Latest Ryanair news", 18),
        item("forum", "No login option - Windows 11", 17),
        item("page", "Can someone help", 16, "https://www.bleepingcomputer.com/forums/"),
        item("other", "Another publisher reports a breach", 15, "https://example.com"),
        item("newer", "Vendor fixes a vulnerability", 14),
    ]) + "</channel></rss>"

    class Response:
        content = xml.encode()

        def raise_for_status(self):
            return None

    monkeypatch.setattr(rss_collector.requests, "get", lambda *a, **k: Response())
    items = rss_collector.fetch_feed_items(FEEDS["bleepingcomputer"])
    assert [row["title"] for row in items] == [
        "Vendor fixes a vulnerability",
        "Researchers report a breach",
    ]
