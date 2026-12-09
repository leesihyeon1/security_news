from datetime import datetime, timezone

from bs4 import BeautifulSoup

import ioc_feed
import ioc_image_ocr


NOW = datetime(2026, 12, 10, 10, tzinfo=timezone.utc)
URL = "https://research.samplevendor.com/report?id=42&token=private"
HASH = {"type": "sha256", "value": "a" * 64}


def test_korean_collection_day_and_same_day_evidence_merge():
    events = [
        {"fetched_at": at, "url": URL, "title": "Report", "ioc_article": [HASH]}
        for at in ("2026-12-09T14:59:00Z", "2026-12-09T15:00:00Z")
    ]
    insights = [{"analyzed_at": "2026-12-09T16:00:00Z", "url": URL, "title": "Report", "iocs": [HASH]}]
    image_results = [(events[1], [HASH])]
    rows = ioc_feed.build(events, insights, image_results, now=NOW)["items"]
    assert [row["date"] for row in rows] == ["2026-12-10", "2026-12-09"]
    assert {source["kind"] for source in rows[0]["sources"]} == {"article", "insight", "image"}
    assert {source["url"] for source in rows[0]["sources"]} == {"https://research.samplevendor.com/report?id=42"}
    assert rows[0]["status"] == "candidate"


def test_article_context_keeps_c2_and_excludes_ordinary_references():
    rows = ioc_feed.article_iocs(
        "See https://research.samplevendor.com/report. C2 server: cncr.suspicious-site.net. "
        "Documentation at docs.documentation-site.net.", URL
    )
    assert any(row["value"] == "cncr.suspicious-site.net" and row["role"] == "c2" for row in rows)
    assert not any("documentation-site" in row["value"] for row in rows)


def test_threat_type_requires_same_sentence_and_exact_indicator():
    domain = {"type": "domain", "value": "cncr.suspicious-site.net"}
    assert ioc_feed.threat_types(domain, "봇넷 C2 서버는 cncr[.]suspicious-site[.]net입니다.") == ["botnet"]
    assert ioc_feed.threat_types(domain, "RAT C2: cncr[.]suspicious-site[.]net.") == ["rat"]
    assert not ioc_feed.threat_types(domain, "A RAT was reported. See cncr.suspicious-site.net.")
    assert not ioc_feed.threat_types(domain, "RAT C2: cncr.suspicious-site.net.other.com.")
    assert not ioc_feed.threat_types(domain, "RAT and botnet reports cite cncr.suspicious-site.net.")
    assert not ioc_feed.threat_types(domain, "The RAT is unrelated to cncr.suspicious-site.net.")


def test_publisher_and_threat_types_backfill_and_survive_a_new_snapshot():
    event = {"source": "thehackernews", "url": URL, "title": "Actual article", "fetched_at": NOW.isoformat(),
             "summary": f"RAT payload SHA-256: {HASH['value']}.", "ioc_article": [HASH]}
    other_url = "https://sub.other-source.net/report"
    insight = {"url": URL, "title": "Insight parent article", "analyzed_at": NOW.isoformat(), "iocs": [
        {**HASH, "source_url": other_url, "evidence": f"Botnet sample: {HASH['value']}."},
    ]}
    previous = ioc_feed.build([{**event, "source": None, "summary": ""}], [], now=NOW)["items"]
    payload = ioc_feed.build([event], [insight], previous=previous, now=NOW)["items"]
    article, reference = payload[0]["sources"]
    assert article["publisher"] == "The Hacker News"
    assert article["title"] == "Actual article"
    assert article["threat_types"] == ["rat"]
    assert reference["publisher"] == "sub.other-source.net"
    assert reference["title"] == ""
    assert reference["threat_types"] == ["botnet"]
    assert ioc_feed.build([], [], previous=payload, now=NOW)["items"] == payload


def test_private_addresses_reference_links_and_old_rows_stay_out():
    event = {"fetched_at": "2026-12-10T01:00:00Z", "url": URL, "title": "Report", "ioc_article": [
        {"type": "ipv4", "value": "10.1.2.3", "role": "c2"},
        {"type": "url", "value": "https://research.samplevendor.com/report?id=42"},
        {"type": "domain", "value": "research.samplevendor.com", "role": "reference"},
    ]}
    old_event = {**event, "fetched_at": "2026-10-10T01:00:00Z", "ioc_article": [HASH]}
    assert ioc_feed.build([event, old_event], [], now=NOW)["items"] == []


def test_image_uses_only_same_origin_for_ocr_and_reuses_cache(tmp_path, monkeypatch):
    markup = BeautifulSoup('<article><figure><img src="/figure.png" alt="Screenshot"></figure>'
                           '<figure><img src="https://elsewhere.net/figure.png" alt="IOC table"></figure></article>',
                           "html.parser")
    images = ioc_image_ocr.article_images([markup.article], URL)
    assert images[0]["url"] == "https://research.samplevendor.com/figure.png"
    assert images[1]["url"] == ""
    calls = []
    monkeypatch.setattr(ioc_image_ocr.shutil, "which", lambda _: "tesseract")
    monkeypatch.setattr(ioc_image_ocr, "extract_image", lambda url, _: calls.append(url) or [HASH])
    events = [{"url": URL, "fetched_at": NOW.isoformat(), "ioc_images": images}]
    cache = tmp_path / "ocr.json"
    assert ioc_image_ocr.image_indicators(events, NOW, cache)[0][1] == [HASH]
    assert ioc_image_ocr.image_indicators(events, NOW, cache)[0][1] == [HASH]
    assert len(calls) == 1


def test_image_threat_type_uses_ocr_context_without_promoting_status(monkeypatch):
    monkeypatch.setattr(ioc_image_ocr, "download_image", lambda _: b"image")
    monkeypatch.setattr(ioc_image_ocr, "recognize", lambda *_: f"Botnet sample SHA-256: {HASH['value']}.")
    items = ioc_image_ocr.extract_image(URL, "windows")
    event = {"url": URL, "fetched_at": NOW.isoformat()}
    row = ioc_feed.build([], [], [(event, items)], now=NOW)["items"][0]
    assert row["sources"][0]["threat_types"] == ["botnet"]
    assert row["status"] == "candidate"
