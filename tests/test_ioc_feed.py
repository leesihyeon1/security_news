from datetime import datetime, timezone

from bs4 import BeautifulSoup
import pytest

import ioc_feed
import ioc_image_ocr


NOW = datetime(2026, 12, 10, 10, tzinfo=timezone.utc)
URL = "https://research.samplevendor.com/report?id=42&token=private"
HASH = {"type": "sha256", "value": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}
YARA_VALUE = "0000011308110611081620004001006f"
YARA_REPORT = (
    "https://cloud.google.com/blog/topics/threat-intelligence/"
    "from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework/"
)


@pytest.mark.parametrize("separator", [" ", "\n"])
def test_article_skips_yara_bytes_and_keeps_hash_metadata_and_ioc_table(separator):
    md5 = "7984ab556e5ca16d170e26eeb8dbb081"
    text = separator.join((
        "rule example {",
        f'meta: md5 = "{md5}"',
        "strings:",
        f"$sample = {{ 13 [0-10] {YARA_VALUE}?? [2] 0A }}",
        "condition: $sample }",
        f"SHA-256 | {HASH['value']}",
    ))
    rows = ioc_feed.article_iocs(text, URL)
    assert {(row["type"], row["value"]) for row in rows} == {
        ("md5", md5), ("sha256", HASH["value"]),
    }


@pytest.mark.parametrize("value", [YARA_VALUE, "00000a13061204110520000200001106", "a21318110a061f0d9a201c010000147e"])
def test_legacy_yara_bytes_are_removed_only_for_the_verified_source(value):
    item = {"type": "md5", "value": value}
    evidence = {"kind": "insight", "url": YARA_REPORT}
    previous = {**item, "last_collected_at": NOW.isoformat(), "sources": [evidence]}
    insight = {"url": YARA_REPORT + "?hl=en", "analyzed_at": NOW.isoformat(), "iocs": [item]}
    assert ioc_feed.build([], [insight], previous=[previous], now=NOW)["items"] == []

    independent = {**insight, "url": URL}
    rows = ioc_feed.build([], [insight, independent], previous=[previous], now=NOW)["items"]
    assert rows[0]["value"] == value
    assert [source["url"] for source in rows[0]["sources"]] == ["https://research.samplevendor.com/report?id=42"]


def test_korean_collection_day_and_same_day_evidence_merge():
    events = [
        {"fetched_at": at, "url": URL, "title": "Report", "ioc_article": [HASH]}
        for at in ("2026-12-09T14:59:00Z", "2026-12-09T15:00:00Z")
    ]
    insights = [{"analyzed_at": "2026-12-09T16:00:00Z", "url": URL, "title": "Report", "iocs": [HASH]}]
    image_results = [(events[1], [HASH])]
    rows = ioc_feed.build(events, insights, image_results, now=NOW)["items"]
    # 지표 하나당 한 줄. 확인된 날짜(KST)를 모두 남기고, 마지막 날짜가 date다.
    assert len(rows) == 1
    assert rows[0]["dates"] == ["2026-12-10", "2026-12-09"] and rows[0]["date"] == "2026-12-10"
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


def test_private_addresses_reference_links_and_old_rows_stay_out():
    event = {"fetched_at": "2026-12-10T01:00:00Z", "url": URL, "title": "Report", "ioc_article": [
        {"type": "ipv4", "value": "10.1.2.3", "role": "c2"},
        {"type": "url", "value": "https://research.samplevendor.com/report?id=42"},
        {"type": "domain", "value": "research.samplevendor.com", "role": "reference"},
    ]}
    old_event = {**event, "fetched_at": "2026-08-10T01:00:00Z", "ioc_article": [HASH]}  # 해시 보존 90일 밖
    assert ioc_feed.build([event, old_event], [], now=NOW)["items"] == []


def test_threat_category_matches_exact_ioc_evidence():
    item = {"type": "domain", "value": "cncr.suspicious-site.net"}
    assert ioc_feed.threat_types(item, "봇넷 C2 서버는 cncr[.]suspicious-site[.]net입니다.") == ["botnet"]
    assert ioc_feed.threat_types(item, "RAT C2: cncr[.]suspicious-site[.]net.") == ["rat"]
    for text in (
        "A RAT was reported. See cncr.suspicious-site.net.",
        "RAT C2: cncr.suspicious-site.net.other.com.",
        "RAT and botnet reports cite cncr.suspicious-site.net.",
        "The RAT is unrelated to cncr.suspicious-site.net.",
    ):
        assert ioc_feed.threat_types(item, text) == []


def test_publisher_and_threat_types_preserve_existing_ioc_fields():
    event = {"source": "thehackernews", "url": URL, "title": "Actual article", "fetched_at": NOW.isoformat(),
             "summary": f"RAT payload: {HASH['value']}.", "malware_family": "Sample Family", "ioc_article": [HASH]}
    other_url = "https://sub.other-source.net/report"
    insight = {"url": URL, "title": "Parent article", "analyzed_at": NOW.isoformat(), "iocs": [
        {**HASH, "source_url": other_url, "evidence": f"Botnet sample: {HASH['value']}."},
    ]}
    previous = ioc_feed.build([{**event, "source": None, "summary": ""}], [], now=NOW)["items"]
    items = ioc_feed.build([event], [insight], previous=previous, now=NOW)["items"]
    assert len(items) == 1
    assert items[0]["malware"] == ["Sample Family"]
    assert items[0]["reports"] == 2
    article, reference = items[0]["sources"]
    assert (article["publisher"], article["threat_types"]) == ("The Hacker News", ["rat"])
    assert (reference["publisher"], reference["threat_types"], reference["title"]) == ("sub.other-source.net", ["botnet"], "")
    assert ioc_feed.build([], [], previous=items, now=NOW)["items"] == items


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
