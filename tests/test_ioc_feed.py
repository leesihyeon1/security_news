from datetime import datetime, timezone

from bs4 import BeautifulSoup
import pytest

import ioc_feed
import ioc_image_ocr
import rss_collector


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


def test_long_article_and_rss_keep_ioc_table_after_classification_cutoff(monkeypatch):
    markup = ("<article><p>" + "Report. " * 3000 + "</p><h2>Indicators of Compromise</h2>"
              "<table><tr><th>Type</th><th>Value</th></tr>"
              "<tr><td>Domain</td><td>sample-node[.]net</td></tr>"
              "<tr><td>IP</td><td>45[.]67[.]89[.]12</td></tr>"
              "<tr><td>SHA256</td><td>" + HASH["value"] + "</td></tr></table>"
              "<h2>References</h2><p>docs.other-site.net</p></article>")

    class Response:
        content = markup.encode()

        def raise_for_status(self):
            pass

    monkeypatch.setattr(rss_collector.requests, "get", lambda *a, **kw: Response())
    for fetch in (True, False):
        article = {"link": URL, "content_html": "" if fetch else markup}
        body = rss_collector.resolve_body({"fetch_body": fetch}, article)
        assert len(body) <= rss_collector.BODY_MAX_CHARS
        assert HASH["value"] not in body
        event = dict(article, url=URL, fetched_at=NOW.isoformat())
        rows = ioc_feed.build([event], [], now=NOW)["items"]
        assert {r["value"] for r in rows} == {"sample-node.net", "45.67.89.12", HASH["value"]}
        assert all(r["status"] == "candidate" for r in rows)


def test_korean_defanged_c2_and_list_boundaries():
    rows = ioc_feed.article_iocs(
        "봇넷 C2 서버는 hxxps[:]//sample-node[.]net/gate 입니다.\n"
        "C2 주소는 sample-node[.]org입니다.\n"
        "침해 지표\n45.67.89.13\n10.0.0.1\n참고 자료\ndocs.other-site.net", URL)
    assert {r["value"] for r in rows} == {
        "https://sample-node.net/gate", "sample-node.org", "45.67.89.13"}
    assert next(r for r in rows if r["type"] == "url")["threat_types"] == ["botnet"]


def test_alternate_list_spellings_deduplicate_without_promoting():
    rows = ioc_feed.article_iocs(
        "[IoCs]\nnode[dot]sample(.)net\nnode.sample.net\n"
        "References\ndocs.other-site.net\nIOC (Indicators of Compromise)\n"
        "Domain: test-node[.]net", URL)
    assert sorted(row["value"] for row in rows) == ["node.sample.net", "test-node.net"]
    assert all(row["role"] == "unknown" for row in rows)


def test_html_line_breaks_keep_c2_labels_and_exclude_references():
    article = {"link": URL, "summary_html": (
        "<p>C2 server:<br>sample [.] net</p>"
        "<h3>IOCs</h3><pre>research.samplevendor.com\n10.1.2.3\n"
        "hxxps[:]//node[.]net/path?token=hidden\nother-node[.]net</pre>"
        "<h3>References</h3><p>docs.other-site.net</p>")}
    rss_collector.resolve_body({}, article)
    assert {r["value"]: r["role"] for r in article["ioc_article"]} == {
        "sample.net": "c2", "other-node.net": "unknown"}


def test_dedicated_collectors_keep_tail_evidence_in_events(monkeypatch):
    import asec_notifier
    import common_utils
    import send_boannews_daily
    import send_kisa_daily

    class Response:
        text = ('<div id="news_content" class="entry-content s-prose"><p>' +
                "Report. " * 11000 + '</p><h2>IOC</h2><ul><li>sample-node[.]net</li></ul></div>')
        content = text.encode()

        def raise_for_status(self):
            pass

    monkeypatch.setattr(rss_collector.requests, "get", lambda *a, **kw: Response())
    for fetch in (asec_notifier.fetch_post_body, send_boannews_daily.fetch_article_body,
                  send_kisa_daily.get_article_content):
        article = {}
        fetch(URL, article)
        event = common_utils.make_event("sample", "1", "Report", url=URL,
                                        ioc_article=article["ioc_article"], triage={"matched_assets": []})
        assert [row["value"] for row in event["ioc_article"]] == ["sample-node.net"]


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
