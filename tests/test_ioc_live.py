"""실시간 IOC 피드 — 무료 Redis 용량을 지키며 수집 회차마다 갱신."""
import gzip
import json
from datetime import datetime, timezone

import ioc_feed

H_A = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
H_B = "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d"
H_C = "2e7d2c03a9507ae265ecf5b5356885a53393a2029d241394997265a1a25aefc6"
H_D = "18ac3e7343f016890c510e93f935261169d9e3f565436429830faf0934f4f8e4"
H_E = "3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea"
H_F = "252f10c83610ebca1a059c0bae8255eba2f95be4d1d7bcfa89d7248a82d9f111"

NOW = datetime(2026, 12, 10, 3, 0, tzinfo=timezone.utc)


class FakeRedis:
    def __init__(self, used=5 * 1024 * 1024):
        self.used = used
        self.writes = []

    def info(self, section):
        return {"used_memory": self.used}

    def memory_usage(self, key):
        return 0

    def set(self, key, value, ex=None):
        self.writes.append((key, value, ex))

    def close(self):
        pass


def write_events(path, rows):
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")


def article(fetched, value):
    return {"source": "x", "title": "t", "url": "https://news.example/a", "fetched_at": fetched,
            "ioc_article": [{"type": "sha256", "value": value, "role": "malware"}]}


def test_refresh_writes_once_and_skips_unchanged_runs(tmp_path, monkeypatch):
    monkeypatch.setattr("ioc_image_ocr.image_indicators", lambda events, now: [])
    events = tmp_path / "events.jsonl"
    write_events(events, [article("2026-12-09T20:00:00+00:00", H_A)])
    redis = FakeRedis()
    state = tmp_path / "state.json"
    assert ioc_feed.refresh_live(events, NOW, redis, state, tmp_path / "none.json") == "published"
    key, body, ttl = redis.writes[0]
    assert key == "ioc:feed" and ttl == ioc_feed.REDIS_TTL_SECONDS
    payload = json.loads(gzip.decompress(body))
    assert [row["value"] for row in payload["items"]] == [H_A] and payload["updated_at"]
    # 같은 내용이면 다시 쓰지 않는다(무료 플랜 쓰기·대역 보호).
    assert ioc_feed.refresh_live(events, NOW, redis, state) == "unchanged"
    assert len(redis.writes) == 1


def test_live_refresh_keeps_insight_iocs_without_reading_the_insight_list(tmp_path, monkeypatch):
    monkeypatch.setattr("ioc_image_ocr.image_indicators", lambda events, now: [])
    monkeypatch.setattr(ioc_feed, "redis_insights", lambda: (_ for _ in ()).throw(AssertionError("must not read")))
    previous = tmp_path / "ioc-feed.json"
    previous.write_text(json.dumps({"items": [{
        "date": "2026-12-08", "type": "domain", "value": "malicious-cdn.net",
        "first_collected_at": "2026-12-08T01:00:00+00:00", "last_collected_at": "2026-12-08T01:00:00+00:00",
        "status": "reported", "sources": [{"kind": "insight", "url": "https://vendor.example/r", "title": "r"}]}]}),
        encoding="utf-8")
    events = tmp_path / "events.jsonl"
    write_events(events, [article("2026-12-09T20:00:00+00:00", H_B)])
    redis = FakeRedis()
    ioc_feed.refresh_live(events, NOW, redis, tmp_path / "state.json", previous)
    values = {row["value"] for row in json.loads(gzip.decompress(redis.writes[0][1]))["items"]}
    assert values == {"malicious-cdn.net", H_B}


def test_memory_ceiling_blocks_the_write(tmp_path, monkeypatch):
    monkeypatch.setattr("ioc_image_ocr.image_indicators", lambda events, now: [])
    events = tmp_path / "events.jsonl"
    write_events(events, [article("2026-12-09T20:00:00+00:00", H_C)])
    redis = FakeRedis(used=ioc_feed.REDIS_MEMORY_CEILING)
    assert ioc_feed.refresh_live(events, NOW, redis, tmp_path / "state.json", tmp_path / "none.json") == "skipped"
    assert redis.writes == []
    # 쓰지 못했으니 다음 회차에 다시 시도한다(요약값을 저장하지 않는다).
    redis.used = 1024
    assert ioc_feed.refresh_live(events, NOW, redis, tmp_path / "state.json") == "published"


def test_records_stop_reading_once_past_the_retention_window(tmp_path):
    events = tmp_path / "events.jsonl"
    old = article("2026-10-01T00:00:00+00:00", H_D)
    write_events(events, [{"broken": True}] * 3 + [old, article("2026-12-09T20:00:00+00:00", H_E)])
    oldest = datetime(2026, 11, 11, tzinfo=timezone.utc)
    rows = list(ioc_feed.records(events, oldest))
    assert [row["ioc_article"][0]["value"] for row in rows] == [H_E]


def test_public_feed_keeps_only_clear_indicators():
    """실측(2026-12-10): 530건 중 525건이 "확인 필요"였고 gitlab.com 같은 정상 서비스가 섞였다."""
    event = {"source": "x", "title": "Campaign", "url": "https://news.example/a", "fetched_at": "2026-12-09T20:00:00+00:00",
             "ioc_article": [
                 {"type": "sha256", "value": H_F, "role": "sample"},             # 해시: 싣는다
                 {"type": "domain", "value": "plain-mention.com", "role": "unknown"},  # 평문 언급: 뺀다
                 {"type": "domain", "value": "written-as-ioc.net", "role": "unknown", "explicit": True},
                 {"type": "domain", "value": "c2-server.org", "role": "c2"},           # 공격 역할: 싣는다
                 {"type": "domain", "value": "gitlab.com", "role": "unknown", "explicit": True},
                 {"type": "domain", "value": "u1.ct.sendgrid.net", "role": "c2"},
                 {"type": "domain", "value": "api.github.com", "role": "c2"},
                 {"type": "domain", "value": "evil-bucket.s3.amazonaws.com", "role": "distribution"},
             ]}
    rows = ioc_feed.build([event], [], [], [], NOW)["items"]
    assert sorted(row["value"] for row in rows) == sorted(["c2-server.org", "evil-bucket.s3.amazonaws.com", H_F,
                                                     "written-as-ioc.net"])


def test_article_iocs_mark_values_written_in_ioc_notation():
    text = ("Indicators: the loader beacons to evil-cdn[.]com and hxxp://drop-zone[.]net/a.bin. "
            "Docs are hosted on example-docs.com for reference.")
    rows = {row["value"]: row for row in ioc_feed.article_iocs(text, "https://news.example/a")}
    assert rows.get("evil-cdn.com", {}).get("explicit") is True
    assert "example-docs.com" not in rows or not rows["example-docs.com"].get("explicit")


def _ev(fetched, url, items, **extra):
    return dict({"source": "x", "title": "Report " + url[-1], "url": url, "fetched_at": fetched,
                 "ioc_article": items}, **extra)


def test_benign_values_are_dropped_and_shared_lookups_are_marked_no_block():
    rows = ioc_feed.build([_ev("2026-12-09T20:00:00+00:00", "https://news.example/a", [
        {"type": "md5", "value": "aad3b435b51404eeaad3b435b51404ee"},                 # 빈 비밀번호 LM
        {"type": "md5", "value": "0" * 32},
        {"type": "domain", "value": "claude.com", "explicit": True},                   # 사칭 대상 서비스
        {"type": "domain", "value": "api.ipify.org", "role": "c2"},                      # 차단 금지·탐지용
        {"type": "sha256", "value": H_C},
    ])], [], [], [], NOW)["items"]
    values = {row["value"]: row for row in rows}
    assert set(values) == {"api.ipify.org", H_C}
    assert values["api.ipify.org"].get("no_block") is True and not values[H_C].get("no_block")


def test_one_row_per_indicator_with_dates_reports_and_context():
    hash_item = {"type": "sha256", "value": H_D, "role": "sample"}
    c2 = {"type": "domain", "value": "beacon-relay.net", "role": "c2"}
    rows = ioc_feed.build([
        _ev("2026-11-30T03:00:00+00:00", "https://news.example/1", [hash_item, c2],
            malware_family="CoffeeLoader", threat_actor="Retadup, winhost.exe"),
        _ev("2026-12-09T03:00:00+00:00", "https://news.example/2", [hash_item], malware_family="CoffeeLoader"),
    ], [], [], [], NOW)["items"]
    row = next(r for r in rows if r["value"] == H_D)
    assert row["dates"] == ["2026-12-09", "2026-11-30"] and row["date"] == "2026-12-09"
    assert row["reports"] == 2
    assert row["malware"] == ["CoffeeLoader"] and row["actors"] == ["Retadup"]   # 파일명은 맥락이 아니다
    assert next(r for r in rows if r["value"] == "beacon-relay.net")["roles"] == ["c2"]
    # 직전 결과를 이어 받아도 날짜·맥락이 그대로 남는다.
    again = ioc_feed.build([], [], [], rows, NOW)["items"]
    kept = next(r for r in again if r["value"] == H_D)
    assert kept["dates"] == row["dates"] and kept["malware"] == ["CoffeeLoader"] and kept["reports"] == 2


def test_code_identifiers_and_file_names_are_not_domains():
    """실측(보강 결과): 기사 속 코드·파일명이 도메인으로 읽혔다."""
    for value in ("threading.thread", "t1.start", "builder.createfile", "bytes.length", "data.mdb"):
        assert ioc_feed.indicator({"type": "domain", "value": value}) is None, value
    for value in ("ttl.sh", "bore.pub", "evil-relay.dev", "c2.example-host.co.kr",
                  "ustar3rqxgnskzgnwkgpofgtvxevm6cx3lxdbwt4mndtveqyaohid.onion"):
        assert ioc_feed.indicator({"type": "domain", "value": value}) == ("domain", value), value
    assert ioc_feed.indicator({"type": "url", "value": "http://payload.start/a.bin"}) is None
    assert ioc_feed.indicator({"type": "url", "value": "http://45.89.229.19/a.bin"})


def test_retention_depends_on_indicator_type():
    """IP·URL은 14일, 도메인 30일, 해시 90일."""
    now = datetime(2026, 12, 11, 3, 0, tzinfo=timezone.utc)
    def event(day, iocs):
        return {"fetched_at": f"2026-{day}T01:00:00Z", "url": "https://research.vendor-blog.com/" + day,
                "title": "Report", "ioc_article": iocs}
    ip = {"type": "ipv4", "value": "45.89.229.19", "role": "c2"}
    dom = {"type": "domain", "value": "relay-node.net", "role": "c2"}
    sha = {"type": "sha256", "value": H_A}
    items = ioc_feed.build([event("11-20", [ip, dom, sha]), event("10-01", [dom, sha])], [], now=now)["items"]
    assert {i["type"] for i in items} == {"domain", "sha256"}           # IP는 21일 지나 빠짐
    assert next(i for i in items if i["type"] == "sha256")["dates"] == ["2026-11-20", "2026-10-01"]
    assert next(i for i in items if i["type"] == "domain")["dates"] == ["2026-11-20"]


def test_abused_legit_sites_and_file_share_services():
    now = datetime(2026, 12, 11, 3, 0, tzinfo=timezone.utc)
    iocs = [{"type": "domain", "value": v, "explicit": True} for v in
            ("doca.gov.in", "bagamati.gov.np", "hr.aiims.edu.in", "filebin.net", "trycloudflare.com",
             "near-copper-alligator.myfilebase.com")]
    iocs.append({"type": "url", "value": "https://filebin.net/abc123/payload.zip", "explicit": True})
    iocs.append({"type": "url", "value": "https://sergifdhs.com/", "explicit": True})
    event = {"fetched_at": "2026-12-10T01:00:00Z", "url": "https://research.vendor-blog.com/x",
             "title": "Report", "ioc_article": iocs}
    items = {i["value"]: i for i in ioc_feed.build([event], [], now=now)["items"]}
    assert sorted(items) == sorted(["bagamati.gov.np", "doca.gov.in", "hr.aiims.edu.in",
                                    "near-copper-alligator.myfilebase.com", "https://filebin.net/abc123/payload.zip",
                                    "sergifdhs.com"])   # 서비스 도메인 자체는 빠지고, 경로 없는 URL은 도메인으로
    assert [v for v, i in sorted(items.items()) if i.get("abused_legit")] == [
        "bagamati.gov.np", "doca.gov.in", "hr.aiims.edu.in"]
    assert items["sergifdhs.com"]["type"] == "domain"


def test_backfill_prune_drops_old_articles(tmp_path):
    import ioc_backfill
    path = tmp_path / "ioc_backfill.jsonl"
    path.write_text('{"url":"a","fetched_at":"2026-08-01T00:00:00Z"}\n{"url":"b","fetched_at":"2026-12-01T00:00:00Z"}\n',
                    encoding="utf-8")
    assert ioc_backfill.prune(datetime(2026, 9, 12, tzinfo=timezone.utc), path) == 1
    assert '"b"' in path.read_text(encoding="utf-8") and '"a"' not in path.read_text(encoding="utf-8")


def test_public_suffixes_are_not_indicators_and_abused_flag_is_domain_only():
    for value in ("gov.in", "edu.in", "co.kr", "ac.jp"):
        assert ioc_feed.indicator({"type": "domain", "value": value}) is None, value
    assert ioc_feed.indicator({"type": "domain", "value": "co.uk"}) is None
    assert ioc_feed.indicator({"type": "domain", "value": "evil.co.kr"}) == ("domain", "evil.co.kr")
    assert ioc_feed.indicator({"type": "domain", "value": "ok.ru"}) == ("domain", "ok.ru")
    assert ioc_feed._abused_legit("domain", "doca.gov.in")
    assert not ioc_feed._abused_legit("url", "https://doca.gov.in/Reimbursement%20Plan.zip")
