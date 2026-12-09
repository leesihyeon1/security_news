"""실시간 IOC 피드 — 무료 Redis 용량을 지키며 수집 회차마다 갱신."""
import gzip
import json
from datetime import datetime, timezone

import ioc_feed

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
    write_events(events, [article("2026-12-09T20:00:00+00:00", "a" * 64)])
    redis = FakeRedis()
    state = tmp_path / "state.json"
    assert ioc_feed.refresh_live(events, NOW, redis, state, tmp_path / "none.json") == "published"
    key, body, ttl = redis.writes[0]
    assert key == "ioc:feed" and ttl == ioc_feed.REDIS_TTL_SECONDS
    payload = json.loads(gzip.decompress(body))
    assert [row["value"] for row in payload["items"]] == ["a" * 64] and payload["updated_at"]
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
    write_events(events, [article("2026-12-09T20:00:00+00:00", "b" * 64)])
    redis = FakeRedis()
    ioc_feed.refresh_live(events, NOW, redis, tmp_path / "state.json", previous)
    values = {row["value"] for row in json.loads(gzip.decompress(redis.writes[0][1]))["items"]}
    assert values == {"malicious-cdn.net", "b" * 64}


def test_memory_ceiling_blocks_the_write(tmp_path, monkeypatch):
    monkeypatch.setattr("ioc_image_ocr.image_indicators", lambda events, now: [])
    events = tmp_path / "events.jsonl"
    write_events(events, [article("2026-12-09T20:00:00+00:00", "c" * 64)])
    redis = FakeRedis(used=ioc_feed.REDIS_MEMORY_CEILING)
    assert ioc_feed.refresh_live(events, NOW, redis, tmp_path / "state.json", tmp_path / "none.json") == "skipped"
    assert redis.writes == []
    # 쓰지 못했으니 다음 회차에 다시 시도한다(요약값을 저장하지 않는다).
    redis.used = 1024
    assert ioc_feed.refresh_live(events, NOW, redis, tmp_path / "state.json") == "published"


def test_records_stop_reading_once_past_the_retention_window(tmp_path):
    events = tmp_path / "events.jsonl"
    old = article("2026-10-01T00:00:00+00:00", "d" * 64)
    write_events(events, [{"broken": True}] * 3 + [old, article("2026-12-09T20:00:00+00:00", "e" * 64)])
    oldest = datetime(2026, 11, 11, tzinfo=timezone.utc)
    rows = list(ioc_feed.records(events, oldest))
    assert [row["ioc_article"][0]["value"] for row in rows] == ["e" * 64]
