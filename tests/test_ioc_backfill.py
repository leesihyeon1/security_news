"""IOC 보강 — 예전 기사를 새 기준으로 다시 뽑아 두고, 수집 로그는 그대로 둔다."""
import json
from datetime import datetime, timezone

import ioc_backfill
import ioc_feed

H1 = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
H2 = "fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9"
OLDEST = datetime(2026, 11, 11, tzinfo=timezone.utc)


def write(path, rows):
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")


def test_backfill_result_replaces_old_iocs_only_when_the_body_was_read(tmp_path):
    events = tmp_path / "events.jsonl"
    write(events, [
        {"source": "unit42", "url": "https://u42.example/a", "title": "a", "fetched_at": "2026-12-01T00:00:00+00:00"},
        {"source": "securelist", "url": "https://sl.example/b", "title": "b", "fetched_at": "2026-12-02T00:00:00+00:00",
         "iocs": [{"type": "sha256", "value": H2}]},
        {"source": "checkpoint_research", "url": "https://cp.example/c", "title": "c",
         "fetched_at": "2026-12-03T00:00:00+00:00", "iocs": [{"type": "sha256", "value": H2}]},
    ])
    write(tmp_path / "ioc_backfill.jsonl", [
        {"url": "https://u42.example/a", "body_chars": 9000, "ioc_article": [{"type": "sha256", "value": H1}]},
        {"url": "https://sl.example/b", "body_chars": 4000,
         "ioc_article": [{"type": "domain", "value": "relay-node.net", "explicit": True}]},
        {"url": "https://cp.example/c", "body_chars": 0, "ioc_article": []},   # 본문 실패: 예전 값 유지
    ])
    rows = {row["url"]: row for row in ioc_feed.records(events, OLDEST)}
    assert rows["https://u42.example/a"]["ioc_article"] == [{"type": "sha256", "value": H1}]
    assert rows["https://sl.example/b"]["ioc_article"][0]["value"] == "relay-node.net"
    assert "ioc_article" not in rows["https://cp.example/c"] and rows["https://cp.example/c"]["iocs"]


def test_candidates_skip_done_new_format_and_non_research_articles():
    events = [
        {"source": "unit42", "url": "https://u/1"},
        {"source": "unit42", "url": "https://u/1"},                                   # 중복
        {"source": "unit42", "url": "https://u/2", "ioc_article": []},                 # 이미 새 형식
        {"source": "dailysecu", "url": "https://d/3"},                                 # 연구 소스 아님·IOC 없음
        {"source": "dailysecu", "url": "https://d/4", "iocs": [{"type": "md5", "value": "x"}]},
        {"source": "talos", "url": "https://t/5"},
    ]
    picked = [event["url"] for event in ioc_backfill.candidates(events, {"https://t/5": {}})]
    assert picked == ["https://u/1", "https://d/4"]


def test_unparsable_ioc_notation_does_not_stop_the_article():
    text = "Payload host hxxps://[.]broken and hash " + H1
    rows = ioc_feed.article_iocs(text, "https://news.example/a")
    assert any(row["value"] == H1 for row in rows)
