import json

import bleeping_news
import common_utils
import live_news
import send_boannews_daily
import send_kisa_daily

ENRICHED = {"category": "침해사고", "severity": "high", "summary": "요약"}


def test_failed_analysis_waits_for_the_next_run_until_the_attempt_limit():
    item = {"id": "a", "enrichment": {}}
    ready, deferred, attempts = common_utils.defer_failed_enrichment([item], {})
    assert (ready, deferred, attempts) == ([], [item], {"a": 1})
    ready, deferred, attempts = common_utils.defer_failed_enrichment([item], attempts)
    assert (ready, attempts) == ([], {"a": 2})
    ready, deferred, attempts = common_utils.defer_failed_enrichment([item], attempts)
    assert ready == [item] and deferred == [] and attempts == {}
    assert item["enrichment_failed_attempts"] == 3

    done = {"id": "b", "enrichment": ENRICHED}
    ready, deferred, attempts = common_utils.defer_failed_enrichment([done], {"b": 2, "old": 1})
    assert ready == [done] and attempts == {"old": 1}


def test_attempt_records_stay_bounded():
    attempts = {str(index): 1 for index in range(common_utils.ENRICH_ATTEMPTS_KEPT + 50)}
    _, _, kept = common_utils.defer_failed_enrichment([{"id": "new", "enrichment": None}], attempts)
    assert len(kept) == common_utils.ENRICH_ATTEMPTS_KEPT
    assert kept["new"] == 1 and "0" not in kept


def _offline(monkeypatch, module, appended):
    monkeypatch.setattr(common_utils, "fetch_epss_scores", lambda cves: {})
    monkeypatch.setattr(common_utils, "find_related_events", lambda *a, **k: [])
    monkeypatch.setattr(common_utils, "append_events", lambda events: appended.extend(events))
    monkeypatch.setattr(module, "send_email", lambda items: True)


def test_boannews_retries_a_failed_analysis_instead_of_storing_it_unclassified(tmp_path, monkeypatch):
    appended, replies = [], iter([None, ENRICHED])
    news = {"id": "n1", "title": "기아샵 고객 90만명 차량정보 유출", "link": "https://www.boannews.com/a",
            "summary": "요약", "pub_date": "Sun, 13 Dec 2026 10:00:00 +0900", "image_url": ""}
    monkeypatch.setattr(send_boannews_daily, "STATE_FILE", tmp_path / "boannews.json")
    monkeypatch.setattr(send_boannews_daily, "fetch_latest_security_news", lambda limit=10: [dict(news)])
    monkeypatch.setattr(send_boannews_daily, "fetch_article_body", lambda url, article=None: ("본문 " * 100, ""))
    monkeypatch.setattr(send_boannews_daily, "send_to_slack", lambda items: True)
    monkeypatch.setattr(common_utils, "ai_enrich_article", lambda title, body: next(replies))
    _offline(monkeypatch, send_boannews_daily, appended)

    send_boannews_daily.main()
    state = json.loads((tmp_path / "boannews.json").read_text(encoding="utf-8"))
    assert appended == [] and state == {"sent_ids": [], "enrich_attempts": {"n1": 1}}

    send_boannews_daily.main()
    state = json.loads((tmp_path / "boannews.json").read_text(encoding="utf-8"))
    assert [event["category"] for event in appended] == ["침해사고"]
    assert state == {"sent_ids": ["n1"], "enrich_attempts": {}}


def test_kisa_analyses_before_alerting_and_holds_a_failed_notice(tmp_path, monkeypatch):
    appended, slack, replies = [], [], iter([None, ENRICHED])
    notice = {"id": "k1", "source": "KrCERT Security Notice", "title": "Fortinet 제품 보안 업데이트 권고",
              "summary": "요약", "link": "https://www.boho.or.kr/k1", "published": "2026-12-14"}
    monkeypatch.setattr(send_kisa_daily, "STATE_FILE", tmp_path / "kisa.json")
    monkeypatch.setattr(send_kisa_daily, "ARTICLE_FETCH_DELAY_SECONDS", 0)
    monkeypatch.setattr(send_kisa_daily, "fetch_kisa_items", lambda: [dict(notice)])
    monkeypatch.setattr(send_kisa_daily, "get_article_content", lambda url, article=None: "CVE-2026-1234 본문 " * 20)
    monkeypatch.setattr(send_kisa_daily, "ai_summarize", lambda title, content: "AI 요약")
    monkeypatch.setattr(common_utils, "send_slack_webhook", lambda payload, url: slack.append(payload) or True)
    monkeypatch.setattr(common_utils, "ai_enrich_article", lambda title, body: next(replies))
    _offline(monkeypatch, send_kisa_daily, appended)

    send_kisa_daily.main()
    assert slack == [] and appended == []
    assert json.loads((tmp_path / "kisa.json").read_text(encoding="utf-8"))["enrich_attempts"] == {"k1": 1}

    send_kisa_daily.main()
    assert len(slack) == 1 and "AI 요약" in json.dumps(slack[0], ensure_ascii=False)
    assert [event["category"] for event in appended] == ["침해사고"]
    assert appended[0]["cves"] == ["CVE-2026-1234"]
    state = json.loads((tmp_path / "kisa.json").read_text(encoding="utf-8"))
    assert state == {"sent_ids": ["k1"], "enrich_attempts": {}}


def test_bleepingcomputer_deal_posts_are_not_articles():
    link = "https://news.google.com/rss/articles/CBMi"
    for title in ("Pick piano back up with five years of flowkey for $54.97",
                  "SwifDoo PDF Pro drops to $24.97 for a lifetime Windows license",
                  "Build job-ready Azure skills with 10 courses for $39.99",
                  "NordVPN Black Friday Deal: Get 78% off VPN plans in 2026",
                  "Edit RAW photos in your browser with this $59 Luminar bundle"):
        assert not bleeping_news.is_article(title, link), title
    for title in ("Foxconn confirms security breach after hackers demand $15 million",
                  "GlobeTopper loses $2.5 million after hackers steal $70k in gift cards",
                  "Ukraine, FBI arrest ransomware gang members tied to $40M in ransoms",
                  "Ransomware gang demands $500,000 from hospital"):
        assert bleeping_news.is_article(title, link), title


class FakeRedis:
    def __init__(self, index):
        self.index = dict(index)
        self.items = {live_news.ITEM_PREFIX + ref: "{}" for ref in index}

    def zrange(self, key, start, end):
        return sorted(self.index, key=self.index.get)

    def pipeline(self, transaction=True):
        return self

    def zrem(self, key, *refs):
        for ref in refs:
            self.index.pop(ref, None)

    def delete(self, *keys):
        for key in keys:
            self.items.pop(key, None)

    def set(self, key, value, ex=None):
        self.items[key] = value

    def zadd(self, key, mapping):
        self.index.update(mapping)

    def zremrangebyrank(self, *args):
        return None

    def expire(self, *args):
        return None

    def execute(self):
        return None


def test_full_republish_removes_feed_entries_that_are_now_filtered():
    row = {"ref": "keep", "published_at": "2026-12-13T10:00:00Z", "collected_at": "2026-12-13T10:00:00Z"}
    client = FakeRedis({"keep": 1.0, "deal": 2.0})
    live_news.publish_rows([row], client=client)
    assert set(client.index) == {"keep", "deal"}
    live_news.publish_rows([row], client=client, prune=True)
    assert set(client.index) == {"keep"}
    assert set(client.items) == {live_news.ITEM_PREFIX + "keep"}
