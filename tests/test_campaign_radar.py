import json
from datetime import datetime, timedelta, timezone

import pytest

import campaign_radar as radar


NOW = datetime(2026, 10, 1, 8, tzinfo=timezone.utc)


def event(identifier="one", **overrides):
    value = {
        "id": identifier, "url": "https://www.microsoft.com/security/" + identifier,
        "source": "microsoft_security", "title": "ExampleRat used in targeted operations",
        "summary": "Researchers observed ExampleRat in targeted intrusions.",
        "malware_family": "ExampleRat", "threat_actor": "", "category": "악성코드",
        "body_chars": 2400, "novelty": "new", "exploitation_status": "active",
        "attack_techniques": ["T1059"], "iocs": [{"type": "domain", "value": "bad.example"}],
        "fetched_at": "2026-09-28T10:00:00Z", "pirs": ["private-pir"],
        "triage": {"level": "P2"},
    }
    value.update(overrides)
    return value


class FakeRedis:
    def __init__(self):
        self.values = {}
        self.queue = []

    def set(self, key, value, nx=False, ex=None):
        if nx and key in self.values:
            return False
        self.values[key] = value
        return True

    def get(self, key):
        return self.values.get(key)

    def delete(self, key):
        self.values.pop(key, None)

    def lrange(self, key, start, stop):
        return self.queue[:]

    def rpush(self, key, value):
        self.queue.append(value)

    def llen(self, key):
        return len(self.queue)

    def lpop(self, key):
        return self.queue.pop(0) if self.queue else None


@pytest.fixture
def client(monkeypatch, tmp_path):
    client = FakeRedis()
    monkeypatch.setattr(radar, "_queue_client", lambda: client)
    monkeypatch.setattr(radar, "QUEUE_STATE_FILE", tmp_path / "state.json")
    monkeypatch.setattr(radar, "_known_cache", set())
    return client


def row(ref="ref-one", names=None, eligible=True):
    return {
        "names": names or ["ExampleRat"],
        "assessment": {"auto_eligible": eligible, "auto_reason": "reason"},
        "items": [{"ref": ref, "url": "https://www.microsoft.com/security/" + ref,
                   "title": "ExampleRat observed", "category": "악성코드",
                   "source_label": "Microsoft", "body_available": True, "research_source": True}],
    }


def test_primary_report_separates_malware_from_campaign():
    result = radar.assess_evidence([event()], ["ExampleRat"])
    assert result["kind"] == "malware"
    assert result["activity"] == "reported"
    assert result["auto_eligible"] is True
    assert result["novelty_label"] == "신규 캠페인 여부 미확인"


def test_primary_direct_attack_headline_qualifies_without_observed_keyword():
    result = radar.assess_evidence([event(title="ExampleRat malware infects exposed servers",
                                          summary="Technical analysis of the infection chain.")], ["ExampleRat"])
    assert result["activity"] == "reported"
    assert result["auto_eligible"] is True


def test_secondary_ai_claim_is_not_primary_attack_confirmation():
    e = event(url="https://news.example/1", summary="ExampleRat malware report")
    e["ai_summary"] = "실제 공격에 사용됨"
    result = radar.assess_evidence([e], ["ExampleRat"])
    assert result["activity"] == "unknown"
    assert result["auto_eligible"] is False


def test_two_direct_technical_reports_can_be_investigated_without_primary_source():
    first = event(url="https://news-one.example/1", source="one",
                  title="PoeLLM malware infects exposed servers", malware_family="PoeLLM")
    second = event("two", url="https://news-two.example/2", source="two",
                   title="PoeLLM botnet compromises AI hosts", malware_family="PoeLLM")
    result = radar.assess_evidence([first, second], ["PoeLLM"])
    assert result["activity"] == "unknown"  # Reporting is not first-party confirmation.
    assert result["auto_eligible"] is True
    assert "원출처" in result["activity_label"]
    assert all(entry["basis"].startswith("복수 매체") for entry in result["evidence"])


def test_secondary_reports_do_not_qualify_on_roundups_or_arrest_news():
    direct = event(url="https://news-one.example/1", source="one",
                   title="PoeLLM malware infects exposed servers", malware_family="PoeLLM")
    roundup = event("two", url="https://news-two.example/2", source="two",
                    title="Week in review: PoeLLM malware infects servers", malware_family="PoeLLM")
    arrest = event("three", url="https://news-three.example/3", source="three",
                   title="Police arrest PoeLLM malware operator", malware_family="PoeLLM")
    assert not radar.assess_evidence([direct, roundup, arrest], ["PoeLLM"])["auto_eligible"]
    assert not radar.assess_evidence([direct, event("copy", source="one",
                                                   url="https://news-one.example/copy", title=direct["title"])],
                                     ["PoeLLM"])["auto_eligible"]


def test_secondary_headlines_without_specific_technical_detail_are_held():
    reports = [event(str(index), url="https://news-{}.example/story".format(index),
                     source="outlet-{}".format(index), title="ShinyHunters breach reported",
                     malware_family="ShinyHunters", attack_techniques=["T1190"], iocs=[])
               for index in range(2)]
    assert not radar.assess_evidence(reports, ["ShinyHunters"])["auto_eligible"]


def test_explicit_negative_report_blocks_secondary_auto_analysis():
    first = event(url="https://news-one.example/1", source="one",
                  title="PoeLLM malware infects exposed servers", malware_family="PoeLLM")
    second = event("two", url="https://news-two.example/2", source="two",
                   title="PoeLLM botnet compromises AI hosts", malware_family="PoeLLM",
                   summary="No evidence of in-the-wild deployment.")
    assert not radar.assess_evidence([first, second], ["PoeLLM"])["auto_eligible"]


def test_primary_poc_status_is_not_overridden_by_secondary_attack_headlines():
    primary = event("primary", exploitation_status="poc", title="PoeLLM proof of concept",
                    malware_family="PoeLLM")
    reports = [event(str(index), url="https://news-{}.example/story".format(index),
                     source="outlet-{}".format(index), title="PoeLLM malware infects servers",
                     malware_family="PoeLLM") for index in range(2)]
    assert not radar.assess_evidence([primary] + reports, ["PoeLLM"])["auto_eligible"]


@pytest.mark.parametrize("negative", [
    "We do not have confirmation of in-the-wild deployment.",
    "현재까지 실제 환경에서의 배포는 관측되지 않았으나 연구를 계속한다.",
])
def test_unconfirmed_deployment_blocks_auto_analysis(negative):
    result = radar.assess_evidence([event(summary=negative)], ["ExampleRat"])
    assert result["activity"] == "unconfirmed"
    assert result["auto_eligible"] is False


def test_conflicting_evidence_remains_visible_and_is_held():
    result = radar.assess_evidence([
        event(), event("two", summary="No evidence of in-the-wild deployment.")
    ], ["ExampleRat"])
    assert result["activity"] == "conflicting"
    assert len(result["evidence"]) == 2
    assert result["auto_eligible"] is False


def test_thin_body_and_technical_evidence_gate_auto_analysis():
    assert not radar.assess_evidence([event(body_chars=90)], ["ExampleRat"])["auto_eligible"]
    assert not radar.assess_evidence([event(iocs=[], attack_techniques=[])], ["ExampleRat"])["auto_eligible"]


def test_research_host_spoof_is_not_primary():
    assert not radar.research_source(event(url="https://microsoft.com.example/1"))
    assert not radar.research_source(event(url="https://[invalid"))
    assert not radar.usable_body(event(body_chars="unknown"))


def test_primary_is_representative_and_iocs_are_deduplicated(monkeypatch):
    monkeypatch.setattr(radar, "_known_cache", {"examplerat"})
    primary = event()
    secondary = event("two", source="darkreading", url="https://www.darkreading.com/2", body_chars=92)
    rows = radar._build_rows([{"names": ["ExampleRat"], "first": "2026-09-28",
                              "events": {"two": secondary, "one": primary}}])
    assert len(rows) == 1  # A known actor's new developments must not disappear.
    assert rows[0]["items"][0]["source_label"] == "Microsoft Security Blog"
    assert rows[0]["ioc_count"] == 1


def test_story_groups_do_not_merge_through_bridge():
    ab = [event(str(i), malware_family="AlphaRat, BetaRat") for i in range(2)]
    bc = [event(str(i), malware_family="BetaRat, CharlieRat") for i in range(2, 4)]
    groups = radar._merge_by_story({
        "alpharat": {"name": "AlphaRat", "events": ab, "first": "2026-09-28"},
        "betarat": {"name": "BetaRat", "events": ab + bc, "first": "2026-09-28"},
        "charlierat": {"name": "CharlieRat", "events": bc, "first": "2026-09-28"},
    })
    assert len(groups) == 2
    assert not any({"AlphaRat", "CharlieRat"}.issubset(g["names"]) for g in groups)


def test_old_name_update_is_retained_and_corpus_date_uses_supplied_file(tmp_path, monkeypatch):
    monkeypatch.setattr(radar, "_known_cache", {"examplerat"})
    path = tmp_path / "events.jsonl"
    entries = [event("old", fetched_at="2026-07-01T00:00:00Z"), event("new", novelty="update"),
               event("other", source="other", url="https://other.example/2", novelty="update")]
    path.write_text("\n".join(json.dumps(e) for e in entries), encoding="utf-8")
    rows = radar.detect(path, now=NOW.replace(tzinfo=None))
    assert len(rows) == 1
    assert rows[0]["first_seen"] == "2026-07-01"
    assert rows[0]["corpus_start"] == "2026-07-01"


def test_legacy_queued_marker_does_not_block_retry_forever(client):
    radar.QUEUE_STATE_FILE.write_text(json.dumps({"queued": ["examplerat"]}), encoding="utf-8")
    candidate = row()
    assert radar.queue_deep_analysis([candidate], now=NOW) == 1
    job = json.loads(client.queue[0])
    assert job["source_label"] == "Microsoft"
    assert job["category"] == "악성코드"
    assert candidate["auto_analysis"]["status"] == "queued"


def test_completed_related_article_prevents_new_representative_reanalysis(client):
    candidate = row("new")
    candidate["items"].append(row("old")["items"][0])
    client.set("analysis:old", json.dumps({"analysis": "report", "partial": False}))
    assert radar.queue_deep_analysis([candidate], now=NOW) == 0
    assert candidate["analysis_ref"] == "old"
    assert candidate["auto_analysis"]["status"] == "completed"


def test_queue_uses_direct_attack_article_instead_of_unrelated_first_item(client):
    candidate = row()
    candidate["items"].insert(0, {
        "ref": "roundup", "url": "https://news.example/roundup", "title": "Weekly roundup",
        "body_available": True, "research_source": False, "auto_candidate": False,
    })
    candidate["items"][1].update(research_source=False, auto_candidate=True)
    assert radar.queue_deep_analysis([candidate], now=NOW) == 1
    assert json.loads(client.queue[0])["ref"] == "ref-one"


@pytest.mark.parametrize("cache", [{"analysis": "partial", "partial": True},
                                    {"analysis": "[원문 수집 실패]"}])
def test_partial_or_failure_cache_is_not_success(client, cache):
    client.set("analysis:ref-one", json.dumps(cache))
    candidate = row()
    radar.queue_deep_analysis([candidate], now=NOW)
    assert candidate["auto_analysis"]["status"] != "completed"


def test_existing_manual_queue_and_running_job_are_not_duplicated(client):
    client.queue.append(json.dumps({"ref": "pending"}))
    client.set(radar.STATUS_PREFIX + "running", json.dumps({"status": "running", "updated_at": NOW.isoformat()}))
    candidates = [row("pending"), row("running")]
    assert radar.queue_deep_analysis(candidates, now=NOW) == 0
    assert [r["auto_analysis"]["status"] for r in candidates] == ["queued", "running"]


def test_failure_retry_has_cooldown_and_limit_despite_added_names(client):
    assert radar.queue_deep_analysis([row()], now=NOW) == 1
    client.queue.clear()
    client.set(radar.STATUS_PREFIX + "ref-one", json.dumps({"status": "failed"}))
    assert radar.queue_deep_analysis([row(names=["ExampleRat", "AnotherRat"])], now=NOW + timedelta(hours=1)) == 0
    assert radar.queue_deep_analysis([row()], now=NOW + timedelta(days=1, seconds=1)) == 1
    client.queue.clear()
    candidate = row()
    assert radar.queue_deep_analysis([candidate], now=NOW + timedelta(days=3)) == 0
    assert candidate["auto_analysis"]["status"] == "failed"


def test_daily_budget_is_shared_across_report_runs(client):
    assert radar.queue_deep_analysis([row(str(i), ["Rat" + str(i)]) for i in range(4)], now=NOW) == 3
    client.queue.clear()
    assert radar.queue_deep_analysis([row("next", ["OtherRat"])], now=NOW) == 0
    assert radar.queue_deep_analysis([row("next", ["OtherRat"])], now=NOW + timedelta(days=1)) == 1


def test_backlog_and_unconfirmed_candidates_are_held(client):
    client.queue = [json.dumps({"ref": str(i)}) for i in range(radar.MAX_QUEUE_DEPTH)]
    assert radar.queue_deep_analysis([row()], now=NOW) == 0
    client.queue.clear()
    assert radar.queue_deep_analysis([row(eligible=False)], now=NOW) == 0


def test_worker_status_is_written_without_breaking_analysis(client):
    radar.mark_analysis_status(client, {"ref": "one"}, "failed")
    assert json.loads(client.get(radar.STATUS_PREFIX + "one"))["status"] == "failed"


@pytest.mark.parametrize("record,stored,expected", [
    (None, True, "failed"),
    ({"title": "failure", "collection_failed": True}, True, "failed"),
    ({"title": "success"}, False, "failed"),
    ({"title": "success"}, True, "completed"),
])
def test_worker_records_terminal_outcomes(client, monkeypatch, record, stored, expected):
    import analysis_worker

    monkeypatch.setattr(analysis_worker, "get_client", lambda: client)
    monkeypatch.setattr(analysis_worker, "process_summary_job", lambda c: False)
    monkeypatch.setattr(analysis_worker, "analyze_one", lambda job: record)
    def store(c, result):
        if not stored:
            raise RuntimeError("unavailable")
    monkeypatch.setattr(analysis_worker, "store_result", store)
    client.queue.append(json.dumps({"ref": "one", "title": "one"}))
    analysis_worker._run_once()
    assert json.loads(client.get(radar.STATUS_PREFIX + "one"))["status"] == expected


def test_public_row_does_not_include_internal_context():
    public = radar.public_row({"names": ["ExampleRat"], "pirs": ["private-pir"],
                               "assets": ["private-asset"], "summary": "report"})
    assert "pirs" not in public
    assert "assets" not in public


def test_refresh_only_changes_existing_campaigns():
    from refresh_campaign_evidence import refresh_payload

    e = event()
    payload = {"generated_at": "2026-09-30T00:00:00Z", "narrative": "original summary",
               "period_label": "original period", "campaigns": [
                   {"names": ["ExampleRat"], "first_seen": "2026-09-28",
                    "items": [{"ref": radar.common_utils.event_ref(e["id"])}]}]}
    result = refresh_payload(payload, {radar.common_utils.event_ref(e["id"]): e})
    assert result["narrative"] == "original summary"
    assert result["period_label"] == "original period"
    assert result["campaigns"][0]["assessment"]["kind"] == "malware"


def test_recollection_does_not_reset_first_seen(tmp_path):
    path = tmp_path / "events.jsonl"
    entries = [event("same", fetched_at="2026-07-01T00:00:00Z"),
               event("same", novelty="update"),
               event("other", source="other", url="https://other.example/2", novelty="update"),
               event("future", fetched_at="2027-01-01T00:00:00Z", malware_family="FutureRat", title="FutureRat")]
    path.write_text("\n".join(json.dumps(e) for e in entries), encoding="utf-8")
    rows = radar.detect(path, now=NOW)
    assert len(rows) == 1
    assert rows[0]["first_seen"] == "2026-07-01"
    assert len(rows[0]["items"]) == 2


def test_informational_article_does_not_seed_a_campaign(tmp_path):
    path = tmp_path / "events.jsonl"
    entries = [event("a", category="제품행사"), event("b", category="기술동향", source="other")]
    path.write_text("\n".join(json.dumps(e) for e in entries), encoding="utf-8")
    assert radar.detect(path, now=NOW) == []


@pytest.mark.parametrize("text,negative", [
    ("We do not have confirmation of in-the-wild deployment.", True),
    ("Microsoft is not aware of any attacks exploiting this flaw.", True),
    ("실제 공격에 사용됐는지는 확인되지 않았다.", True),
    ("AI 침투 도구 연관 정황. 실제 공격 활용 여부는 미확인", True),
    # 유출 데이터 악용에 관한 문장이 다음 문장의 "attack"까지 이어 읽히면 안 된다.
    ("Customer data was stolen but no misuse is confirmed. Trend Micro has confirmed that the attack was contained.", False),
    ("Microsoft has not confirmed how many organizations were attacked.", False),
    # 경로·시점이 미상이라는 말은 공격이 없었다는 말이 아니다.
    ("실제 침투 시점과 공격 경로는 확인되지 않았다.", False),
])
def test_negative_phrase_must_negate_real_world_use_in_one_sentence(text, negative):
    assert bool(radar.UNCONFIRMED_RE.search(text)) is negative


def test_one_outlet_negative_does_not_override_two_research_observations():
    microsoft = event()
    crowdstrike = event("cs", url="https://www.crowdstrike.com/blog/cs", source="crowdstrike")
    outlet = event("news", url="https://news.example/n", source="news",
                   summary="Researchers say there is no evidence of in-the-wild deployment.")
    result = radar.assess_evidence([microsoft, crowdstrike, outlet], ["ExampleRat"])
    assert result["activity"] == "reported"
    assert result["auto_eligible"] is True
    assert any(entry["basis"].startswith("수집 요약에 실전 사용 미확인") for entry in result["evidence"])
    # 연구기관 관측이 한 곳뿐이면 여전히 근거 상충으로 보류한다.
    assert radar.assess_evidence([microsoft, outlet], ["ExampleRat"])["activity"] == "conflicting"


def test_cards_whose_articles_all_belong_to_a_larger_card_fold_into_it():
    articles = {name: event(name) for name in "abcde"}
    pick = lambda keys: {key: articles[key] for key in keys}  # noqa: E731
    groups = radar._fold_contained([
        {"names": ["Autohunt"], "events": pick("bc"), "first": "2026-08-01"},
        {"names": ["NemesIIS"], "events": pick("abcd"), "first": "2026-09-28"},
        {"names": ["ARTEX"], "events": pick("de"), "first": "2026-09-20"},
    ])
    assert [g["names"] for g in groups] == [["NemesIIS", "Autohunt"], ["ARTEX"]]
    assert groups[0]["first"] == "2026-09-28"


def korean(identifier, source, title, body, **overrides):
    values = dict(source=source, title=title, body_chars=body,
                  url="https://www.{}.com/news/articleView.html?idxno={}".format(source, identifier),
                  summary="국내 병원을 노린 랜섬웨어", malware_family="NightSpire",
                  attack_techniques=["T1486", "T1078"], iocs=[])
    values.update(overrides)
    return event(identifier, **values)


def test_domestic_outlets_corroborate_a_korean_incident_with_transliterated_titles():
    advisory = korean("1", "boannews", "경찰청-KISA, 병원 노린 랜섬웨어 '나이트스파이어' 주의보", 1070)
    spread = korean("2", "dailysecu", "국내 병·의원 136곳 해킹 침입 확인…랜섬웨어 공격 확산", 299, attack_techniques=[])
    claim = korean("3", "dailysecu", "해킹조직 나이트스파이어, 기업 해킹 주장", 300)
    result = radar.assess_evidence([advisory, spread, claim], ["NightSpire"])
    assert result["auto_eligible"] is True
    assert result["activity_label"].startswith("국내 복수 매체")
    rows = radar._build_rows([{"names": ["NightSpire"], "first": "2026-09-28",
                               "events": {e["id"]: e for e in (spread, advisory, claim)}}])
    assert rows[0]["items"][0]["title"].startswith("경찰청-KISA")
    assert [item["auto_candidate"] for item in rows[0]["items"]] == [True, False, False]
    # 한 매체의 보도나 유출 주장만으로는 자동 분석하지 않는다.
    assert not radar.assess_evidence([advisory, claim], ["NightSpire"])["auto_eligible"]
    assert not radar.assess_evidence([advisory], ["NightSpire"])["auto_eligible"]


def test_listing_pages_and_in_other_news_do_not_count_as_reports(tmp_path):
    path = tmp_path / "events.jsonl"
    entries = [event(),
               event("tag", source="bleepingcomputer", url="https://news.google.com/rss/articles/t",
                     title="Latest ExampleRat news"),
               event("roundup", source="securityweek", url="https://www.securityweek.com/in-other-news-x/",
                     title="In Other News: ExampleRat, Celebrity Passports Exposed")]
    path.write_text("\n".join(json.dumps(e) for e in entries), encoding="utf-8")
    assert radar.detect(path, now=NOW) == []


def test_generic_descriptions_and_product_names_are_not_campaign_names():
    assert radar.split_entities("Python RAT, Falcon, infostealer, Cobalt Strike, LawfulRAT") == ["LawfulRAT"]


def test_justice_and_sanction_news_is_not_an_attack_report():
    report = event(url="https://news.example/doj", source="news",
                   title="DOJ: ExampleRat used in at least 44 ransomware attacks")
    assert not radar.direct_attack_report(report, ["ExampleRat"])


def test_history_of_a_campaign_sharing_one_article_is_not_reused(client):
    radar.QUEUE_STATE_FILE.write_text(json.dumps({"version": 2, "records": {"artex": {
        "refs": ["a1", "a2", "a3", "shared"], "names": ["artex"], "status": "failed",
        "attempts": 2, "requested_at": NOW.isoformat()}}}), encoding="utf-8")
    candidate = row("n1", ["NemesIIS"])
    for ref in ("n2", "shared"):
        candidate["items"].append(dict(candidate["items"][0], ref=ref, research_source=False))
    assert radar.queue_deep_analysis([candidate], now=NOW) == 1
    assert candidate["auto_analysis"]["status"] == "queued"


def test_history_keeps_the_current_bundle_instead_of_every_article_ever_seen(client):
    # 실측(2026-12-17): 이력이 기사 묶음을 날마다 합집합으로 쌓아 "cairn" 기록이 238건이
    # 되었고, 새 캠페인 NemesIIS가 그 이력과 CAIRN의 시도 횟수를 물려받았다.
    first = row("n1", ["NemesIIS"])
    first["items"].append(dict(first["items"][0], ref="old"))
    radar.queue_deep_analysis([first], now=NOW)
    later = row("n1", ["NemesIIS"])
    later["items"].append(dict(later["items"][0], ref="new"))
    radar.queue_deep_analysis([later], now=NOW)
    record = json.loads(radar.QUEUE_STATE_FILE.read_text(encoding="utf-8"))["records"]["nemesiis"]
    assert record["refs"] == ["n1", "new"]
    other = row("old", ["OtherRat"])
    other["items"].append(dict(other["items"][0], ref="x1"))
    assert radar.queue_deep_analysis([other], now=NOW) == 1
    assert "otherrat" in json.loads(radar.QUEUE_STATE_FILE.read_text(encoding="utf-8"))["records"]


def test_manual_analysis_of_an_unrelated_side_article_is_not_campaign_completion(client):
    candidate = row()
    candidate["items"].append({"ref": "product-news", "url": "https://news.example/p",
                               "title": "Browser hardens against ExampleRat lures", "body_available": True,
                               "research_source": False, "auto_candidate": False})
    client.set("analysis:product-news", json.dumps({"analysis": "report"}))
    assert radar.queue_deep_analysis([candidate], now=NOW) == 1
    assert "analysis_ref" not in candidate


@pytest.mark.parametrize("job,trigger", [
    ({"ref": "one", "title": "one", "auto_campaign_key": "examplerat"}, "campaign"),
    ({"ref": "one", "title": "one"}, "request"),
])
def test_worker_marks_whether_an_insight_came_from_the_campaign_radar(client, monkeypatch, job, trigger):
    import analysis_worker

    stored = []
    monkeypatch.setattr(analysis_worker, "get_client", lambda: client)
    monkeypatch.setattr(analysis_worker, "process_summary_job", lambda c: False)
    monkeypatch.setattr(analysis_worker, "analyze_one", lambda job: {"title": "result"})
    monkeypatch.setattr(analysis_worker, "store_result", lambda c, record: stored.append(record))
    client.queue.append(json.dumps(job))
    analysis_worker._run_once()
    assert stored[0]["trigger"] == trigger
