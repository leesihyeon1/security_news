import json

import common_utils
import generate_report
from report_briefing import bind_briefing, narrative_problem, parse_narrative, select_issues


def article(ref="one", **extra):
    return {"ref": ref, "title": "Antino 백도어 분석", "summary": "Antino가 Microsoft Graph API를 명령 제어에 악용합니다.",
            "url": "https://example.test/" + ref, "source_label": "리서치", "level": "P1",
            "category": "공격캠페인", **extra}


def test_article_without_cve_card_is_selected_and_public(monkeypatch):
    captured = []
    narrative = ("[총평]\n이날은 정상 클라우드 서비스를 명령 제어 통로로 쓰는 공격이 두드러졌습니다. "
                 "Antino 백도어는 Microsoft Graph API로 명령을 주고받아 업무 통신처럼 보입니다. "
                 "Graph API를 호출하는 비정상 프로세스와 앱 권한부터 점검하세요.\n\n[핵심 위협 TOP 3]\n1. **Antino의 클라우드 통신 악용** Graph API가 명령 제어에 악용됩니다.\n\n[권고 조치]\n1. Graph API에 접근하는 비정상 프로세스와 앱 권한을 점검하세요.")

    def generate(prompt, **kwargs):
        captured.append(prompt)
        return narrative

    monkeypatch.setattr(common_utils, "llm_generate", generate)
    payload = {"period": "daily", "stats": {"total": 89}, "cards": [],
               "overseas": {"highlights": [article(matched_assets=["PRIVATE-HOST"], pirs=["PIR-SECRET"])]}}
    generate_report.refresh_public_summary(payload)
    assert payload["briefing"]["status"] == "ready"
    issue = payload["briefing"]["issues"][0]
    assert issue["ref"] == "one"
    assert issue["sources"][0]["url"] == "https://example.test/one"
    assert "앱 권한" in issue["action"]
    assert "PRIVATE-HOST" not in json.dumps(payload["briefing"])
    # 요약 한 번 + 오늘의 보안 지식(실패 시 한 번 더). 어느 호출에도 내부 맥락이 들어가지 않는다.
    assert all("PIR-SECRET" not in prompt and "PRIVATE-HOST" not in prompt for prompt in captured)
    assert sum("공개 보안 대시보드의 AI 요약" in prompt for prompt in captured) == 1
    # 총평이 기간 전체 요약으로 통과하면 이슈별 목록으로 덮어쓰지 않는다.
    assert payload["briefing"]["overview"].startswith("이날은 정상 클라우드 서비스를")


def test_duplicate_article_urls_and_same_cve_do_not_fill_top_three():
    rows = [article("a", summary="CVE-2026-12345를 악용합니다."),
            article("b", url="https://tracker.test/api/click?url=https%3A%2F%2Fexample.test%2Fa"),
            article("c", summary="CVE-2026-12345의 공격 후속 보도입니다."),
            article("d", summary="서로 다른 공격 캠페인입니다.")]
    assert [row["ref"] for row in select_issues([], rows)] == ["a", "d"]


def test_overview_uses_every_selected_issue_and_keeps_its_cves(monkeypatch):
    narrative = (
        "[총평]\n보안 점검이 필요합니다.\n\n"
        "[핵심 위협 TOP 3]\n"
        "1. **Orion 서버 취약점 악용** CVE-2026-10001의 악용이 확인됐습니다. 패치가 제공됐습니다.\n"
        "2. **한빛기관 개인정보 유출** 위탁업체 서버 침해로 약 4만 명이 영향을 받았습니다.\n"
        "3. **체코 내무부 사이버공격** 여권과 신분증 업무가 일시 중단됐습니다.\n\n"
        "[권고 조치]\n1. Orion 서버에 보안 업데이트를 적용합니다.\n"
        "2. 위탁업체의 접근 로그를 점검합니다.\n3. 대민 업무 복구 절차를 점검합니다."
    )
    monkeypatch.setattr(common_utils, "llm_generate", lambda *args, **kwargs: narrative)
    cards = [{"cve": "CVE-2026-10001 / CVE-2026-10002", "summary": "Orion CVE-2026-10001 관련 보도", "level": "P1"}]
    articles = [
        article("leak", title="한빛기관 개인정보 유출", level="P2", category="개인정보유출"),
        article("outage", title="체코 내무부 사이버공격", level="P2", category="침해사고", summary="여권 발급 업무가 중단됐습니다."),
    ]
    issues = select_issues(cards, articles)
    result = generate_report.ai_public_narrative("오늘", {"total": 3}, cards, issues=issues)
    payload = bind_briefing({}, issues, result)
    lines = payload["briefing"]["overview"].splitlines()
    assert len(lines) == 3 and all(line.startswith("- **") for line in lines)
    assert "Orion" in lines[0] and all(lines[0].count(cve) == 1 for cve in issues[0]["cves"])
    assert issues[0]["cves"] == ["CVE-2026-10001", "CVE-2026-10002"]
    assert "한빛기관" in lines[1] and "4만 명" in lines[1]
    assert "체코 내무부" in lines[2] and "여권과 신분증" in lines[2]
    assert parse_narrative(result)["actions"] == parse_narrative(narrative)["actions"]


def test_p1_non_cve_campaign_is_not_crowded_out_by_cards():
    cards = [{"cve": f"CVE-2026-1234{i}", "level": "P1", "summary": f"CVE-2026-1234{i}가 악용됩니다.",
              "items": [{"url": f"https://vendor.test/{i}", "source_label": "공급사"},
                        {"url": f"https://news.test/{i}", "source_label": "기사"}]} for i in range(3)]
    issues = select_issues(cards, [article()])
    assert len(issues) == 3
    assert any(row["ref"] == "one" for row in issues)


def test_p2_items_cover_distinct_threat_categories_before_repeating_one():
    rows = [article("one", category="공격캠페인"),
            article("second", category="취약점", summary="서버 취약점이 확인됐습니다."),
            article("third", category="취약점", summary="다른 서버 취약점이 확인됐습니다."),
            article("fourth", category="침해사고", summary="침해 사고가 확인됐습니다.")]
    for row in rows:
        row["level"] = "P2"
    assert [row["category"] for row in select_issues([], rows)] == ["취약점", "침해사고", "공격캠페인"]


def test_no_candidates_skips_model_and_reports_insufficient_evidence(monkeypatch):
    monkeypatch.setattr(common_utils, "llm_generate", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no call")))
    payload = {"stats": {"total": 0}}
    generate_report.refresh_public_summary(payload)
    assert payload["briefing"]["status"] == "empty"
    assert payload["narrative"] == ""


def test_repeated_empty_issues_summary_is_rejected():
    text = "[총평]\n세부 위협 정보가 없습니다.\n\n[핵심 위협 TOP 3]\n1. Issues 필드가 비어 있습니다.\n2. Issues 필드가 비어 있습니다.\n\n[권고 조치]\n1. 원문을 확인하세요.\n2. 원문을 확인하세요."
    assert narrative_problem(text)
    payload = bind_briefing({}, select_issues([], [article()]), text)
    assert payload["briefing"]["status"] == "needs_summary"
    assert payload["narrative"] == ""
    assert not payload["briefing"]["issues"][0]["action"]


def test_duplicated_actions_are_rejected_without_placeholder_words():
    text = "[총평]\n서로 다른 위협이 보도됐습니다.\n\n[핵심 위협 TOP 3]\n1. 위협 하나입니다.\n2. 위협 둘입니다.\n\n[권고 조치]\n1. 접근 로그를 점검하세요.\n2. 접근 로그를 점검하세요."
    assert "반복" in narrative_problem(text)


def test_weekly_prompt_has_distinct_scope_and_unknown_cves_are_rejected(monkeypatch):
    prompts = []
    def generate(prompt, **kwargs):
        prompts.append(prompt)
        return "[총평]\n이번 주 위협입니다.\n\n[핵심 위협 TOP 3]\n1. CVE-2026-99999를 악용합니다.\n\n[권고 조치]\n1. 관련 패치를 적용하세요."
    monkeypatch.setattr(common_utils, "llm_generate", generate)
    import pytest
    with pytest.raises(RuntimeError, match="CVE"):
        generate_report.ai_public_narrative("이번 주", {"total": 1}, [], articles=[article()], period="weekly")
    assert len(prompts) == 2
    assert "전주 자료가 없으므로" in prompts[0]


def test_a_flaw_story_without_cve_numbers_neither_repeats_a_card_nor_poses_as_a_campaign():
    """2026-12-19: Dark Reading의 바라쿠다·시스코 KEV 기사가 바라쿠다 ESG 항목과 함께 핵심 위협에 실렸다."""
    cards = [{"cve": "CVE-2026-151754", "level": "P1", "summary": "바라쿠다 ESG CVE-2026-151754가 악용됐습니다.",
              "products": ["Barracuda Email Security Gateway"],
              "items": [{"url": "https://vendor.test/esg", "source_label": "공급사"}]},
             {"cve": "CVE-2026-152654", "level": "P1", "summary": "소닉월 SMA1000 CVE-2026-152654 악용 시도가 경고됐습니다.",
              "products": ["SonicWall SMA1000"], "items": [{"url": "https://vendor.test/sma", "source_label": "공급사"}]}]
    same_flaw = article("edge", title="Max-Severity Cisco, Barracuda Edge Device Flaws Under Attack",
                        category="취약점", summary="시스코와 바라쿠다 에지 장비 취약점이 악용됐습니다.")
    campaign = article("iran", title="Suspected Iranian Hackers Use Fake News Sites",
                       summary="이란 연계 조직이 가짜 언론사 사이트로 백도어를 유포했습니다.")
    issues = select_issues(cards, [same_flaw, campaign])
    assert [row["id"] for row in issues][-1] == "iran"
    assert "edge" not in [row["id"] for row in issues]


def test_context_adds_one_incident_per_region_that_the_top_issues_left_out():
    from report_briefing import select_context
    issues = [{"sources": [{"url": "https://example.test/taken"}], "url": ""}]
    payload = {"domestic": {"highlights": [
        article("taken", level="P1", category="침해사고", summary="이미 핵심 위협에 있습니다."),
        article("dom", level="P2", category="공급망공격", summary="협력사를 거친 연쇄 침해가 보도됐습니다."),
        article("vuln", level="P1", category="취약점", summary="취약점은 총평 맥락에 넣지 않습니다.")]},
        "overseas": {"highlights": [
            article("p2", level="P2", category="공격캠페인", summary="해외 캠페인 둘째 후보입니다."),
            article("p1", level="P1", category="공격캠페인", summary="해외 캠페인이 먼저입니다. 둘째 문장입니다. 셋째 문장입니다.")]}}
    context = select_context(payload, issues)
    assert [(row["region"], row["summary"].split()[0]) for row in context] == [("해외 보도", "해외"), ("국내 보도", "협력사를")]
    assert context[0]["summary"] == "해외 캠페인이 먼저입니다. 둘째 문장입니다."
    column = article("column", title="[배종찬의 보안 빅데이터] 협력사 해킹되면 줄줄이 무너지는 ‘연결 함정’",
                     level="P1", category="공급망공격", summary="칼럼입니다.")
    monthly = article("monthly", title="2026년 11월 주요 APT 그룹 동향", level="P1", summary="월간 정리입니다.")
    payload["domestic"]["highlights"][:0] = [column, monthly]
    assert [row["summary"] for row in select_context(payload, issues) if row["region"] == "국내 보도"] == [
        "협력사를 거친 연쇄 침해가 보도됐습니다."]


def test_overview_must_summarize_the_whole_period_in_prose():
    from report_briefing import overview_problem
    issues = [{"cves": ["CVE-2026-151754"], "products": ["Barracuda Email Security Gateway"]},
              {"cves": ["CVE-2026-152654"], "products": ["SonicWall SMA1000"]}]
    threats = ["**바라쿠다 ESG 관리자 권한 탈취** CVE-2026-151754가 악용돼 로그가 삭제됐습니다. 배경입니다.",
               "**소닉월 SMA1000 인증 우회** CVE-2026-152654를 노린 악용 시도가 경고됐습니다."]
    good = ("이날은 경계 장비 취약점의 실제 악용이 이어졌습니다. 바라쿠다 ESG는 관리자 권한 탈취 뒤 로그를 지운 정황이 "
            "확인됐고, 소닉월 SMA1000에도 악용 시도 경고가 나왔습니다. 두 장비를 쓰는 조직은 오늘 패치와 침해 흔적 점검을 먼저 하세요.")
    assert overview_problem(good, issues, threats, {"CVE-2026-151754"}) == ""
    one_thing = ("바라쿠다 ESG에서 관리자 권한 탈취가 확인됐습니다. 장비 로그만으로는 침해 여부를 판단하기 어렵습니다. "
                 "외부 로그와 대조해 침해 흔적을 조사하세요.")
    assert "한 가지" in overview_problem(one_thing, issues, threats)
    listed = "- 바라쿠다 ESG가 악용됐습니다.\n- 소닉월 SMA1000 악용 시도가 경고됐습니다."
    assert "목록" in overview_problem(listed, issues, threats)
    assert "CVE" in overview_problem(good.replace("바라쿠다 ESG는", "바라쿠다 ESG(CVE-2026-99999)는"), issues, threats,
                                     {"CVE-2026-151754"})
    assert "수집 건수" in overview_problem("수집 기록 677건 중 " + good, issues, threats)
    assert "그대로" in overview_problem(good + " CVE-2026-151754가 악용돼 로그가 삭제됐습니다.", issues, threats,
                                       {"CVE-2026-151754"})


def test_failed_overview_is_requested_again_then_replaced_by_the_issue_list(monkeypatch):
    issues = select_issues([], [article()])
    prose = ("[총평]\n이날은 클라우드 API를 명령 제어에 쓰는 공격이 두드러졌습니다. Antino 백도어가 Graph API로 명령을 받습니다. "
             "Graph API를 호출하는 비정상 프로세스를 점검하세요.\n\n")
    body = "[핵심 위협 TOP 3]\n1. **Antino의 클라우드 통신 악용** Graph API가 명령 제어에 악용됩니다.\n\n[권고 조치]\n1. 앱 권한을 점검하세요."
    responses = iter(["[총평]\n- 목록으로 쓴 총평입니다.\n\n" + body, prose + body])
    prompts = []
    monkeypatch.setattr(common_utils, "llm_generate", lambda prompt, **kw: prompts.append(prompt) or next(responses))
    result = generate_report.ai_public_narrative("오늘", {"total": 9}, [], issues=issues,
                                                 context=[{"region": "국내", "category": "침해사고", "title": "국내 침해",
                                                           "summary": "국내 기관의 침해가 보도됐습니다."}])
    assert parse_narrative(result)["overview"].startswith("이날은 클라우드 API")
    assert "목록이 아닌 이어진 문장" in prompts[1] and "국내 기관의 침해" in prompts[0]
    responses = iter(["[총평]\n짧습니다.\n\n" + body] * 2)
    result = generate_report.ai_public_narrative("오늘", {"total": 9}, [], issues=issues)
    assert parse_narrative(result)["overview"].startswith("- **Antino의 클라우드 통신 악용**")
