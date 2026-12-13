"""오늘의 보안 지식 용어 풀이와 근거 검사."""
import daily_knowledge

ISSUE = {
    "id": "d189", "title": "CVE-2026-142748 외 4건",
    "summary": "**마이크로소프트 IIS NemesIIS 취약점 활성 악용** 공개된 8건 중 CVE-2026-142748 악용이 10개 IP에서 54건 포착되었습니다.",
    "action": "인터넷 노출된 IIS 서버에 12월 8일자 보안 업데이트를 즉시 적용하세요.",
    "products": ["Microsoft IIS"], "cves": ["CVE-2026-142748"],
    "sources": [{"url": "https://unit42.example-vendor.com/nemesiis", "title": "NemesIIS actively exploited"}],
}
GOOD = """[제목]
원격 코드 실행
[뜻]
다른 곳에서 보낸 요청을 통해 컴퓨터에서 프로그램 명령을 실행하는 것을 뜻합니다.
[뉴스에서 왜 중요할까]
보도된 IIS 취약점은 로그인을 거치기 전에도 악용될 수 있어, 계정이 없는 사람도 서버에 명령을 실행할 수 있습니다."""


def test_valid_card_is_attached_with_issue_and_source():
    payload = {"period": "daily", "briefing": {"status": "ready", "issues": [ISSUE]}}
    card = daily_knowledge.attach(payload, llm=lambda prompt: GOOD)
    assert payload["briefing"]["knowledge"] is card
    assert card["title"] == "원격 코드 실행"
    assert card["definition"].endswith("뜻합니다.")
    assert card["issue"] == "마이크로소프트 IIS NemesIIS 취약점 활성 악용"
    assert card["source"]["url"] == ISSUE["sources"][0]["url"]


def test_generic_invented_or_repeated_cards_are_rejected():
    generic = GOOD.replace("다른 곳에서", "각별한 주의가 필요합니다. 다른 곳에서")
    assert "일반론" in daily_knowledge.problem(daily_knowledge.parse(generic), ISSUE)
    invented = GOOD.replace("IIS 취약점", "CVE-2026-999999 취약점")
    assert "CVE" in daily_knowledge.problem(daily_knowledge.parse(invented), ISSUE)
    number = GOOD.replace("IIS 취약점", "IIS 10.0.17763 버전 취약점")
    assert "수치" in daily_knowledge.problem(daily_knowledge.parse(number), ISSUE)
    for name in ("machineKey", "web.config", "웹.config", "validateIntegratedModeConfiguration"):
        made_up = GOOD.replace("IIS 취약점", name + " 설정의 취약점")
        assert "설정·파일 이름" in daily_knowledge.problem(daily_knowledge.parse(made_up), ISSUE), name
    assert not daily_knowledge.problem(daily_knowledge.parse(GOOD.replace("IIS 취약점", "IIS ASP.NET 취약점")), ISSUE)
    repeated = GOOD.replace(
        "다른 곳에서 보낸 요청을 통해 컴퓨터에서 프로그램 명령을 실행하는 것을 뜻합니다.",
        "마이크로소프트 IIS NemesIIS 취약점 활성 악용 공개된 8건 중 CVE-2026-142748 악용이 10개 IP에서 54건 포착되었습니다.")
    assert "되풀이" in daily_knowledge.problem(daily_knowledge.parse(repeated), ISSUE)
    directive = GOOD.replace("있습니다.", "있는지 점검하십시오.")
    assert "지시" in daily_knowledge.problem(daily_knowledge.parse(directive), ISSUE)
    verbose_title = GOOD.replace("원격 코드 실행\n[뜻]", "로그인 없이 서버를 장악하는 원격 코드 실행 원리\n[뜻]")
    assert daily_knowledge.problem(daily_knowledge.parse(verbose_title), ISSUE)
    assert "비었습니다" in daily_knowledge.problem(daily_knowledge.parse("[제목]\n제목만"), ISSUE)


def test_failure_leaves_no_card_and_weekly_or_unready_reports_are_skipped():
    calls = []
    payload = {"period": "daily", "briefing": {"status": "ready", "issues": [ISSUE], "knowledge": {"old": 1}}}
    assert daily_knowledge.attach(payload, llm=lambda prompt: calls.append(prompt) or "엉뚱한 답") is None
    assert "knowledge" not in payload["briefing"] and len(calls) == 2
    assert "이전 답의 문제" in calls[1]
    for payload in ({"period": "weekly", "briefing": {"status": "ready", "issues": [ISSUE]}},
                    {"period": "daily", "briefing": {"status": "needs_summary", "issues": [ISSUE]}}):
        assert daily_knowledge.attach(payload, llm=lambda prompt: GOOD) is None


def test_model_error_does_not_break_the_report():
    def broken(prompt):
        raise TimeoutError
    payload = {"period": "daily", "briefing": {"status": "ready", "issues": [ISSUE]}}
    assert daily_knowledge.attach(payload, llm=broken) is None
