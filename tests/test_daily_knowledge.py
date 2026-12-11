"""오늘의 보안 지식: 그날 첫 이슈의 공격 원리를 설명하고, 근거 없는 내용·일반론·반복은 싣지 않는다."""
import daily_knowledge

ISSUE = {
    "id": "d189", "title": "CVE-2026-142748 외 4건",
    "summary": "**마이크로소프트 IIS NemesIIS 취약점 활성 악용** 공개된 8건 중 CVE-2026-142748 악용이 10개 IP에서 54건 포착되었습니다.",
    "action": "인터넷 노출된 IIS 서버에 12월 8일자 보안 업데이트를 즉시 적용하세요.",
    "products": ["Microsoft IIS"], "cves": ["CVE-2026-142748"],
    "sources": [{"url": "https://unit42.example-vendor.com/nemesiis", "title": "NemesIIS actively exploited"}],
}
GOOD = """[제목]
인증 전 단계에서 처리되는 요청이 왜 위험한가
[핵심 원리]
웹 서버가 인증을 확인하기 전에 요청 본문을 해석하는 모듈은, 그 해석 과정의 결함만으로 로그인 없이 코드 실행까지 이어질 수 있습니다.
[놓치기 쉬운 점]
웹 방화벽이 로그인 이후 경로만 검사하도록 설정되어 있으면, 인증 전 엔드포인트로 들어오는 악성 요청은 검사 없이 통과합니다.
[오늘 확인할 것]
외부에 열린 IIS 사이트에서 인증 없이 접근 가능한 ASP.NET 엔드포인트 목록을 뽑아, 웹 방화벽 검사 대상에 포함되는지 확인하세요."""


def test_valid_card_is_attached_with_issue_and_source():
    payload = {"period": "daily", "briefing": {"status": "ready", "issues": [ISSUE]}}
    card = daily_knowledge.attach(payload, llm=lambda prompt: GOOD)
    assert payload["briefing"]["knowledge"] is card
    assert card["title"].startswith("인증 전 단계")
    assert card["issue"] == "마이크로소프트 IIS NemesIIS 취약점 활성 악용"
    assert card["source"]["url"] == ISSUE["sources"][0]["url"]


def test_generic_invented_or_repeated_cards_are_rejected():
    generic = GOOD.replace("외부에 열린 IIS 사이트에서", "서버를 최신 상태로 유지하고 각별한 주의가 필요합니다. 외부에 열린 IIS 사이트에서")
    assert "일반론" in daily_knowledge.problem(daily_knowledge.parse(generic), ISSUE)
    invented = GOOD.replace("로그인 없이", "CVE-2026-999999처럼 로그인 없이")
    assert "CVE" in daily_knowledge.problem(daily_knowledge.parse(invented), ISSUE)
    number = GOOD.replace("로그인 없이", "버전 10.0.17763 이전에서 로그인 없이")
    assert "수치" in daily_knowledge.problem(daily_knowledge.parse(number), ISSUE)
    for name in ("machineKey", "web.config", "웹.config", "validateIntegratedModeConfiguration"):
        made_up = GOOD.replace("목록을 뽑아", name + " 설정과 목록을 뽑아")
        assert "설정·파일 이름" in daily_knowledge.problem(daily_knowledge.parse(made_up), ISSUE), name
    assert not daily_knowledge.problem(daily_knowledge.parse(GOOD.replace("IIS 사이트", "IIS ASP.NET 사이트")), ISSUE)
    repeated = GOOD.replace(
        "웹 서버가 인증을 확인하기 전에 요청 본문을 해석하는 모듈은, 그 해석 과정의 결함만으로 로그인 없이 코드 실행까지 이어질 수 있습니다.",
        "마이크로소프트 IIS NemesIIS 취약점 활성 악용 공개된 8건 중 CVE-2026-142748 악용이 10개 IP에서 54건 포착되었습니다.")
    assert "되풀이" in daily_knowledge.problem(daily_knowledge.parse(repeated), ISSUE)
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
