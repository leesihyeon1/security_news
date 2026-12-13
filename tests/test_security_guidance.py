from datetime import datetime, timezone

import requests
from bs4 import BeautifulSoup

import compliance_evidence
import security_guidance


def test_public_guides_keep_post_date_and_canonical_article_link():
    markup = BeautifulSoup("""
        <table><tbody>
        <tr><td>TLP:CLEAR</td><td><a href="/kr/bbs/view.do?nttId=123&amp;pageIndex=2">
        침해사고 대응 가이드 개정판</a></td><td>2026-12-01</td></tr>
        <tr><td>TLP:AMBER</td><td><a href="/kr/bbs/view.do?nttId=124">
        보안 가이드</a></td><td>2026-12-02</td></tr>
        <tr><td>TLP:CLEAR</td><td><a href="https://example.org/kr/bbs/view.do?nttId=125">
        보안 가이드</a></td><td>2026-12-02</td></tr>
        <tr><td>TLP:CLEAR</td><td><a href="/kr/bbs/view.do?nttId=126">
        보안 가이드</a></td><td>2026-12-99</td></tr>
        </tbody></table>
    """, "html.parser")
    row, = security_guidance.parse_guides("krcert", markup, "2026-12-10")
    assert row["published_at"] == "2026-12-01"
    assert row["topic"] == "사고 대응"
    assert row["change"] == "revised"
    assert row["url"] == ("https://www.krcert.or.kr/kr/bbs/view.do?bbsId=B0000127"
                          "&menuNo=205021&nttId=123")


def test_revision_keeps_promulgation_and_effective_dates_separate():
    markup = BeautifulSoup("""
        <div class="subtit1">[시행 2027. 3. 9.] [법률 제21910호, 2026. 9. 8., 일부개정]</div>
        <div class="subtit1">[시행 2026. 9. 11.] [법률 제21445호, 2026. 3. 10., 일부개정]</div>
    """, "html.parser")
    future, active = security_guidance.parse_law("privacy-act", markup, "2026-12-10")
    assert future["published_at"] == "2026-09-08"
    assert future["effective_at"] == "2027-03-09"
    assert future["url"].endswith("/(20270309,21910,20260908)")
    assert active["effective_at"] == "2026-09-11"


def test_publication_reuses_last_snapshot_for_unavailable_source(tmp_path):
    now = datetime(2026, 12, 9, 16, tzinfo=timezone.utc)
    row = {"id": "kisa:15", "source": "kisa", "published_at": "2026-12-09"}

    def collect(source, today):
        assert today == "2026-12-10"
        return [row] if source == "kisa" else []

    def skip_evidence(*args):
        pass

    first = security_guidance.publish(tmp_path, now=now, collect=collect, publish_evidence=skip_evidence)

    def unavailable(source, today):
        raise requests.Timeout

    assert security_guidance.publish(tmp_path, now=now, collect=unavailable, publish_evidence=skip_evidence) == first
    assert not (tmp_path / "security-guidance.tmp").exists()


def test_finance_proposal_has_comment_deadline_and_no_effective_date():
    markup = BeautifulSoup("""
    <li><a href="/po040301/view?noticeId=123">전자금융감독규정 규정변경예고</a>
    예고기간 : 2026-11-18 ~ 2026-11-30</li>
    <li><a href="/po040301/view?noticeId=124">보험업법 개정 입법예고</a>
    예고기간 : 2026-11-18 ~ 2026-11-30</li>
    """, "html.parser")
    row, = security_guidance.parse_notices("fsc-notice", markup, "2026-12-10")
    assert (row["kind"], row["topic"], row["deadline"], row["effective_at"]) == (
        "proposal", "금융", "2026-11-30", "")


def test_latest_alert_rule_requires_explicit_urgency():
    markup = BeautifulSoup("""
    <table><tbody><tr><td><a href="/kr/bbs/view.do?nttId=123">제품 정기 보안 업데이트 권고</a></td>
    <td>2026-12-09</td></tr><tr><td><a href="/kr/bbs/view.do?nttId=124">제품 취약점 실제 악용 확인</a></td>
    <td>2026-12-10</td></tr></tbody></table>
    """, "html.parser")
    routine, urgent = security_guidance.parse_notices("krcert-alert", markup, "2026-12-10")
    assert routine["kind"] == "advisory"
    assert urgent["kind"] == "urgent"


def test_version_evidence_does_not_mix_effective_dates():
    markup = BeautifulSoup("""
    <div><div class="subtit1">[시행 2027. 3. 9.] [법률 제21910호, 2026. 9. 8., 일부개정]</div>
    <div class="pgroup"><p>제28조 적용 기준을 변경한다.</p><p>부칙 시행일을 정한다.</p></div></div>
    <div><div class="subtit1">[시행 2027. 9. 9.] [법률 제21910호, 2026. 9. 8., 일부개정]</div>
    <div class="pgroup"><p>제30조 다른 항목을 변경한다.</p></div></div>
    """, "html.parser")
    rows = security_guidance.parse_law("privacy-act", markup, "2026-12-10")
    documented = compliance_evidence.revision_evidence(rows, markup)
    assert documented[rows[0]["id"]]["sections"][0]["label"] == "제30조"
    assert [part["label"] for part in documented[rows[1]["id"]]["sections"]] == ["제28조", "부칙"]


def test_pipc_current_guide_tag_and_layout_whitespace_are_removed_from_titles():
    markup = BeautifulSoup("""
        <table><tbody>
        <tr><td><a href="/np/cop/bbs/selectBoardArticle.do?nttId=901">[현재 안내서]
\t\t\t    \t\t\t    개인정보 유출등 대응 안내서</a></td><td>2026-12-01</td></tr>
        <tr><td><a href="/np/cop/bbs/selectBoardArticle.do?nttId=902">[과거 안내서] 개인정보 안내서</a></td><td>2026-12-01</td></tr>
        </tbody></table>
    """, "html.parser")
    rows = security_guidance.parse_guides("pipc", markup, "2026-12-10")
    assert [row["title"] for row in rows] == ["개인정보 유출등 대응 안내서"]
    assert security_guidance.clean_title("[현재 안내서]\n\t\t 공공 AX 프라이버시 보호 안내서") == "공공 AX 프라이버시 보호 안내서"
    assert security_guidance.clean_title("AI 에이전트 [현재 안내서] 보안수칙") == "AI 에이전트 [현재 안내서] 보안수칙"


LAWMAKING_LIST = """
<table><tbody>
<tr><td>8</td><td class="subject"><a href="/gcom/ogLmPp/89596?finishIncludeYn=Y&amp;lsNm=x">개인정보 보호법 시행령 일부개정령안 입법예고</a>
<span class="ogmark_2">일부</span></td>
<td data-th="소관부처 (법령종류)"><p>개인정보보호위원회</p><p>(대통령령)</p></td><td data-th="법령분야">행정일반</td>
<td data-th="입법의견 접수기간"><p>2026. 11. 23.</p><p>~2027. 1. 4.</p></td></tr>
<tr><td>7</td><td class="subject"><a href="/gcom/ogLmPp/89288">개인정보 보호위원회 직제 시행규칙 일부개정령안 입법예고</a></td>
<td data-th="소관부처 (법령종류)"><p>개인정보보호위원회</p></td>
<td data-th="입법의견 접수기간"><p>2026. 11. 3.</p><p>~2026. 11. 10.</p></td></tr>
<tr><td>6</td><td class="subject"><a href="/gcom/ogLmPp/87894">정보통신망 이용촉진 및 정보보호 등에 관한 법률 시행령 일부개정령(안) 입법예고</a></td>
<td data-th="소관부처 (법령종류)"><p>방송미디어통신위원회</p></td>
<td data-th="입법의견 접수기간"><p>2026. 8. 3.</p><p>~2026. 8. 25.</p></td></tr>
</tbody></table>
"""


def test_lawmaking_keeps_only_notices_for_tracked_laws_with_their_comment_deadline():
    rows, seen = security_guidance.parse_lawmaking("ogLmPp", BeautifulSoup(LAWMAKING_LIST, "html.parser"), "2026-12-13")
    assert seen == 3
    by_id = {row["id"]: row for row in rows}
    assert set(by_id) == {"lawmaking:ogLmPp:89596", "lawmaking:ogLmPp:87894"}
    assert not any("직제" in row["title"] for row in rows)
    privacy = by_id["lawmaking:ogLmPp:89596"]
    assert privacy["agency"] == "개인정보보호위원회"
    assert (privacy["published_at"], privacy["deadline"]) == ("2026-11-23", "2027-01-04")
    assert privacy["url"] == "https://opinion.lawmaking.go.kr/gcom/ogLmPp/89596"
    assert security_guidance.law_subject(privacy["title"]) == "privacy-decree"
    assert security_guidance.law_subject(by_id["lawmaking:ogLmPp:87894"]["title"]) == "network-decree"


def test_board_copy_of_a_central_notice_is_dropped():
    central = {"id": "lawmaking:ogLmPp:89596", "kind": "proposal", "source": "lawmaking", "related_series": "privacy-decree",
               "title": "개인정보 보호법 시행령 일부개정령안 입법예고", "published_at": "2026-11-23"}
    board = {"id": "pipc-notice:1", "kind": "proposal", "source": "pipc-notice", "related_series": "privacy-decree",
             "title": "「개인정보 보호법 시행령」 일부개정령(안) 입법예고", "published_at": "2026-11-24"}
    other = {**board, "id": "pipc-notice:2", "published_at": "2026-09-16"}
    rule = {**board, "id": "pipc-notice:3", "title": "개인정보 보호법 시행규칙 개정안 입법예고"}
    kept = security_guidance.drop_duplicate_proposals([central, board, other, rule])
    assert [row["id"] for row in kept] == ["lawmaking:ogLmPp:89596", "pipc-notice:2", "pipc-notice:3"]


def test_notice_revisions_listed_only_in_history_buttons_are_read():
    markup = BeautifulSoup("""
        <button data-id="history1"> 주요정보통신기반시설 취약점 분석·평가 기준 [시행 2025. 12. 24.]
        [과학기술정보통신부고시 제2025-62호, 2025. 12. 24., 일부개정] </button>
        <input name="admRulSeq" value="2100000270336">
    """, "html.parser")
    row, = security_guidance.parse_law("critical-assessment", markup, "2026-12-13")
    assert (row["published_at"], row["effective_at"], row["version_state"]) == ("2025-12-24", "2025-12-24", "active")
    assert row["agency"] == "과학기술정보통신부"


def _alert(number, title="Palo Alto Networks 제품 보안 업데이트 권고"):
    return {"id": f"krcert-alert:{number}", "source": "krcert-alert", "kind": "advisory", "title": title,
            "published_at": "2026-12-11"}


def test_security_notice_fixing_a_kev_cve_is_urgent_even_if_split_across_sections():
    items = [_alert(1), _alert(2, "Citrix 제품 보안 업데이트 권고"), _alert(3, "제품 취약점 실제 악용 확인")]
    documents = {
        # 원문 근거는 700자씩 잘리므로 CVE 번호가 두 조각으로 나뉘어 저장된다.
        "krcert-alert:1": {"sections": [{"text": "취약점 CVE-2026-03"}, {"text": "42 외 CVE-2026-1111"}]},
        "krcert-alert:2": {"sections": [{"text": "CVE-2026-2222 해결"}]},
        "krcert-alert:3": {"sections": []},
    }
    kev = {"CVE-2026-0342": {}, "CVE-2026-9999": {}}
    first, routine, titled = security_guidance.mark_exploited(items, documents, kev)
    assert (first["kind"], first["exploited_cves"]) == ("urgent", ["CVE-2026-0342"])
    assert routine["kind"] == "advisory" and "exploited_cves" not in routine
    assert titled["kind"] == "urgent" and "exploited_cves" not in titled


def test_missing_kev_or_notice_body_keeps_the_previous_urgent_judgement():
    previous = [{**_alert(1), "kind": "urgent", "exploited_cves": ["CVE-2026-0342"]}]
    documents = {"krcert-alert:1": {"sections": [{"text": "CVE-2026-0342"}]}}
    row, = security_guidance.mark_exploited([_alert(1)], documents, {}, previous)
    assert (row["kind"], row["exploited_cves"]) == ("urgent", ["CVE-2026-0342"])
    row, = security_guidance.mark_exploited([_alert(1)], {}, {"CVE-2026-0342": {}}, previous)
    assert row["kind"] == "urgent"


def test_publication_marks_kev_notices_and_skips_kev_without_notices(tmp_path):
    now = datetime(2026, 12, 11, 1, tzinfo=timezone.utc)

    def collect(source, today):
        return [_alert(1)] if source == "krcert-alert" else []

    def evidence(*args):
        return {"krcert-alert:1": {"sections": [{"text": "CVE-2026-0342"}]}}

    payload = security_guidance.publish(tmp_path, now=now, collect=collect, publish_evidence=evidence,
                                        load_kev=lambda: {"CVE-2026-0342": {}})
    row, = payload["items"]
    assert (row["kind"], row["exploited_cves"]) == ("urgent", ["CVE-2026-0342"])

    def no_alerts(source, today):
        return [{"id": "kisa:1", "source": "kisa", "published_at": "2026-12-11"}] if source == "kisa" else []

    def unexpected():
        raise AssertionError("KEV is only needed for security notices")

    security_guidance.publish(tmp_path / "other", now=now, collect=no_alerts, publish_evidence=evidence,
                              load_kev=unexpected)


def test_evidence_reads_a_full_day_of_security_notices(tmp_path, monkeypatch):
    rows = [{**_alert(number), "url": f"https://www.krcert.or.kr/{number}"} for number in range(10)]
    read = []
    monkeypatch.setattr(compliance_evidence, "_one", lambda row: read.append(row["id"]) or {})
    compliance_evidence.publish(tmp_path, rows, {})
    assert len(read) == 8
