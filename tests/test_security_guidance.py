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
