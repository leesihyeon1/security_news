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


def test_law_rows_name_the_ministry_that_countersigned_the_revision():
    markup = BeautifulSoup("""
        <div class="subtit1">[시행 2027. 3. 9.] [법률 제21910호, 2026. 9. 8., 일부개정]</div>
        <div class="pgroup">대통령 이재명 (인) 2026년 9월 8일 국무총리 한성숙
        국무위원 행정안전부 장관(개인정보 보호위원회 소관) 윤호중 ⊙법률 제21910호 개인정보 보호법 일부개정법률
        국무위원 기획재정부 장관이 정한다</div>
        <div class="subtit1">[시행 2026. 9. 11.] [법률 제21445호, 2026. 3. 10., 일부개정]</div>
    """, "html.parser")
    future, active = security_guidance.parse_law("privacy-act", markup, "2026-12-10")
    assert future["agency"] == "개인정보보호위원회"
    # 개정문이 없는 버전은 같은 법령의 최근 소관 부처를 쓴다.
    assert active["agency"] == "개인정보보호위원회"
    acting = ("대통령 권한대행 국무위원 부총리 겸 기획재정부 장관 최상목 (인) 국무총리 직무대행 국무위원 부총리 겸 "
              "기획재정부 장관 최상목 국무위원 과학기술정보통신부 장관 유상임 ⊙법률 제20732호")
    assert security_guidance.law_ministry(acting) == "과학기술정보통신부"
    assert security_guidance.law_ministry("개정문이 없다") == ""


MSIT_LIST = """
<div class="board_list">
 <div class="toggle"><a href="/bbs/view.do?sCode=user&amp;mId=109&amp;mPid=103&amp;bbsSeqNo=84&amp;nttSeqNo=3186438">
  <p class="title">(과학기술정보통신부 공고 제2026-1118호) 정보보호 및 개인정보보호 관리체계 인증 등에 관한 고시
  일부개정고시안 행정예고</p><div class="date" id="td_REG_DT_5"></div></a></div>
 <div class="toggle"><a href="/bbs/view.do?sCode=user&amp;mId=109&amp;mPid=103&amp;bbsSeqNo=84&amp;nttSeqNo=3186412">
  <p class="title">(과학기술정보통신부 공고 제2026-1006호) 신고하지 아니하고 개설할 수 있는 무선국용 무선설비의
  기술기준 일부개정(안) 행정예고</p><div class="date" id="td_REG_DT_6"></div></a></div>
 <div class="toggle"><a href="/bbs/view.do?sCode=user&amp;mId=109&amp;mPid=103&amp;bbsSeqNo=84&amp;nttSeqNo=3186315">
  <p class="title">인공지능기본법 시행령 제정안 입법예고</p><div class="date" id="td_REG_DT_7"></div></a></div>
</div>
<script>
 //$('#td_'+'REG_DT'+'_5').html('2026-11-26');
 $('#td_'+'REG_DT'+'_5').html('Nov 26, 2026');
 $('#td_'+'REG_DT'+'_6').html('Oct 13, 2026');
 $('#td_'+'REG_DT'+'_7').html('Dec 16, 2026');
</script>
"""


def test_msit_listing_reads_dates_written_by_script_and_keeps_only_security_notices():
    board = security_guidance.NOTICE_SOURCES["msit-notice"][1]
    rows = security_guidance._msit_listing(BeautifulSoup(MSIT_LIST, "html.parser"), board, "2026-12-15")
    row, = rows  # 무선설비 기준은 보안 예고가 아니고, 12월 16일 글은 아직 오지 않은 날짜다.
    assert row["id"] == "msit-notice:3186438"
    assert row["published_at"] == "2026-11-26"
    assert row["document_number"] == "과학기술정보통신부 공고 제2026-1118호"
    assert row["title"].startswith("정보보호 및 개인정보보호 관리체계")
    assert row["topic"] == "인증·ISMS-P"


def test_short_and_reposted_law_names_find_their_series():
    assert security_guidance.law_subject("인공지능기본법 시행령 제정안 입법예고") == "ai-decree"
    assert security_guidance.law_subject(
        "「정보보호 및 개인정보보호 관리체계 등에 관한 고시」 일부개정고시안 행정예고 안내") == "isms"
    assert security_guidance.law_subject("과학기술정보통신부 정보보안 기본지침 일부개정안 행정예고") == ""


def test_board_copies_keep_the_earliest_posting():
    original = {"id": "msit-notice:3186438", "kind": "proposal", "source": "msit-notice", "related_series": "isms",
                "title": "정보보호 및 개인정보보호 관리체계 인증 등에 관한 고시 일부개정고시안 행정예고",
                "published_at": "2026-11-26"}
    repost = {**original, "id": "pipc-notice:12676", "source": "pipc-notice", "published_at": "2026-11-27"}
    later = {**original, "id": "pipc-notice:9", "source": "pipc-notice", "published_at": "2026-06-01"}
    kept = security_guidance.drop_duplicate_proposals([repost, original, later])
    assert [row["id"] for row in kept] == ["msit-notice:3186438", "pipc-notice:9"]


def test_closed_proposal_links_the_first_later_version_of_the_same_instrument():
    decree = {"id": "ai-decree:2026-01-20:2026-01-22:36053", "kind": "law", "series": "ai-decree",
              "published_at": "2026-01-20", "effective_at": "2026-01-22"}
    newer = {**decree, "id": "ai-decree:2026-07-20:2026-07-21:36506", "published_at": "2026-07-20"}
    act = {"id": "ai-act:2026-01-01:2026-01-22:1", "kind": "law", "series": "ai-act",
           "published_at": "2026-01-01", "effective_at": "2026-01-22"}
    closed = {"id": "msit-notice:3186315", "kind": "proposal", "related_series": "ai-decree",
              "title": "인공지능기본법 시행령 제정안 입법예고", "published_at": "2025-11-12", "deadline": "2025-12-22"}
    still_open = {**closed, "id": "lawmaking:1", "published_at": "2026-12-01", "deadline": "2026-12-28"}
    rule = {**closed, "id": "msit-notice:2", "related_series": "ai-act", "title": "인공지능기본법 시행규칙 제정안"}
    security_guidance.link_followups([decree, newer, act, closed, still_open, rule], "2026-12-15")
    assert closed["followed_by"] == decree["id"]
    assert "followed_by" not in still_open
    assert "followed_by" not in rule  # 시행규칙 예고를 법률 개정에 잇지 않는다.


def test_comment_deadline_reads_weekday_dates_and_rejects_unrelated_dates():
    text = "3. 의견 제출 위 개정 내용에 대하여 의견이 있는 단체 또는 개인은 2026년 12월 16일(수)까지 제출"
    assert compliance_evidence.comment_deadline(text, "2026-11-26") == "2026-12-16"
    assert compliance_evidence.comment_deadline("예고기간: 2026. 11. 26.(목) ~ 2026. 12. 16.(수)") == "2026-12-16"
    effective = "의견서를 제출한 경우 2027년 6월 1일까지 시행을 유예한다"
    assert compliance_evidence.comment_deadline(effective, "2026-11-26") == ""
    garbled = ("의견서를 9Clickhere:set:46:Direction:wstring:4:마감일자 HelpState:wstring:0:  "
               "마감일자2026년 9월 30일까지 제출")
    assert compliance_evidence.clean_field_codes(garbled) == "의견서를 2026년 9월 30일까지 제출"
    assert compliance_evidence.comment_deadline(garbled, "2026-09-09") == "2026-09-30"


HWPX_SECTION = """<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section"
 xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">
 <hp:p><hp:run><hp:t>의견서를 </hp:t><hp:ctrl><hp:fieldBegin type="CLICK_HERE"><hp:parameters>
  <hp:integerParam name="Prop">9</hp:integerParam>
  <hp:stringParam name="Command">Clickhere:set:46:Direction:wstring:4:마감일자 HelpState:wstring:0:  </hp:stringParam>
  <hp:stringParam name="Direction">마감일자</hp:stringParam></hp:parameters></hp:fieldBegin></hp:ctrl>
  <hp:t>2026년 9월 30일까지</hp:t></hp:run></hp:p>
 <hp:p><hp:run><hp:tbl><hp:tr><hp:tc><hp:subList>
  <hp:p><hp:run><hp:t>기관명</hp:t></hp:run></hp:p>
  <hp:p><hp:run><hp:t>과학기술정보통신부</hp:t></hp:run></hp:p>
 </hp:subList></hp:tc></hp:tr></hp:tbl></hp:run></hp:p>
</hs:sec>"""


def test_hwpx_text_skips_field_definitions_and_reads_table_cells_once(monkeypatch):
    import io
    from zipfile import ZipFile

    data = io.BytesIO()
    with ZipFile(data, "w") as document:
        document.writestr("Contents/section0.xml", HWPX_SECTION)
    monkeypatch.setattr(compliance_evidence, "read_public", lambda url, size: data.getvalue())
    sections = compliance_evidence._hwpx_sections({"url": "https://example.go.kr/a.hwpx"})
    text = " ".join(part["text"] for part in sections)
    assert text == "의견서를 2026년 9월 30일까지 기관명 과학기술정보통신부"


def test_evidence_publish_finds_deadlines_in_saved_sections_and_rereads_garbled_hwpx(tmp_path, monkeypatch):
    import json

    saved = {
        "msit-notice:1": {"sections": [{"label": "첨부 HWPX 본문 1", "url": "u",
                                        "text": "3. 의견제출 위 개정 내용에 대하여 의견이 있는 기관, 단체 또는 개인은 "
                                                "2026년 4월 21일까지 의견서를 제출"}]},
        "msit-notice:2": {"sections": [{"label": "첨부 HWPX 본문 1", "url": "u",
                                        "text": "의견서를 9Clickhere:set:46:Direction:wstring:4:마감일자 "
                                                "HelpState:wstring:0:  마감일자2026년 9월 30일까지"}]},
    }
    (tmp_path / compliance_evidence.FILENAME).write_text(json.dumps({"documents": saved}), encoding="utf-8")
    rows = [{"id": "msit-notice:1", "kind": "proposal", "source": "msit-notice", "published_at": "2026-04-01",
             "deadline": ""},
            {"id": "msit-notice:2", "kind": "proposal", "source": "msit-notice", "published_at": "2026-09-09",
             "deadline": ""}]
    reread = []

    def unavailable(row):
        reread.append(row["id"])
        raise requests.Timeout

    monkeypatch.setattr(compliance_evidence, "_one", unavailable)
    documents = compliance_evidence.publish(tmp_path, rows, {})
    assert reread == ["msit-notice:2"]
    assert [row["deadline"] for row in rows] == ["2026-04-21", "2026-09-30"]
    assert "Clickhere" not in documents["msit-notice:2"]["sections"][0]["text"]


def test_kisa_attachments_use_the_download_endpoint_and_skip_the_license_file():
    markup = BeautifulSoup("""
        <a href="#fnPostAttachDownload" onclick="javascript:fnPostAttachDownload(2060204, '25', 1, 'KO');">
        261106_에이전틱_AI_제로트러스트_안내서.pdf (6MB)</a>
        <a href="#fndoDocumentPreview" onclick="javascript:doDocumentPreview('2060204','25','1');">미리보기</a>
        <a href="#fnPostAttachDownload" onclick="javascript:fnPostAttachDownload(99999999, 1, 1, 'KO');">공공누리.pdf</a>
    """, "html.parser")
    attachment, = compliance_evidence._attachment_links(markup, "https://www.kisa.or.kr/2060204/form?postSeq=25")
    assert attachment["title"] == "261106_에이전틱_AI_제로트러스트_안내서.pdf"
    assert attachment["url"] == ("https://www.kisa.or.kr/post/fileDownload?menuSeq=2060204&postSeq=25"
                                 "&attachSeq=1&lang_type=KO")


def test_guides_saved_without_their_pdf_are_read_again_once(tmp_path, monkeypatch):
    import json

    pdf = {"title": "안내서.pdf", "url": "https://pipc.go.kr/a.pdf"}
    saved = {
        "pipc:1": {"sections": [{"label": "공식 게시문", "text": "안내서를 마련했습니다", "url": "u"}], "attachments": [pdf]},
        "pipc:2": {"sections": [{"label": "공식 게시문", "text": "글자 없는 PDF", "url": "u"}], "attachments": [pdf],
                   "pdf_read": True},
        "pipc:3": {"sections": [{"label": "첨부 PDF 1쪽", "text": "본문", "url": "u"}], "attachments": [pdf]},
    }
    (tmp_path / compliance_evidence.FILENAME).write_text(json.dumps({"documents": saved}), encoding="utf-8")
    rows = [{"id": f"pipc:{number}", "kind": "guide", "source": "pipc", "published_at": "2026-11-05"}
            for number in (1, 2, 3)]
    reread = []

    def read(row):
        reread.append(row["id"])
        return {row["id"]: {"sections": [{"label": "첨부 PDF 1쪽", "text": "안내서 본문", "url": "u"}],
                            "attachments": [pdf], "pdf_read": True}}

    monkeypatch.setattr(compliance_evidence, "_one", read)
    documents = compliance_evidence.publish(tmp_path, rows, {})
    assert reread == ["pipc:1"]
    assert documents["pipc:1"]["sections"][0]["text"] == "안내서 본문"
