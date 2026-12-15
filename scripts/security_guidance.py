"""Publish official Korean security guidance and tracked law revisions."""

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

import compliance_evidence
from live_news import KST


FILENAME = "security-guidance.json"
LAW_ROOT = "https://www.law.go.kr"
GUIDE_SOURCES = {
    "kisa": ("KISA", "https://www.kisa.or.kr/2060204", "/2060204/form", "postSeq"),
    "krcert": ("보호나라", "https://www.krcert.or.kr/kr/bbs/list.do?bbsId=B0000127&menuNo=205021",
               "/kr/bbs/view.do", "nttId"),
    "pipc": ("개인정보보호위원회", "https://pipc.go.kr/np/cop/bbs/selectBoardList.do?bbsId=BS217&mCode=I030010000",
             "/np/cop/bbs/selectBoardArticle.do", "nttId"),
}
LAW_SOURCES = {
    "privacy-act": ("개인정보 보호법", "개인정보", "/lsRvsDocListP.do?lsId=011357"),
    "privacy-decree": ("개인정보 보호법 시행령", "개인정보", "/lsRvsDocListP.do?lsId=011468"),
    "location-act": ("위치정보의 보호 및 이용 등에 관한 법률", "개인정보", "/lsRvsDocListP.do?lsId=009882"),
    "network-act": ("정보통신망 이용촉진 및 정보보호 등에 관한 법률", "사고 대응", "/lsRvsDocListP.do?lsId=000030"),
    "cloud-act": ("클라우드컴퓨팅 발전 및 이용자 보호에 관한 법률", "클라우드", "/lsRvsDocListP.do?lsId=012266"),
    "privacy-safeguards": ("개인정보의 안전성 확보조치 기준", "개인정보",
                           "/LSW/admRulLsInfoP.do?admRulId=73493&efYd=0"),
    "isms": ("정보보호 및 개인정보보호 관리체계 인증 등에 관한 고시", "인증·ISMS-P", "/LSW/admRulLsInfoP.do?admRulId=23559&efYd=0"),
    "csap": ("클라우드컴퓨팅서비스 보안인증에 관한 고시", "클라우드", "/행정규칙/클라우드컴퓨팅서비스보안인증에관한고시"),
    "disclosure": ("정보보호 공시에 관한 고시", "보안 공시", "/LSW/admRulLsInfoP.do?admRulId=70686&efYd=0"),
    "critical-act": ("정보통신기반 보호법", "기반시설", "/lsRvsDocListP.do?lsId=009182"),
    "security-industry-act": ("정보보호산업의 진흥에 관한 법률", "보안 공시", "/lsRvsDocListP.do?lsId=012310"),
    "finance-act": ("전자금융거래법", "금융", "/lsRvsDocListP.do?lsId=010199"),
    "credit-data-act": ("신용정보의 이용 및 보호에 관한 법률", "금융", "/lsRvsDocListP.do?lsId=001540"),
    "finance-rules": ("전자금융감독규정", "금융", "/LSW/admRulLsInfoP.do?admRulId=21828&efYd=0"),
    "public-act": ("전자정부법", "공공", "/lsRvsDocListP.do?lsId=009199"),
    "public-systems": ("행정기관 및 공공기관 정보시스템 구축·운영 지침", "공공", "/LSW/admRulLsInfoP.do?admRulId=33489&efYd=0"),
    "ai-act": ("인공지능 발전과 신뢰 기반 조성 등에 관한 기본법", "AI·데이터", "/lsRvsDocListP.do?lsId=014820"),
    "ai-decree": ("인공지능 발전과 신뢰 기반 조성 등에 관한 기본법 시행령", "AI·데이터", "/lsRvsDocListP.do?lsId=015032"),
    "software-act": ("소프트웨어 진흥법", "공급망", "/lsRvsDocListP.do?lsId=000751"),
    # 의무의 세부 기준은 대부분 시행령·고시에 있다. ISMS 의무 대상, 기반시설 지정·평가, 영향평가가 여기서 정해진다.
    "network-decree": ("정보통신망 이용촉진 및 정보보호 등에 관한 법률 시행령", "사고 대응", "/lsRvsDocListP.do?lsId=004797"),
    "critical-decree": ("정보통신기반 보호법 시행령", "기반시설", "/lsRvsDocListP.do?lsId=009225"),
    "critical-assessment": ("주요정보통신기반시설 취약점 분석·평가 기준", "기반시설",
                            "/LSW/admRulLsInfoP.do?admRulId=2041446&efYd=0"),
    "finance-decree": ("전자금융거래법 시행령", "금융", "/lsRvsDocListP.do?lsId=010366"),
    "privacy-impact": ("개인정보 영향평가에 관한 고시", "개인정보", "/LSW/admRulLsInfoP.do?admRulId=73485&efYd=0"),
}
# 국민참여입법센터는 모든 부처의 입법예고·행정예고를 한곳에 모은다. 부처 게시판 세 곳만 볼 때는 정보통신망법
# 시행령(2026년 7·8월)과 전자금융거래법 시행령(6월) 입법예고를 놓쳤다. 제목 일부로 검색한 뒤, 위에서 추적하는
# 법령·고시 이름이 제목에 든 예고만 남긴다. 부처 직제나 다른 분야 법령은 이 조건에서 빠진다.
LAWMAKING_ROOT = "https://opinion.lawmaking.go.kr"
LAWMAKING_BOARDS = {"ogLmPp": "lsNm", "admpp": "admRulNm"}
LAWMAKING_TERMS = ("개인정보", "정보통신망", "위치정보", "클라우드컴퓨팅", "정보보호", "정보통신기반", "전자금융",
                   "신용정보", "전자정부", "인공지능", "소프트웨어", "정보시스템")
LAWMAKING_LOOKBACK_DAYS = 180
LAWMAKING_PAGES = 3
NOTICE_SOURCES = {
    "msit-notice": ("과학기술정보통신부", "https://www.msit.go.kr/bbs/list.do?bbsSeqNo=84&mId=109&mPid=103&sCode=user",
                    "/bbs/view.do", "nttSeqNo", "tr"),
    "pipc-notice": ("개인정보보호위원회", "https://pipc.go.kr/np/cop/bbs/selectBoardList.do?bbsId=BS061&mCode=C010010000",
                    "/np/cop/bbs/selectBoardArticle.do", "nttId", "tr"),
    "fsc-notice": ("금융위원회", "https://www.fsc.go.kr/po040301", "/po040301/view", "noticeId", "li"),
    "krcert-alert": ("보호나라", "https://www.krcert.or.kr/kr/bbs/list.do?bbsId=B0000133&menuNo=205020",
                     "/kr/bbs/view.do", "nttId", "tr"),
}
PROPOSAL_SOURCES = {"lawmaking": ("국민참여입법센터", "https://opinion.lawmaking.go.kr/gcom/ogLmPp")}
MSIT_NOTICE_REFERENCES = {
    "3186354": ("2026-04-01", "보안 공시", "정보보호 공시에 관한 고시 일부개정안 재행정예고"),
    "3186400": ("2026-09-09", "보안 운영", "과학기술정보통신부 정보보안 기본지침 일부개정안 행정예고"),
    "3186315": ("2025-11-12", "AI·데이터", "인공지능기본법 시행령 제정안 입법예고"),
}
LAW_EXTRA_VERSIONS = {"disclosure": ("/행정규칙/정보보호공시에관한고시/(2026-58,20261027)",)}
# 예고 제목은 법령을 약칭이나 다른 이름으로 부를 때가 많다. "인공지능기본법 시행령 제정안"과 개인정보보호위원회가
# 다시 올린 "정보보호 및 개인정보보호 관리체계 등에 관한 고시"(인증 빠짐)는 관련 법령·고시를 찾지 못했다(2026-12-15).
LAW_ALIASES = {
    "인공지능기본법": "인공지능 발전과 신뢰 기반 조성 등에 관한 기본법",
    "AI기본법": "인공지능 발전과 신뢰 기반 조성 등에 관한 기본법",
    "정보통신망법": "정보통신망 이용촉진 및 정보보호 등에 관한 법률",
    "위치정보법": "위치정보의 보호 및 이용 등에 관한 법률",
    "클라우드컴퓨팅법": "클라우드컴퓨팅 발전 및 이용자 보호에 관한 법률",
    "정보보호산업법": "정보보호산업의 진흥에 관한 법률",
    "신용정보법": "신용정보의 이용 및 보호에 관한 법률",
    "정보보호 및 개인정보보호 관리체계 등에 관한 고시": "정보보호 및 개인정보보호 관리체계 인증 등에 관한 고시",
}
DATE_TEXT = r"\d{4}\s*[-.]\s*\d{1,2}\s*[-.]\s*\d{1,2}\.?"
LAW_VERSION = re.compile(r"\[시행\s+(" + DATE_TEXT + r")\]\s*\[([^,\]]+),\s*("
                         + DATE_TEXT + r"),\s*([^,\]]+)\]")
GUIDANCE_TITLE = re.compile(r"안내서|매뉴얼|가이드|지침|보안\s*수칙|체크리스트|권고|실무|로드맵")
TOPICS = (
    ("인증·ISMS-P", re.compile(r"ISMS|관리체계\s*인증", re.I)),
    ("보안 공시", re.compile(r"정보보호\s*공시")),
    ("기반시설", re.compile(r"기반\s*시설")),
    ("금융", re.compile(r"전자금융|금융\s*보안|금융\s*데이터|금융권.*(?:보안|침해|가명)")),
    ("공공", re.compile(r"전자정부|공공기관|공공시스템|행정기관")),
    ("클라우드", re.compile(r"클라우드|cloud|saas|iaas", re.I)),
    ("개인정보", re.compile(r"개인정보|가명정보|개인\s*정보|프라이버시")),
    ("사고 대응", re.compile(r"침해사고|침해\s*대응|사이버\s*위협|랜섬웨어|피싱|신고|사고\s*대응")),
    ("AI·데이터", re.compile(r"인공지능|에이전틱|\bAI\b|데이터\s*보호", re.I)),
    ("공급망", re.compile(r"공급망|SBOM", re.I)),
)
NOTICE_PATTERN = re.compile(r"입법예고|행정예고|규정변경예고")
# 법령 개정문 끝의 부서(副署) "국무위원 OO부 장관". 위원회 소관 법령은 행정안전부 장관이 서명하고 괄호에
# 소관을 적는다: "국무위원 행정안전부 장관(개인정보 보호위원회 소관)". 마지막 부서자가 그 개정의 소관 부처다
# (대통령·국무총리 권한대행 서명이 앞에 올 수 있다).
COUNTERSIGNATURE = re.compile(r"국무위원\s+(?:부총리\s*겸\s*)?([가-힣]+?)\s*장관\s*(?:\(\s*([^()]+?)\s*소관\s*\))?")
LAW_PROVIDER = "법제처 국가법령정보센터"
# 기관 조직·정원 규정(직제)은 제목에 법령 이름이 들어가도 보안 의무와 관계가 없다.
ORGANIZATION_RULE = re.compile(r"직제")
URGENT_PATTERN = re.compile(r"긴급\s*(?:보안|패치|업데이트|권고)|(?:실제|활발히)\s*악용|악용\s*확인|제로데이")
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,7}(?!\d)", re.I)
APPLIES_TO = {
    "개인정보": "개인정보처리자 및 처리시스템 운영 조직",
    "사고 대응": "정보통신서비스 운영 조직 및 사고 대응 담당",
    "기반시설": "지정된 주요정보통신기반시설 관리기관",
    "인증·ISMS-P": "ISMS·ISMS-P 의무 대상 또는 인증을 준비하는 조직",
    "클라우드": "클라우드 서비스 제공·이용 조직",
    "보안 공시": "정보보호 공시 의무 해당 여부를 검토하는 조직",
    "금융": "금융회사·전자금융업자 및 관련 수탁 조직",
    "공공": "행정기관·공공기관 및 관련 사업 수행 조직",
    "AI·데이터": "AI 개발·제공·이용 조직",
    "공급망": "소프트웨어 공급자 및 도입·조달 조직",
    "보안 운영": "보안 운영·서비스 관리 조직",
}


# 개인정보보호위원회 안내서 게시판은 제목 앞에 "[현재 안내서]" 꼬리표를 붙이고, 꼬리표와 제목 사이에
# 줄바꿈·탭이 든 한 덩어리 글자로 준다. 화면에 "[현재 안내서] 개인정보…"가 그대로 보였다(2026-12-13).
CURRENT_GUIDE_TAG = re.compile(r"^\[현재 안내서\]\s*")


def clean_title(value):
    return CURRENT_GUIDE_TAG.sub("", " ".join(str(value or "").split()))


def law_subjects():
    """추적 법령 이름(공백·기호 제거)과 출처 키. 긴 이름부터 비교해야 시행령이 모법보다 먼저 맞는다."""
    return sorted(((re.sub(r"\W", "", data[0]), source) for source, data in LAW_SOURCES.items()),
                  key=lambda item: -len(item[0]))


def law_subject(title, subjects=None):
    normalized = re.sub(r"\W", "", title or "")
    for alias, name in LAW_ALIASES.items():
        normalized = normalized.replace(re.sub(r"\W", "", alias), re.sub(r"\W", "", name))
    return next((source for subject, source in (subjects or law_subjects()) if subject in normalized), "")


def iso_date(value):
    if not re.fullmatch(DATE_TEXT, value.strip()):
        return ""
    try:
        return date(*map(int, re.findall(r"\d+", value))).isoformat()
    except ValueError:
        return ""


def parse_guides(source, soup, today):
    label, board, detail_path, id_field = GUIDE_SOURCES[source]
    board_parts = urlsplit(board)
    fixed_query = {key: values[0] for key, values in parse_qs(board_parts.query).items()}
    rows = {}
    for tr in soup.select("tbody tr"):
        cells = [cell.get_text(" ", strip=True) for cell in tr.select("td")]
        if not cells or (source == "krcert" and "TLP:CLEAR" not in cells):
            continue
        published = next((day for value in cells if (day := iso_date(value))), "")
        if not published or published > today:
            continue
        for link in tr.select("a[href]"):
            parts = urlsplit(urljoin(board, link["href"]))
            item_id = parse_qs(parts.query).get(id_field, [""])[0]
            if (parts.scheme != "https" or parts.netloc != board_parts.netloc or parts.path != detail_path
                    or not item_id.isdigit()):
                continue
            title = " ".join(" ".join(link.stripped_strings).split())
            if (not GUIDANCE_TITLE.search(title) or "전체 목록" in title
                    or title.startswith(("[과거 안내서]", "[기타 자료]"))):
                break
            title = clean_title(title)
            topic = next((name for name, pattern in TOPICS if pattern.search(title)), "개인정보" if source == "pipc" else "보안 운영")
            rows[item_id] = {
                "id": f"{source}:{item_id}", "kind": "guide", "source": source, "agency": label, "title": title[:250],
                "topic": topic, "published_at": published, "effective_at": "",
                "change": "revised" if re.search(r"개정|개정판|개정본", title) else "new",
                "url": urljoin(board, detail_path) + "?" + urlencode({**fixed_query, id_field: item_id}),
            }
            break
    return list(rows.values())


def parse_notices(source, soup, today):
    agency, board, detail_path, id_field, selector = NOTICE_SOURCES[source]
    board_parts = urlsplit(board)
    fixed_query = {key: values[0] for key, values in parse_qs(board_parts.query).items()}
    records = {}
    for link in soup.select("a[href]"):
        parts = urlsplit(urljoin(board, link["href"]))
        item_id = parse_qs(parts.query).get(id_field, [""])[0]
        if parts.scheme != "https" or parts.netloc != board_parts.netloc or parts.path != detail_path or not item_id.isdigit():
            continue
        parent = link.find_parent(selector)
        title = " ".join(link.stripped_strings)
        if not parent or not title:
            continue
        text = parent.get_text(" ", strip=True)
        dates = [day for match in re.finditer(DATE_TEXT, text) if (day := iso_date(match.group()))]
        if not dates or dates[0] > today:
            continue
        topic = next((name for name, pattern in TOPICS if pattern.search(title)), "")
        if source == "krcert-alert":
            topic = topic or "보안 운영"
            kind = "urgent" if URGENT_PATTERN.search(title) else "advisory"
        elif topic and NOTICE_PATTERN.search(title) and not ORGANIZATION_RULE.search(title):
            kind = "proposal"
        else:
            continue
        deadline = dates[1] if kind == "proposal" and "예고기간" in text and len(dates) >= 2 else ""
        records[item_id] = {
            "id": f"{source}:{item_id}", "kind": kind, "source": source, "agency": agency, "title": title[:250],
            "topic": topic, "published_at": dates[0], "effective_at": "", "deadline": deadline, "change": "new",
            "url": urljoin(board, detail_path) + "?" + urlencode({**fixed_query, id_field: item_id}),
        }
    return list(records.values())


def law_ministry(text):
    """개정문에서 그 개정을 맡은 부처를 읽는다. 법령 화면의 "법제처 국가법령정보센터"는 제공처일 뿐이라
    기관 필터로 개인정보보호위원회를 고르면 개인정보 보호법이 빠졌다(2026-12-15)."""
    signed = text.split("⊙", 1)[0]
    matches = COUNTERSIGNATURE.findall(signed)
    if not matches:
        return ""
    ministry, competent = matches[-1]
    return re.sub(r"\s+", "", competent or ministry)


def parse_law(source, soup, today):
    title, topic, path = LAW_SOURCES[source]
    notice = "admRul" in path or path.startswith("/행정규칙")
    records = {}
    headers = soup.select("p.subTit" if notice else ".subtit1")
    if notice and not headers:
        # 일부 고시(주요정보통신기반시설 취약점 분석·평가 기준 등)는 개정 이력을 연혁 버튼에만 적는다.
        headers = soup.select('button[data-id^="history"]')
    for header in headers:
        version = LAW_VERSION.search(" ".join(header.get_text(" ", strip=True).split()))
        if not version:
            continue
        effective, number, published, change = version.groups()
        effective, published = iso_date(effective), iso_date(published)
        number_match = re.search(r"제([\d-]+)호", number)
        if not effective or not published or published > today or not number_match:
            continue
        sequence = soup.select_one('input[name="admRulSeq"]') if notice else None
        if notice and sequence and str(sequence.get("value", "")).isdigit():
            url = LAW_ROOT + "/LSW/admRulLsInfoP.do?" + urlencode({"admRulSeq": sequence["value"]})
        elif notice:
            url = LAW_ROOT + path
        else:
            version_path = ",".join((effective.replace("-", ""), number_match[1], published.replace("-", "")))
            url = LAW_ROOT + "/법령/" + quote(title.replace(" ", "")) + "/(" + version_path + ")"
        row_id = f"{source}:{published}:{effective}:{number_match[1]}"
        if notice:
            issuer = re.split(r"고시|훈령|예규", number)[0].strip()
        else:
            revision_text = header.find_next_sibling("div", class_="pgroup")
            issuer = law_ministry(revision_text.get_text(" ", strip=True)) if revision_text else ""
        records[row_id] = {
            "id": row_id, "kind": "law", "source": source, "agency": issuer, "series": source,
            "document_number": number.strip(), "document_type": "행정규칙" if notice else "법령",
            "title": title, "topic": topic, "published_at": published, "effective_at": effective,
            "change": "new" if change == "제정" else "revised", "revision": change, "url": url,
        }
    ordered = sorted(records.values(), key=lambda row: (row["effective_at"], row["published_at"]), reverse=True)
    # 개정문이 없거나 부서를 읽지 못한 버전은 같은 법령의 가장 최근 소관 부처를 쓴다.
    latest = next((row["agency"] for row in sorted(ordered, key=lambda row: row["published_at"], reverse=True)
                   if row["agency"]), LAW_PROVIDER)
    for row in ordered:
        row["agency"] = row["agency"] or latest
    future = [row for row in ordered if row["effective_at"] > today]
    current = [row for row in ordered if row["effective_at"] <= today]
    return [dict(row, version_state="upcoming") for row in future] + [
        dict(row, version_state="active" if index == 0 else "historical") for index, row in enumerate(current[:3])
    ]


def parse_lawmaking(board, soup, today, subjects=None):
    """국민참여입법센터 목록에서 추적 법령의 예고만 고른다. 두 번째 값은 그 쪽의 전체 줄 수(다음 쪽 판단용)."""
    subjects = subjects or law_subjects()
    rows, seen = [], 0
    for tr in soup.select("tbody tr"):
        link = tr.select_one(f'td.subject a[href^="/gcom/{board}/"]')
        if not link:
            continue
        seen += 1
        item_id = urlsplit(link["href"]).path.rsplit("/", 1)[-1]
        title = clean_title(link.get_text(" ", strip=True))
        series = law_subject(title, subjects)
        if not item_id.isdigit() or not series or ORGANIZATION_RULE.search(title):
            continue
        agency_cell = tr.select_one('td[data-th^="소관부처"] p, td[data-th^="기관"] p')
        period = tr.select_one('td[data-th="입법의견 접수기간"]')
        dates = [day for match in re.finditer(DATE_TEXT, period.get_text(" ", strip=True) if period else "")
                 if (day := iso_date(match.group()))]
        if not agency_cell or not dates or dates[0] > today:
            continue
        rows.append({
            "id": f"lawmaking:{board}:{item_id}", "kind": "proposal", "source": "lawmaking",
            "agency": agency_cell.get_text(" ", strip=True), "title": title[:250], "topic": LAW_SOURCES[series][1],
            "published_at": dates[0], "effective_at": "", "deadline": dates[1] if len(dates) > 1 else "",
            "change": "new", "url": f"{LAWMAKING_ROOT}/gcom/{board}/{item_id}",
        })
    return rows, seen


def collect_lawmaking(today):
    since = (date.fromisoformat(today) - timedelta(days=LAWMAKING_LOOKBACK_DAYS)).strftime("%Y%m%d")
    subjects = law_subjects()
    rows, answered, failed = {}, 0, None
    for board, field in LAWMAKING_BOARDS.items():
        for term in LAWMAKING_TERMS:
            for page in range(1, LAWMAKING_PAGES + 1):
                params = {field: term, "stYd": since, "edYd": today.replace("-", ""), "finishIncludeYn": "Y",
                          "pageIndex": page}
                try:
                    response = requests.get(f"{LAWMAKING_ROOT}/gcom/{board}", params=params, timeout=(4, 8))
                    response.raise_for_status()
                except requests.RequestException as error:
                    failed = error
                    break
                if urlsplit(response.url).hostname != urlsplit(LAWMAKING_ROOT).hostname:
                    raise ValueError("Unexpected source host")
                answered += 1
                found, seen = parse_lawmaking(board, BeautifulSoup(response.content, "html.parser"), today, subjects)
                rows.update((row["id"], row) for row in found)
                if seen < 10:
                    break
    # 검색 한두 번이 실패해도 나머지 결과는 쓴다. 전부 실패하면 이전 자료를 유지하도록 오류를 올린다.
    if not answered and failed:
        raise failed
    return list(rows.values())


def _collect(source, today):
    if source in PROPOSAL_SOURCES:
        return collect_lawmaking(today)
    if source in GUIDE_SOURCES:
        parser, url = parse_guides, GUIDE_SOURCES[source][1]
    elif source in NOTICE_SOURCES:
        parser, url = parse_notices, NOTICE_SOURCES[source][1]
    else:
        parser, url = parse_law, LAW_ROOT + LAW_SOURCES[source][2]
    urls = [url]
    if source == "msit-notice":
        urls.extend(f"{url}&pageIndex={page}" for page in (2, 3, 4))
    elif source in LAW_EXTRA_VERSIONS:
        urls.extend(LAW_ROOT + path for path in LAW_EXTRA_VERSIONS[source])
    rows = {}
    for address in urls:
        try:
            response = requests.get(address, timeout=(4, 8))
            response.raise_for_status()
            if urlsplit(response.url).hostname != urlsplit(url).hostname:
                raise ValueError("Unexpected source host")
            soup = BeautifulSoup(response.content, "html.parser")
            rows.update((row["id"], row) for row in parser(source, soup, today))
            if source == "msit-notice":
                for row in _msit_listing(soup, url, today):
                    rows[row["id"]] = row
        except requests.RequestException:
            if address == url:
                raise
    if source == "msit-notice":
        for item_id, (day, topic, title) in MSIT_NOTICE_REFERENCES.items():
            if day <= today and f"{source}:{item_id}" not in rows:
                row = _msit_row(url, item_id, day, topic, title)
                rows[row["id"]] = row
    if source in LAW_EXTRA_VERSIONS:
        current = sorted((row for row in rows.values() if row["effective_at"] <= today),
                         key=lambda row: (row["effective_at"], row["published_at"]), reverse=True)
        for index, row in enumerate(current):
            row["version_state"] = "active" if index == 0 else "historical"
    return list(rows.values())


def _msit_row(board, item_id, day, topic, title):
    query = parse_qs(urlsplit(board).query)
    url = urljoin(board, "/bbs/view.do") + "?" + urlencode(
        {**{key: value[0] for key, value in query.items()}, "nttSeqNo": item_id})
    return {"id": f"msit-notice:{item_id}", "kind": "proposal", "source": "msit-notice",
            "agency": "과학기술정보통신부", "title": title[:250], "topic": topic,
            "published_at": day, "effective_at": "", "deadline": "", "change": "new", "url": url}


# 과기정통부 목록은 등록일 칸을 비워 두고 페이지 끝 스크립트로 채운다: $('#td_'+'REG_DT'+'_5').html('Nov 26, 2026').
# 칸만 읽어서는 날짜가 없어 새 행정예고가 하나도 잡히지 않았다(ISMS-P 고시 개정안, 2026-12-15).
MSIT_LISTED_DATE = re.compile(r"""REG_DT'\s*\+\s*'_(\d+)'\)\.html\('([^']+)'\)""")
MSIT_NOTICE_NUMBER = re.compile(r"^[(（]\s*([^()（）]*공고\s*제\s*[\d-]+\s*호)\s*[)）]\s*")
# 과기정통부는 전파·연구개발·산업 진흥 예고가 대부분이다. 주제어 "신고"만으로 무선설비 기술기준이 사고 대응으로
# 들어왔다. 추적 법령을 고치거나 보안 업무를 직접 다루는 예고만 받는다.
MSIT_SECURITY_NOTICE = re.compile(r"정보보호|정보보안|사이버|침해사고|개인정보|정보통신기반|클라우드컴퓨팅")
MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}


def _listed_date(value):
    english = re.fullmatch(r"([A-Z][a-z]{2})\s+(\d{1,2}),\s*(\d{4})", value.strip())
    if english and english[1] in MONTHS:
        try:
            return date(int(english[3]), MONTHS[english[1]], int(english[2])).isoformat()
        except ValueError:
            return ""
    return iso_date(value)


def _msit_listed_dates(soup):
    dates = {}
    for script in soup.find_all("script"):
        for index, value in MSIT_LISTED_DATE.findall(script.get_text()):
            if day := _listed_date(value):
                dates[index] = day
    return dates


def _msit_listing(soup, board, today):
    rows = []
    listed = _msit_listed_dates(soup)
    for link in soup.select('.board_list a[href*="nttSeqNo="]'):
        title = " ".join(link.stripped_strings)
        series = law_subject(title)
        if not NOTICE_PATTERN.search(title) or not (series or MSIT_SECURITY_NOTICE.search(title)):
            continue
        topic = (LAW_SOURCES[series][1] if series else "") or next(
            (name for name, pattern in TOPICS if pattern.search(title)), "보안 운영")
        item_id = parse_qs(urlsplit(link["href"]).query).get("nttSeqNo", [""])[0]
        box = link.find_parent(class_="toggle")
        details = box.find_next_sibling() if box else None
        nearby = box.get_text(" ", strip=True) if box else title
        if details and "nttSeqNo=" not in str(details):
            nearby += " " + details.get_text(" ", strip=True)
        cell = link.select_one('[id^="td_REG_DT_"]') or (box.select_one('[id^="td_REG_DT_"]') if box else None)
        day = listed.get(cell["id"].rsplit("_", 1)[-1], "") if cell else ""
        if not day and (match := re.search(DATE_TEXT, nearby)):
            day = iso_date(match.group())
        if item_id.isdigit() and day and day <= today:
            number = MSIT_NOTICE_NUMBER.match(title)
            row = _msit_row(board, item_id, day, topic, title[number.end():] if number else title)
            if number:
                row["document_number"] = " ".join(number[1].split())
            rows.append(row)
    return rows


def _instrument(title):
    return "시행규칙" if "시행규칙" in title else "시행령" if "시행령" in title else "본문"


def drop_duplicate_proposals(items):
    """같은 예고가 여러 곳에 실리면 하나만 남긴다.

    국민참여입법센터에 있으면 센터 쪽을 남긴다(의견 기한이 함께 있다). 부처 게시판끼리 겹치면 먼저 올린 쪽을
    남긴다. 과기정통부 공고를 개인정보보호위원회가 다음 날 다시 올린 ISMS-P 고시 예고가 그 예다.
    """
    central = [row for row in items if row.get("source") in PROPOSAL_SOURCES and row.get("related_series")]
    boards = [row for row in items if row.get("kind") == "proposal" and row.get("source") not in PROPOSAL_SOURCES
              and row.get("related_series")]

    def same(row, other):
        return (other["related_series"] == row["related_series"]
                and _instrument(other["title"]) == _instrument(row["title"])
                and abs((date.fromisoformat(other["published_at"]) - date.fromisoformat(row["published_at"])).days) <= 7)

    def repeated(row):
        if not any(row is board for board in boards):
            return False
        return any(same(row, other) for other in central) or any(
            other is not row and same(row, other) and (other["published_at"], other["id"]) < (row["published_at"], row["id"])
            for other in boards)
    return [row for row in items if not repeated(row)]


def link_followups(items, today):
    """의견 기간이 끝난 예고에, 그 뒤 처음 공포·발령된 관련 법령·고시 버전을 잇는다.

    예고와 개정의 인과는 원문에 없으므로 "예고 이후 첫 버전"이라는 사실만 남긴다. 시행령 예고를 법률
    개정에 잇지 않도록 문서 종류(본문·시행령·시행규칙)가 같은 계열만 본다.
    """
    laws = {}
    for row in items:
        if row.get("kind") == "law" and row.get("series"):
            laws.setdefault(row["series"], []).append(row)
    for row in items:
        row.pop("followed_by", None)
        series = row.get("related_series")
        closed = row.get("deadline") or row.get("published_at", "")
        if row.get("kind") != "proposal" or not series or series not in laws or closed >= today:
            continue
        if _instrument(row["title"]) != _instrument(LAW_SOURCES[series][0]):
            continue
        later = sorted((law for law in laws[series] if law["published_at"] > closed),
                       key=lambda law: (law["published_at"], law["effective_at"]))
        if later:
            row["followed_by"] = later[0]["id"]
    return items


def _load_kev():
    import vuln_hunter  # CVE 대시보드와 같은 12시간 KEV 캐시를 쓴다.

    return vuln_hunter.load_kev()


def mark_exploited(items, documents, kev, previous=()):
    """보호나라 보안공지가 고치는 CVE 중 CISA KEV(실제 악용 확인)에 오른 것이 있으면 긴급으로 올린다.

    공지 제목은 거의 늘 "OO 제품 보안 업데이트 권고"라 제목만 보던 판정은 한 건도 긴급으로 고르지
    못했다(2026-12-13). KEV나 원문을 받지 못한 공지는 이전 판정을 그대로 둔다.
    """
    earlier = {row["id"]: row.get("exploited_cves", []) for row in previous if "id" in row}
    for row in items:
        if row.get("source") != "krcert-alert":
            continue
        document = documents.get(row["id"])
        if kev and document is not None:
            texts = [part.get("text", "") for part in document.get("sections", [])]
            # 원문 근거는 700자씩 잘려 있어 CVE 번호가 경계에서 둘로 나뉠 수 있다. 붙여 읽은 것과
            # 띄어 읽은 것을 모두 본다. 잘못 이어진 번호는 KEV에 없으니 걸러진다.
            found = {cve.upper() for text in ("".join(texts), " ".join(texts)) for cve in CVE_ID.findall(text)}
            hits = sorted(cve for cve in found if cve in kev)
        else:
            hits = earlier.get(row["id"], [])
        if hits:
            row.update(kind="urgent", exploited_cves=hits)
        else:
            row.pop("exploited_cves", None)
            row["kind"] = "urgent" if URGENT_PATTERN.search(row.get("title", "")) else "advisory"
    return items


def publish(data_dir, now=None, collect=_collect, publish_evidence=compliance_evidence.publish, load_kev=_load_kev):
    today = (now or datetime.now(KST)).astimezone(KST).date().isoformat()
    path = Path(data_dir) / FILENAME
    try:
        previous = json.loads(path.read_text(encoding="utf-8")).get("items", [])
    except (OSError, ValueError, AttributeError):
        previous = []
    sources = tuple(GUIDE_SOURCES) + tuple(LAW_SOURCES) + tuple(NOTICE_SOURCES) + tuple(PROPOSAL_SOURCES)
    items = []
    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = {source: executor.submit(collect, source, today) for source in sources}
        for source, job in futures.items():
            saved = [{**row, "title": clean_title(row["title"])} if "title" in row else row
                     for row in previous if row.get("source") == source
                     and not (row.get("kind") == "proposal" and ORGANIZATION_RULE.search(row.get("title", "")))]
            try:
                fresh = job.result()
            except (requests.RequestException, ValueError) as error:
                print(f"[!] 가이드·법령 {source} 조회 보류: {type(error).__name__}")
                fresh = []
            else:
                if not fresh:
                    # 사이트 구조가 바뀌면 오류 없이 0건이 된다. 이전 자료를 쓰되 실행 기록에 남긴다.
                    print(f"[!] 가이드·법령 {source} 0건 — 이전 자료 유지")
            if not fresh or source in GUIDE_SOURCES or source in NOTICE_SOURCES or source in PROPOSAL_SOURCES:
                fresh = list({row["id"]: row for row in (*saved, *fresh)}.values())
            for row in sorted(fresh, key=lambda row: row["published_at"], reverse=True)[:64]:
                items.append({**row, "audience": APPLIES_TO.get(row.get("topic"), ""), "applicability": "review"})
    if not items:
        raise ValueError("공식 가이드·법령 자료가 비어 있습니다")
    subjects = law_subjects()
    for row in items:
        if row.get("kind") == "proposal":
            row["related_series"] = law_subject(row["title"], subjects)
    items = drop_duplicate_proposals(items)
    payload = {"items": sorted(items, key=lambda row: row["published_at"], reverse=True)}
    path.parent.mkdir(parents=True, exist_ok=True)
    documents = {}
    try:
        documents = publish_evidence(path.parent, payload["items"],
                                     {source: LAW_ROOT + data[2] for source, data in LAW_SOURCES.items()}) or {}
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"[!] 컴플라이언스 근거 발행 보류: {type(error).__name__}")
    link_followups(payload["items"], today)
    if any(row.get("source") == "krcert-alert" for row in payload["items"]):
        kev = load_kev()
        if not kev:
            print("[!] CISA KEV 조회 실패 — 보안공지 긴급 판정은 이전 결과 유지")
        mark_exploited(payload["items"], documents, kev, previous)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)
    return payload
