"""Publish official Korean security guidance and tracked law revisions."""

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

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
    "network-act": ("정보통신망 이용촉진 및 정보보호 등에 관한 법률", "사고 대응", "/lsRvsDocListP.do?lsId=000030"),
    "cloud-act": ("클라우드컴퓨팅 발전 및 이용자 보호에 관한 법률", "클라우드", "/lsRvsDocListP.do?lsId=012266"),
    "privacy-safeguards": ("개인정보의 안전성 확보조치 기준", "개인정보",
                           "/LSW/admRulLsInfoP.do?admRulId=73493&efYd=0"),
}
DATE_TEXT = r"\d{4}\s*[-.]\s*\d{1,2}\s*[-.]\s*\d{1,2}\.?"
LAW_VERSION = re.compile(r"\[시행\s+(" + DATE_TEXT + r")\]\s*\[([^,\]]+),\s*("
                         + DATE_TEXT + r"),\s*([^,\]]+)\]")
GUIDANCE_TITLE = re.compile(r"안내서|매뉴얼|가이드|지침|보안\s*수칙|체크리스트|권고|실무|로드맵")
TOPICS = (
    ("클라우드", re.compile(r"클라우드|cloud|saas|iaas", re.I)),
    ("개인정보", re.compile(r"개인정보|가명정보|개인\s*정보|프라이버시")),
    ("사고 대응", re.compile(r"침해사고|침해\s*대응|사이버\s*위협|랜섬웨어|피싱|신고|사고\s*대응")),
)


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
            title = " ".join(link.stripped_strings)
            if (not GUIDANCE_TITLE.search(title) or "전체 목록" in title
                    or title.startswith(("[과거 안내서]", "[기타 자료]"))):
                break
            topic = next((name for name, pattern in TOPICS if pattern.search(title)), "개인정보" if source == "pipc" else "보안 운영")
            rows[item_id] = {
                "id": f"{source}:{item_id}", "kind": "guide", "source": source, "agency": label, "title": title[:250],
                "topic": topic, "published_at": published, "effective_at": "",
                "change": "revised" if re.search(r"개정|개정판|개정본", title) else "new",
                "url": urljoin(board, detail_path) + "?" + urlencode({**fixed_query, id_field: item_id}),
            }
            break
    return list(rows.values())


def parse_law(source, soup, today):
    title, topic, path = LAW_SOURCES[source]
    notice = source == "privacy-safeguards"
    records = {}
    for header in soup.select("p.subTit" if notice else ".subtit1"):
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
        records[row_id] = {
            "id": row_id, "kind": "law", "source": source, "agency": "법제처 국가법령정보센터",
            "title": title, "topic": topic, "published_at": published, "effective_at": effective,
            "change": "new" if change == "제정" else "revised", "revision": change, "url": url,
        }
    ordered = sorted(records.values(), key=lambda row: (row["effective_at"], row["published_at"]), reverse=True)
    future = [row for row in ordered if row["effective_at"] > today]
    current = [row for row in ordered if row["effective_at"] <= today]
    return future + current[:3]


def _collect(source, today):
    guide = source in GUIDE_SOURCES
    url = GUIDE_SOURCES[source][1] if guide else LAW_ROOT + LAW_SOURCES[source][2]
    response = requests.get(url, timeout=(4, 8))
    response.raise_for_status()
    if urlsplit(response.url).hostname != urlsplit(url).hostname:
        raise ValueError("Unexpected source host")
    soup = BeautifulSoup(response.content, "html.parser")
    return parse_guides(source, soup, today) if guide else parse_law(source, soup, today)


def publish(data_dir, now=None, collect=_collect):
    today = (now or datetime.now(KST)).astimezone(KST).date().isoformat()
    path = Path(data_dir) / FILENAME
    try:
        previous = json.loads(path.read_text(encoding="utf-8")).get("items", [])
    except (OSError, ValueError, AttributeError):
        previous = []
    sources = tuple(GUIDE_SOURCES) + tuple(LAW_SOURCES)
    items = []
    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = {source: executor.submit(collect, source, today) for source in sources}
        for source, job in futures.items():
            saved = [row for row in previous if row.get("source") == source]
            try:
                fresh = job.result()
            except (requests.RequestException, ValueError) as error:
                print(f"[!] 가이드·법령 {source} 조회 보류: {type(error).__name__}")
                fresh = []
            if not fresh or source in GUIDE_SOURCES:
                fresh = list({row["id"]: row for row in (*saved, *fresh)}.values())
            items.extend(sorted(fresh, key=lambda row: row["published_at"], reverse=True)[:40])
    if not items:
        raise ValueError("공식 가이드·법령 자료가 비어 있습니다")
    payload = {"items": sorted(items, key=lambda row: row["published_at"], reverse=True)}
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)
    return payload
