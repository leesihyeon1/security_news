"""Create a bounded public evidence index with official provenance."""

import io
import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile

import requests
from bs4 import BeautifulSoup


FILENAME = "security-compliance-evidence.json"
# 안내서 PDF의 글꼴 경고("fontTools is required ...")가 쪽마다 실행 기록을 덮는다. 글자 추출에는 영향이 없다.
logging.getLogger("pypdf").setLevel(logging.ERROR)
MAX_HTML = 2_000_000
# 기관 안내서 PDF는 5~15MB가 흔하다. 4MB 한도에서는 개인정보보호위원회 안내서 대부분이 게시문 한 줄만 남았다.
MAX_PDF = 20_000_000
PDF_TRIES = 2
MAX_SECTIONS = 55
SECTION_LENGTH = 700
ARTICLE = re.compile(r"^(제\s*\d+\s*조(?:의\s*\d+)?(?:\s*\([^)]*\))?|부\s*칙)\s*")
FILE_TITLE = re.compile(r"\.(?:pdf|hwpx?|docx?|xlsx?)\b", re.I)
DATE_TEXT = r"\d{4}\s*(?:[-.]|년)\s*\d{1,2}\s*(?:[-.]|월)\s*\d{1,2}(?:\.|\s*일)?"
# 공고문은 날짜 뒤에 요일을 붙인다: "2026년 12월 16일(수)까지". 요일 때문에 기한을 읽지 못했다(2026-12-15).
WEEKDAY = r"(?:\s*[(（]\s*[월화수목금토일]\s*[)）])?"
COMMENT_WINDOW = re.compile(r"예고\s*기간\s*[:：]?\s*" + DATE_TEXT + WEEKDAY + r"\s*(?:~|∼|–|부터)\s*(" + DATE_TEXT + r")")
COMMENT_DEADLINE = re.compile(r"(?:의견\s*제출|의견서).{0,190}?(" + DATE_TEXT + r")" + WEEKDAY + r"\s*(?:까지|기한)")
COMMENT_DAYS = 120
# 기한은 본문보다 "공고문"·"예고문" 첨부에 적힌 경우가 많다. 개정안 본문 첨부와 구별한다.
NOTICE_FILE = re.compile(r"공고|예고문|입법예고|행정예고|규정변경예고")
# 한글 문서의 누름틀 필드 정의(명령·도움말)가 본문 글자로 섞여 나왔다:
# "의견서를 9Clickhere:set:46:Direction:wstring:4:마감일자 HelpState:wstring:0: 마감일자2026년 9월 30일까지".
FIELD_CODE = re.compile(r"\d{0,2}Clickhere:set:\d+:Direction:wstring:\d+:(.{0,40}?) HelpState:wstring:\d+:\s*(?:\1)?")
BODY = {
    "msit-notice": ".board_view",
    "pipc-notice": "td.tbl_cnts",
    "pipc": "td.tbl_cnts",
    "fsc-notice": ".board-view-wrap .body .cont",
    "krcert": ".content_html",
    "krcert-alert": ".content_html",
    "lawmaking": ".detailContent",
    "kisa": ".board_detail_contents, .board-view, .board_view, .view-contents, .view_contents, .view-content",
}
# 보호나라 보안공지는 하루 5건 넘게 올라오는 날이 있다(2026-12-10·11). 긴급 판정이 본문의 CVE를 읽으므로
# 그날 올라온 공지를 그날 모두 읽는다.
DETAILS_PER_RUN = {"krcert-alert": 8}


def read_public(url, max_size):
    origin = urlsplit(url)
    if origin.scheme != "https" or not origin.hostname or origin.username or origin.password:
        return b""
    with requests.get(url, timeout=(4, 8), stream=True, allow_redirects=False) as response:
        if response.status_code != 200:
            return b""
        data = bytearray()
        for part in response.iter_content(32768):
            data.extend(part)
            if len(data) > max_size:
                return b""
        return bytes(data)


def _plain(text):
    return " ".join(text.split())


def _iso_date(text):
    try:
        return date(*map(int, re.findall(r"\d+", text))).isoformat()
    except (ValueError, TypeError):
        return ""


def _sections(lines, url, default_label):
    sections, chunks = [], []
    label = default_label

    def flush():
        block = " ".join(chunks)
        for start in range(0, len(block), SECTION_LENGTH):
            text = block[start:start + SECTION_LENGTH].strip()
            if text:
                sections.append({"label": label, "text": text, "url": url})

    for raw in lines:
        line = _plain(raw)
        if not line:
            continue
        match = ARTICLE.match(line)
        if match:
            flush()
            chunks = []
            label = match.group(1)
        chunks.append(line)
    flush()
    return sections[:MAX_SECTIONS]


def revision_evidence(rows, soup):
    result = {}
    for heading in soup.select(".subtit1"):
        caption = heading.get_text(" ", strip=True)
        dates = [_iso_date(match.group()) for match in re.finditer(DATE_TEXT, caption)]
        row = next((row for row in rows if row["document_number"] in caption
                    and dates[:2] == [row["effective_at"], row["published_at"]]), None)
        if not row:
            continue
        text = heading.find_next_sibling("div", class_="pgroup")
        if text:
            result[row["id"]] = {"sections": _sections(text.stripped_strings, row["url"], "제정·개정문")}
    return result


def _attachment_links(soup, url):
    attachments = {}
    origin = urlsplit(url)
    for anchor in soup.select("a[href]"):
        target = urljoin(url, anchor["href"])
        onclick = anchor.get("onclick", "")
        krcert = re.fullmatch(r"fileDown\('([A-Za-z0-9_+=/-]+)','(\d+)','(B\d+)'\)", onclick)
        pipc = re.fullmatch(r"javascript:fn_egov_downFile\('(FILE_\d+)','(\d+)','[a-z]+'\)", onclick)
        # KISA 첨부: javascript:fnPostAttachDownload(2060204, '25', 1, 'KO'); 99999999는 공공누리 안내 파일이다.
        kisa = re.fullmatch(r"(?:javascript:)?fnPostAttachDownload\((\d+),\s*'?(\d+)'?,\s*'?(\d+)'?,\s*'([A-Z]+)'\);?",
                            onclick.strip())
        if origin.hostname == "www.krcert.or.kr" and krcert:
            target = urljoin(url, "/common/cmm/fms/FileDown.do") + "?" + urlencode(
                dict(zip(("atchFileId", "fileSn", "bbsId"), krcert.groups())))
        elif origin.hostname == "pipc.go.kr" and pipc:
            target = urljoin(url, "/np/cmm/fms/FileDown.do") + "?" + urlencode(
                dict(zip(("atchFileId", "fileSn"), pipc.groups())))
        elif origin.hostname == "www.kisa.or.kr" and kisa and kisa[1] != "99999999":
            target = urljoin(url, "/post/fileDownload") + "?" + urlencode(
                dict(zip(("menuSeq", "postSeq", "attachSeq", "lang_type"), kisa.groups())))
        parts = urlsplit(target)
        if parts.scheme != "https" or parts.netloc != origin.netloc or target == url or "바로보기" in anchor.get_text():
            continue
        title = _plain(anchor.get("alt") or anchor.get_text(" ", strip=True))
        if not FILE_TITLE.search(title):
            parent = anchor.find_parent(class_="file-list") or anchor.find_parent("li")
            title = _plain(parent.get_text(" ", strip=True)) if parent else title
        match = FILE_TITLE.search(title)
        if not match or target in attachments:
            continue
        if not re.search(r"file|download|\.(?:pdf|hwp[x]?|docx?|xlsx?)(?:$|\?)", parts.path, re.I):
            continue
        attachments[target] = {"title": title[:match.end()][-200:], "url": target}
        if len(attachments) == 8:
            break
    return list(attachments.values())


def _pdf_sections(attachment):
    if not attachment["title"].lower().endswith(".pdf"):
        return []
    try:
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
    except ImportError:
        return []
    try:
        data = read_public(attachment["url"], MAX_PDF)
        if not data.startswith(b"%PDF-"):
            return []
        pdf = PdfReader(io.BytesIO(data))
        sections = []
        for index in range(min(len(pdf.pages), 12)):
            page = pdf.pages[index]
            text = _plain(page.extract_text() or "")
            if text:
                sections.append({"label": f"첨부 PDF {index + 1}쪽", "text": text[:SECTION_LENGTH],
                                 "url": attachment["url"] + f"#page={index + 1}"})
        return sections
    except (requests.RequestException, PdfReadError, OSError, ValueError, TypeError, NotImplementedError):
        return []


def clean_field_codes(text):
    return FIELD_CODE.sub("", text)


def _hwpx_paragraphs(node):
    """문단마다 그 문단의 글자 조각(hp:t)만 이어 붙인다.

    문단 전체 itertext는 누름틀 필드 정의(hp:parameters)까지 읽고, 표 안 문단을 바깥 문단과 안쪽 문단에서
    두 번 읽었다. 안쪽 문단은 따로 한 번만 낸다.
    """
    for child in node:
        if child.tag.endswith("}p"):
            parts = []

            def own(element):
                for item in element:
                    if item.tag.endswith("}p"):
                        continue
                    if item.tag.endswith("}t"):
                        parts.append("".join(item.itertext()))
                    else:
                        own(item)
            own(child)
            yield "".join(parts)
        yield from _hwpx_paragraphs(child)


def _hwpx_files(data):
    with ZipFile(io.BytesIO(data)) as document:
        files = [member for member in document.infolist()
                 if re.fullmatch(r"Contents/section\d+\.xml", member.filename) and member.file_size <= 1_000_000]
        return [list(_hwpx_paragraphs(ElementTree.fromstring(document.read(member)))) for member in files[:6]]


def _hwpx_sections(attachment):
    try:
        sections = []
        for index, paragraphs in enumerate(_hwpx_files(read_public(attachment["url"], MAX_PDF)), start=1):
            sections.extend(_sections(paragraphs, attachment["url"], f"첨부 HWPX 본문 {index}"))
        return sections[:18]
    except (requests.RequestException, BadZipFile, ElementTree.ParseError, OSError, ValueError, RuntimeError):
        return []


def comment_deadline(text, published=""):
    """의견 제출 기한. 게시일보다 앞서거나 120일 넘게 뒤인 날짜는 다른 날짜(시행일 등)로 보고 버린다."""
    text = _plain(clean_field_codes(text))
    for pattern in (COMMENT_WINDOW, COMMENT_DEADLINE):
        for match in pattern.finditer(text):
            deadline = _iso_date(match.group(1))
            if not deadline or not published:
                if deadline:
                    return deadline
                continue
            days = (date.fromisoformat(deadline) - date.fromisoformat(published)).days
            if 0 <= days <= COMMENT_DAYS:
                return deadline
    return ""


def _notice_file_text(attachment):
    """공고문 첨부(한글·PDF)의 글자. 기한만 찾는 데 쓰므로 앞부분만 읽는다."""
    try:
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
    except ImportError:
        PdfReader, PdfReadError = None, ValueError
    try:
        data = read_public(attachment["url"], MAX_PDF)
        if attachment["title"].lower().endswith(".hwpx"):
            return " ".join(" ".join(paragraphs) for paragraphs in _hwpx_files(data))
        if PdfReader and attachment["title"].lower().endswith(".pdf") and data.startswith(b"%PDF-"):
            return " ".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(data)).pages[:3])
    except (requests.RequestException, BadZipFile, ElementTree.ParseError, PdfReadError, OSError, ValueError,
            RuntimeError, TypeError, NotImplementedError):
        pass
    return ""


def collect_detail(row):
    url = row["url"]
    if row.get("document_type") == "행정규칙":
        sequence = parse_qs(urlsplit(url).query).get("admRulSeq", [""])[0]
        if not sequence.isdigit():
            return {}
        address = "https://www.law.go.kr/LSW/admRulInfoR.do?" + urlencode({"admRulSeq": sequence})
        soup = BeautifulSoup(read_public(address, MAX_HTML), "html.parser")
        return {"sections": _sections((line.get_text(" ", strip=True) for line in soup.select(".lawcon p")),
                                      url, "고시 본문")}
    soup = BeautifulSoup(read_public(url, MAX_HTML), "html.parser")
    body = soup.select_one(BODY.get(row["source"], "article"))
    sections = _sections(body.stripped_strings, url, "공식 게시문")[:12] if body else []
    attachments = _attachment_links(soup, url)
    pdfs = [attachment for attachment in attachments if attachment["title"].lower().endswith(".pdf")]
    for pdf in pdfs[:PDF_TRIES]:
        # 첫 PDF가 깨졌거나 너무 크면 다음 PDF를 본다(전문기관 지정 안내서는 편별로 PDF가 셋이다).
        if found := _pdf_sections(pdf):
            sections.extend(found)
            break
    if not pdfs:
        hwpx = next((file for file in attachments if file["title"].lower().endswith(".hwpx")), None)
        if hwpx:
            sections.extend(_hwpx_sections(hwpx))
    result = {"sections": sections, "attachments": attachments}
    if pdfs:
        result["pdf_read"] = True
    if row["kind"] == "proposal" and not row.get("deadline"):
        published = row.get("published_at", "")
        texts = [body.get_text(" ", strip=True) if body else "", " ".join(part["text"] for part in sections)]
        deadline = next((found for text in texts if (found := comment_deadline(text, published))), "")
        notices = [file for file in attachments if NOTICE_FILE.search(file["title"])
                   and file["title"].lower().endswith((".hwpx", ".pdf"))]
        for notice in notices[:2]:
            if deadline:
                break
            deadline = comment_deadline(_notice_file_text(notice), published)
        if deadline:
            result["deadline"] = deadline
    return result


def publish(data_dir, rows, law_urls):
    path = Path(data_dir) / FILENAME
    try:
        previous = json.loads(path.read_text(encoding="utf-8")).get("documents", {})
    except (OSError, ValueError, AttributeError):
        previous = {}
    documents = {row["id"]: previous[row["id"]] for row in rows if row["id"] in previous}
    # 고친 추출기로 한 번 다시 읽을 예전 근거: 누름틀 필드 정의가 섞인 한글 문서, PDF 첨부가 있는데 PDF
    # 본문이 없는 문서(예전 4MB 한도). 다시 읽지 못하면 예전 근거를 글자만 걸러 둔다.
    garbled = {key: value for key, value in documents.items() if _stale(value)}
    for key in garbled:
        del documents[key]
    grouped = {}
    candidates = {}
    for row in rows:
        if row["id"] in documents:
            continue
        if row.get("document_type") == "법령":
            grouped.setdefault(row["source"], []).append(row)
        else:
            candidates.setdefault(row["source"], []).append(row)

    def collect_revisions(source, versions):
        soup = BeautifulSoup(read_public(law_urls[source], MAX_HTML), "html.parser")
        return revision_evidence(versions, soup)

    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(collect_revisions, source, versions) for source, versions in grouped.items()]
        for source, group in candidates.items():
            for row in group[:DETAILS_PER_RUN.get(source, 4)]:
                jobs.append(pool.submit(_one, row))
        for job in jobs:
            try:
                entries = job.result()
            except (requests.RequestException, OSError, ValueError, KeyError, TypeError) as error:
                print(f"[!] 컴플라이언스 원문 조회 보류: {type(error).__name__}")
                continue
            documents.update((key, value) for key, value in entries.items()
                             if value.get("sections") or value.get("attachments") or value.get("deadline"))
    for key, value in garbled.items():
        if key not in documents:
            documents[key] = {**value, "sections": [{**part, "text": _plain(clean_field_codes(part.get("text", "")))}
                                                    for part in value.get("sections", [])]}
    for row in rows:
        document = documents.get(row["id"])
        if row.get("kind") == "proposal" and document and not row.get("deadline") and not document.get("deadline"):
            # 원문 근거는 한 번 받으면 다시 받지 않는다. 기한 규칙이 나아지면 저장된 근거에서 다시 찾는다.
            texts = [part.get("text", "") for part in document.get("sections", [])]
            for text in ("".join(texts), " ".join(texts)):
                if deadline := comment_deadline(text, row.get("published_at", "")):
                    document["deadline"] = deadline
                    break
        if deadline := documents.get(row["id"], {}).get("deadline"):
            row.setdefault("deadline", deadline)
            row["deadline"] = row["deadline"] or deadline
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"documents": documents}, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    temporary.replace(path)
    return documents


def _stale(document):
    sections = document.get("sections", [])
    if any("Clickhere:set:" in part.get("text", "") for part in sections):
        return True
    has_pdf = any(file.get("title", "").lower().endswith(".pdf") for file in document.get("attachments", []))
    return has_pdf and not document.get("pdf_read") and not any(
        part.get("label", "").startswith("첨부 PDF") for part in sections)


def _one(row):
    return {row["id"]: collect_detail(row)}
