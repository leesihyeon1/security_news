"""Create a bounded public evidence index with official provenance."""

import io
import json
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
MAX_HTML = 2_000_000
MAX_PDF = 4_000_000
MAX_SECTIONS = 55
SECTION_LENGTH = 700
ARTICLE = re.compile(r"^(제\s*\d+\s*조(?:의\s*\d+)?(?:\s*\([^)]*\))?|부\s*칙)\s*")
FILE_TITLE = re.compile(r"\.(?:pdf|hwpx?|docx?|xlsx?)\b", re.I)
DATE_TEXT = r"\d{4}\s*(?:[-.]|년)\s*\d{1,2}\s*(?:[-.]|월)\s*\d{1,2}(?:\.|\s*일)?"
COMMENT_WINDOW = re.compile(r"예고\s*기간\s*[:：]?\s*" + DATE_TEXT + r"\s*(?:~|∼|–|부터)\s*(" + DATE_TEXT + r")")
COMMENT_DEADLINE = re.compile(r"(?:의견\s*제출|의견서).{0,190}?(" + DATE_TEXT + r")\s*(?:까지|기한)")
BODY = {
    "msit-notice": ".board_view",
    "pipc-notice": "td.tbl_cnts",
    "pipc": "td.tbl_cnts",
    "fsc-notice": ".board-view-wrap .body .cont",
    "krcert": ".content_html",
    "krcert-alert": ".content_html",
    "lawmaking": ".detailContent",
    "kisa": ".board-view, .board_view, .view-contents, .view_contents, .view-content",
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
        if origin.hostname == "www.krcert.or.kr" and krcert:
            target = urljoin(url, "/common/cmm/fms/FileDown.do") + "?" + urlencode(
                dict(zip(("atchFileId", "fileSn", "bbsId"), krcert.groups())))
        elif origin.hostname == "pipc.go.kr" and pipc:
            target = urljoin(url, "/np/cmm/fms/FileDown.do") + "?" + urlencode(
                dict(zip(("atchFileId", "fileSn"), pipc.groups())))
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


def _hwpx_sections(attachment):
    try:
        data = read_public(attachment["url"], MAX_PDF)
        with ZipFile(io.BytesIO(data)) as document:
            sections = []
            files = [member for member in document.infolist()
                     if re.fullmatch(r"Contents/section\d+\.xml", member.filename)
                     and member.file_size <= 1_000_000]
            for index, member in enumerate(files[:6], start=1):
                tree = ElementTree.fromstring(document.read(member))
                paragraphs = ("".join(node.itertext()) for node in tree.iter() if node.tag.endswith("}p"))
                sections.extend(_sections(paragraphs, attachment["url"], f"첨부 HWPX 본문 {index}"))
            return sections[:18]
    except (requests.RequestException, BadZipFile, ElementTree.ParseError, OSError, ValueError, RuntimeError):
        return []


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
    pdf = next((attachment for attachment in attachments if attachment["title"].lower().endswith(".pdf")), None)
    if pdf:
        sections.extend(_pdf_sections(pdf))
    else:
        hwpx = next((file for file in attachments if file["title"].lower().endswith(".hwpx")), None)
        if hwpx:
            sections.extend(_hwpx_sections(hwpx))
    result = {"sections": sections, "attachments": attachments}
    if row["kind"] == "proposal" and body and not row.get("deadline"):
        text = _plain(body.get_text(" ", strip=True))
        match = COMMENT_WINDOW.search(text) or COMMENT_DEADLINE.search(text)
        if match:
            if deadline := _iso_date(match.group(1)):
                result["deadline"] = deadline
    return result


def publish(data_dir, rows, law_urls):
    path = Path(data_dir) / FILENAME
    try:
        previous = json.loads(path.read_text(encoding="utf-8")).get("documents", {})
    except (OSError, ValueError, AttributeError):
        previous = {}
    documents = {row["id"]: previous[row["id"]] for row in rows if row["id"] in previous}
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
    for row in rows:
        if deadline := documents.get(row["id"], {}).get("deadline"):
            row.setdefault("deadline", deadline)
            row["deadline"] = row["deadline"] or deadline
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"documents": documents}, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    temporary.replace(path)
    return documents


def _one(row):
    return {row["id"]: collect_detail(row)}
