"""Select public report evidence and bind each summary to its own sources."""

import hashlib
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from dashboard_text import public_text

HEADERS = ("총평", "핵심 위협 TOP 3", "권고 조치")
MISSING_RE = re.compile(
    r"한국어 요약을 준비하지 못했습니다|AI 해석을 생성하지 못해|요약을 생성하지 못했습니다|"
    r"Issues\s*(?:필드|목록)|분석 대상 핵심 위협이 식별되지|세부 위협 정보가 없습니다", re.I)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
BOLD_HEADING = re.compile(r"^\*\*([^*]+)\*\*\s*")
SENTENCE_BREAK = re.compile(r"(?<=[.!?。])\s+")
NAME_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{2,}")
# 취약점이 아닌 사건·공격. 핵심 위협 셋이 모두 취약점일 때 자리를 내주고, 총평에 국내외 사고로 함께 담는다.
INCIDENT_CATEGORIES = {"공격캠페인", "침해사고", "개인정보유출", "공급망공격", "랜섬웨어", "악성코드", "피싱사기"}


def article_url(value):
    try:
        parts = urlsplit(value or "")
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return ""
        query = dict(parse_qsl(parts.query))
        if parts.path == "/api/click" and query.get("url"):
            return article_url(query["url"])
        return urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"),
                          urlencode([(k, v) for k, v in parse_qsl(parts.query)
                                     if not k.startswith("utm_")]), ""))
    except ValueError:
        return ""


def report_articles(payload):
    return [item for region in ("domestic", "overseas")
            for item in (payload.get(region) or {}).get("highlights", [])]


def parse_narrative(text):
    sections = dict(re.findall(r"(?ms)^\[([^\]\n]+)\]\s*\n(.*?)(?=^\[|\Z)", text or ""))
    return {"overview": sections.get("총평", "").strip(),
            "threats": re.findall(r"(?m)^\d+[.)]\s+(.+)$", sections.get(HEADERS[1], "")),
            "actions": re.findall(r"(?m)^\d+[.)]\s+(.+)$", sections.get(HEADERS[2], ""))}


def with_issue_overview(narrative, issues, threats):
    """Make the overview cover every selected issue in the same order."""
    lines = []
    for issue, threat in zip(issues, threats, strict=True):
        heading = BOLD_HEADING.match(threat)
        title = f"**{heading[1].strip()}**" if heading else ""
        detail = SENTENCE_BREAK.split(threat[heading.end() if heading else 0:].strip(), maxsplit=1)[0]
        mentioned = set(CVE_RE.findall((title + " " + detail).upper()))
        missing = [value for value in issue.get("cves", ()) if value not in mentioned]
        identifiers = f"({', '.join(missing)})" if missing else ""
        line = " ".join(filter(None, (title, identifiers, detail)))
        lines.append(f"- {line}")
    return re.sub(r"(?ms)^\[총평\]\s*\n.*?(?=^\[|\Z)",
                  lambda _: "[총평]\n" + "\n".join(lines) + "\n\n", narrative, count=1)


def narrative_problem(text, count=None):
    if not text or MISSING_RE.search(text):
        return "요약이 누락되었거나 분석 후보가 없다는 잘못된 안내입니다"
    parsed = parse_narrative(text)
    if not parsed["overview"] or not parsed["threats"] or not parsed["actions"]:
        return "필수 섹션이 비어 있습니다"
    if len(parsed["threats"]) != len(parsed["actions"]) or (
            count is not None and len(parsed["threats"]) != count):
        return "핵심 위협과 권고 조치가 1:1로 대응하지 않습니다"
    for field in ("threats", "actions"):
        normalized = [re.sub(r"[\W_]+", "", item).casefold() for item in parsed[field]]
        if len(normalized) != len(set(normalized)):
            return "동일한 위협 또는 조치가 반복되었습니다"
    return ""


def _sources(row):
    sources = []
    items = row.get("items") or []
    for value in ([row] if row.get("url") else []) + items + (row.get("evidence") or []):
        if not isinstance(value, dict):
            continue
        url = article_url(value.get("url"))
        if not url or any(item["url"] == url for item in sources):
            continue
        sources.append({"url": url, "title": public_text(value.get("title") or ""),
                        "source_label": value.get("source_label") or "원문",
                        "collected_at": value.get("collected_at") or ""})
    return sources


def select_issues(cards, articles, limit=3):
    candidates = []
    for is_card, rows in ((True, cards or []), (False, articles or [])):
        for row in rows:
            summary = public_text(row.get("summary") or "")
            level = row.get("level") or "INFO"
            if not is_card and level not in ("P1", "P2") and row.get("category") not in (
                    "공격캠페인", "악성코드", "랜섬웨어", "개인정보유출", "취약점"):
                continue
            if not summary:
                continue
            sources = _sources(row)
            title = public_text(row.get("cve") if is_card else row.get("title"))
            cves = sorted(set(CVE_RE.findall((title + " " + summary).upper())))
            key = row.get("ref") or hashlib.sha256((title + summary).encode()).hexdigest()[:12]
            candidate = {"id": key, "title": title, "summary": summary,
                         "action": public_text(row.get("remediation") or row.get("recommended_action") or ""),
                         "level": level, "category": row.get("category") or ("취약점" if cves else "공격 동향"),
                         "products": row.get("products") or [], "cves": cves,
                         "sources": sources, "ref": row.get("ref") or "",
                         "url": article_url(row.get("url")),
                         "published_at": row.get("published_at") or "",
                         "kind": "issue" if is_card else "article"}
            candidates.append(candidate)
    candidates.sort(key=lambda row: (
        {"P1": 3, "P2": 2}.get(row["level"], 1),
        {"개인정보유출": 8, "취약점": 7, "악성코드": 7, "랜섬웨어": 7,
         "침해사고": 6, "공격캠페인": 5, "공격 동향": 5}.get(row["category"], 0),
        bool(re.search(r"[가-힣]", row["summary"])),
        min(len({s["source_label"] for s in row["sources"]}), 5)), reverse=True)
    unique = []
    for row in candidates:
        urls = {s["url"] for s in row["sources"]}
        # CVE 번호 없는 취약점 기사는 CVE로 겹침을 알 수 없다. 제목의 제조사가 이미 고른 항목의
        # 제품과 같으면 같은 사건으로 본다("Max-Severity Cisco, Barracuda Edge Device Flaws"는
        # Barracuda ESG 항목과 같은 KEV 등재 소식이었다, 2026-12-19).
        words = ({word.casefold() for word in NAME_WORD_RE.findall(row["title"])}
                 if row["kind"] == "article" and not row["cves"] and row["category"] == "취약점" else set())
        if any(row["id"] == old["id"] or row["summary"] == old["summary"] or
               urls.intersection(s["url"] for s in old["sources"]) or
               (0 < len(row["cves"]) <= 3 and 0 < len(old["cves"]) <= 3 and
                set(row["cves"]).intersection(old["cves"])) or words & _vendors(old) for old in unique):
            continue
        unique.append(row)
    selected = []
    for row in unique:
        if row["level"] != "P1" and row["category"] in {item["category"] for item in selected}:
            continue
        selected.append(row)
        if len(selected) == limit:
            break
    if len(selected) < limit:
        selected.extend(row for row in unique if row not in selected)
    selected = selected[:limit]
    # A CVE-only cross-source list must not crowd out a high-priority campaign. CVE 번호가 없을 뿐인
    # 취약점 기사는 캠페인이 아니다 — 예전에는 이 자리를 차지해 같은 취약점이 두 번 실렸다.
    campaign = next((row for row in unique if row["kind"] == "article" and row["level"] == "P1" and
                     not row["cves"] and row["category"] in INCIDENT_CATEGORIES), None)
    if campaign and campaign not in selected and selected:
        selected[-1] = campaign
    return selected


def _vendors(row):
    """The maker each product name starts with (Barracuda, SonicWall), lower-cased."""
    return {words[0].casefold() for product in row.get("products") or []
            if (words := NAME_WORD_RE.findall(str(product)))}


# 칼럼·연재·카드뉴스 같은 의견·기획 기사와 월간 동향 정리는 그날의 사고가 아니다(2026-12-18 총평에
# '[배종찬의 보안 빅데이터]' 칼럼이 국내 공급망 피해처럼 실렸다). 대시보드 regionalCases도 같은 규칙을 쓴다.
TITLE_TAG_RE = re.compile(r"^\s*[\[【<]([^\]】>]{1,30})[\]】>]")
NOT_INCIDENT_TAG_RE = re.compile(r"칼럼|연재|카드뉴스|신간|책소개|^인사$|부고|소설|토론|기고|인터뷰|사설|오피니언|論|^[가-힣]{2,4}의\s")


def is_incident_report(title):
    tag = TITLE_TAG_RE.match(title or "")
    return not (tag and NOT_INCIDENT_TAG_RE.search(tag[1].strip())) and "동향" not in (title or "")


def select_context(payload, issues, limit=2):
    """Domestic and overseas incidents the overview should mention besides the top issues.

    핵심 위협 셋이 모두 취약점인 날에도 총평이 하루 전체를 다루도록, 핵심 위협에 들지 않은
    국내외 사고·캠페인을 지역마다 하나씩 먼저 고른다(P1 우선)."""
    seen = {source["url"] for issue in issues for source in issue.get("sources") or []}
    seen |= {issue.get("url") for issue in issues if issue.get("url")}
    rows = []
    # region은 사건이 일어난 곳이 아니라 보도한 매체의 지역이다(대시보드의 국내·해외 구분과 같다).
    for region, label in (("domestic", "국내 보도"), ("overseas", "해외 보도")):
        for row in (payload.get(region) or {}).get("highlights", []):
            url = article_url(row.get("url"))
            summary = public_text(row.get("summary") or "")
            if (row.get("level") not in ("P1", "P2") or row.get("category") not in INCIDENT_CATEGORIES or
                    not is_incident_report(row.get("title")) or
                    not url or url in seen or not re.search(r"[가-힣]", summary) or MISSING_RE.search(summary)):
                continue
            seen.add(url)
            rows.append({"region": label, "level": row["level"], "category": row["category"],
                         "title": public_text(row.get("title") or ""),
                         "summary": " ".join(SENTENCE_BREAK.split(summary)[:2])})
    rows.sort(key=lambda row: row["level"] != "P1")
    picked = []
    for row in rows:
        if row["region"] not in {item["region"] for item in picked}:
            picked.append(row)
    picked += [row for row in rows if row not in picked]
    return picked[:limit]


OVERVIEW_LIST_RE = re.compile(r"(?m)^\s*(?:[-•*]|\d+[.)])\s")


def _anchors(issue, threat):
    """Words that show the overview mentions this issue: its subject, makers and CVE numbers."""
    heading = BOLD_HEADING.match(threat or "")
    subject = re.split(r"[\s(]", heading[1].strip(), maxsplit=1)[0] if heading else ""
    # 제목 첫 낱말에 붙은 조사는 뗀다("Antino의" → "Antino"). 짧아진 낱말도 부분 일치로만 쓴다.
    words = {re.sub(r"(?<=\w\w)(?:의|은|는|이|가|을|를|과|와|에서|에|도)$", "", part)
             for part in re.split(r"[·/,]", subject) if len(part) >= 2}
    return {word.casefold() for word in words | set(issue.get("cves") or ()) | _vendors(issue)}


def overview_problem(overview, issues, threats, allowed_cves=()):
    """Return why an AI overview is not a summary of the whole period ("" when it is)."""
    text = re.sub(r"\s+", " ", overview or "").strip()
    if not text:
        return "총평이 비어 있습니다"
    if OVERVIEW_LIST_RE.search(overview):
        return "총평을 목록이 아닌 이어진 문장으로 쓰세요"
    if not 2 <= len(SENTENCE_BREAK.split(text)) <= 4 or not 80 <= len(text) <= 480:
        return "총평은 2~4문장, 480자 이내로 쓰세요"
    if re.search(r"TOP\s*3|핵심 위협|총평", text, re.I):
        return "총평에 섹션 이름을 쓰지 마세요"
    if re.search(r"수집[^.\d]{0,8}[\d,]+\s*건|[\d,]+\s*건의?\s*(?:기사|수집|기록)", text):
        return "총평에 수집 건수를 나열하지 마세요"
    if set(CVE_RE.findall(text.upper())) - {value.upper() for value in allowed_cves}:
        return "총평에 근거 자료에 없는 CVE가 있습니다"
    for threat in threats:
        heading = BOLD_HEADING.match(threat)
        first = SENTENCE_BREAK.split(threat[heading.end() if heading else 0:].strip(), maxsplit=1)[0]
        if len(first) > 30 and first in text:
            return "총평에 핵심 위협 문장을 그대로 옮기지 마세요"
    folded = text.casefold()
    covered = sum(any(word in folded for word in _anchors(issue, threat)) for issue, threat in zip(issues, threats))
    if covered < min(2, len(issues)):
        return "총평이 한 가지 위협만 다룹니다. 여러 핵심 위협과 국내외 사고를 함께 요약하세요"
    return ""


def bind_briefing(payload, issues, narrative):
    problem = narrative_problem(narrative, len(issues))
    ready = bool(issues) and not problem
    parsed = parse_narrative(narrative) if ready else {}
    result = []
    for index, source in enumerate(issues):
        row = dict(source)
        row["action"] = ""
        if ready:
            row["summary"] = parsed["threats"][index]
            row["action"] = parsed["actions"][index]
        result.append(row)
    payload["briefing"] = {"version": 1, "status": "ready" if ready else "needs_summary" if issues else "empty",
                           "overview": parsed.get("overview", ""), "issues": result}
    payload["narrative"] = narrative if ready else ""
    payload["narrative_basis"] = "기간 내 기사·교차 확인 이슈에서 선정 · 이슈별 원문 연결"
    return payload
