"""일일 보안 뉴스에 나온 용어를 일반 독자가 이해할 수 있도록 설명한다."""

import json
import re

import common_utils
from report_briefing import CVE_RE

FIELDS = (("title", "제목", 24), ("definition", "뜻", 100), ("context", "뉴스에서 왜 중요할까", 160))
INSTRUCTION_RE = re.compile(r"(?:하|십)시오|하세요|해 주세요|바랍니다|해야 합니다")
GENERIC_RE = re.compile(
    r"적절한 조치|필요한 조치|모니터링을? 강화|보안 의식|경각심|정기적(?:으로|인) (?:점검|백업)|최신 상태로 유지|"
    r"각별한 주의|주의가 필요|보안 수칙|철저히 (?:관리|점검)")
NUMBER_RE = re.compile(r"\d+(?:\.\d+)+|\d{2,}")
HANGUL_RE = re.compile(r"[가-힣]")
WORD_RE = re.compile(r"[가-힣A-Za-z0-9.\-]{2,}")
# 설정·파일·옵션 이름처럼 보이는 영문 식별자. 자료에 없으면 모델이 지어낸 것이다(실측: NemesIIS 이슈에
# 자료에 없는 machineKey·validateIntegratedModeConfiguration 점검을 권고했다).
IDENTIFIER_RE = re.compile(r"\b[a-z]+[A-Z][A-Za-z0-9]*\b|\b[A-Za-z][A-Za-z0-9]*(?:[._][A-Za-z0-9]+)+\b"
                           r"|(?<![A-Za-z])\.(?:config|conf|cfg|ini|ya?ml|json|xml|reg|plist)\b")
COMMON_IDENTIFIERS = {"asp.net", ".net", "node.js", "next.js", "vue.js", "ios", "macos", "ebpf", "iphone", "ipados"}

PROMPT = """공개 대시보드의 ‘오늘의 보안 지식’을 써 주세요. 독자는 보안 뉴스를 읽는 일반인입니다.

- 오늘 이슈를 이해하는 데 실제로 도움이 되는 보안 용어나 개념을 하나 고르세요. ‘접근 권한’, ‘제로데이’,
  ‘원격 코드 실행’처럼 다른 기사에도 나오는 표현을 써 주세요. 제목은 용어만 쓰고 24자 이내로 씁니다.
- [뜻]에서는 쉬운 말로 용어를 정의합니다. 낯선 전문 용어를 연달아 쓰지 말고, 문장 하나로 100자 이내로 씁니다.
- [뉴스에서 왜 중요할까]에서는 그 개념이 이번 보도를 이해하는 데 왜 중요한지 1~2문장, 160자 이내로 설명합니다.
  기사 요약이나 권고 조치를 반복하거나 독자에게 무엇을 점검하라고 지시하지 마세요.
- 이번 사건에서 확인된 사실과 일반 원리를 구분해서 쓰세요. 자료에 없는 침입 경로, 내부 설정, 결과를 단정하지 마세요.
  자료에 없는 CVE, 제품 버전, 수치, 설정 및 파일 이름도 쓰지 마세요.
- ‘계정’, ‘로그인’, ‘접근 권한’처럼 일상에서 쓰는 표현을 먼저 쓰세요. 일반 뉴스 매체의 용어 설명처럼 간결한 존댓말로 씁니다.

예시(형식과 난이도만 참고)
[제목]
접근 권한
[뜻]
계정으로 어떤 파일을 열거나 어떤 기능을 쓸 수 있는지 정해 놓은 범위입니다.
[뉴스에서 왜 중요할까]
외부 업체도 업무를 위해 고객사 자료에 접근할 수 있습니다. 그 업체의 접속 정보가 다른 사람 손에 넘어가면, 그 권한까지 악용될 수 있습니다.

아래 이슈 자료를 바탕으로 예시와 같은 세 가지 항목만 작성하세요.
자료:
"""


def _material(issue):
    return {"issue": issue.get("title", ""), "summary": issue.get("summary", ""),
            "remediation": issue.get("action", ""), "products": issue.get("products") or [],
            "cves": issue.get("cves") or [],
            "sources": [source.get("title", "") for source in (issue.get("sources") or [])[:4]]}


def _material_text(issue):
    return json.dumps(_material(issue), ensure_ascii=False)


def parse(text):
    card = {}
    for key, label, _ in FIELDS:
        match = re.search(r"(?ms)^\s*\[" + re.escape(label) + r"\]\s*(.+?)(?=^\s*\[|\Z)", text or "")
        value = re.sub(r"\s+", " ", match.group(1)).strip() if match else ""
        card[key] = value.replace("**", "").strip()
    return card


def _overlap(left, right):
    a, b = set(WORD_RE.findall(left)), set(WORD_RE.findall(right))
    return len(a & b) / len(a) if a else 0.0


def problem(card, issue):
    for key, label, limit in FIELDS:
        value = card.get(key, "")
        if not value:
            return label + " 항목이 비었습니다"
        if len(value) > limit:
            return "{} 항목이 {}자를 넘었습니다".format(label, limit)
        if not HANGUL_RE.search(value):
            return label + " 항목이 한국어가 아닙니다"
    text = " ".join(card[key] for key, _, _ in FIELDS)
    if GENERIC_RE.search(text):
        return "대상과 행동이 빠진 일반론이 있습니다"
    if INSTRUCTION_RE.search(card["definition"] + " " + card["context"]):
        return "설명 대신 점검이나 조치를 지시했습니다"
    if card["title"].endswith((" 원리", " 방법", "하는 법")):
        return "제목은 짧은 용어나 개념명이어야 합니다"
    material = _material_text(issue)
    if set(CVE_RE.findall(text.upper())) - set(CVE_RE.findall(material.upper())):
        return "근거에 없는 CVE를 썼습니다"
    known = material.lower()
    names = {name for name in IDENTIFIER_RE.findall(text)
             if name.lower() not in COMMON_IDENTIFIERS and name.lower() not in known}
    if names:
        return "근거에 없는 설정·파일 이름을 썼습니다: " + ", ".join(sorted(names)[:3])
    invented = set(NUMBER_RE.findall(text)) - set(NUMBER_RE.findall(material))
    if invented:
        return "근거에 없는 수치·버전을 썼습니다: " + ", ".join(sorted(invented)[:3])
    if _overlap(card["definition"], issue.get("summary", "")) > 0.6:
        return "용어의 뜻이 이슈 요약을 되풀이합니다"
    if _overlap(card["context"], issue.get("action", "")) > 0.6:
        return "뉴스와의 연결이 권고 조치를 되풀이합니다"
    return ""


def _headline(issue):
    match = re.search(r"\*\*(.+?)\*\*", issue.get("summary") or "")
    return (match.group(1) if match else issue.get("title") or "").strip()[:80]


def generate(issue, llm=None):
    """이슈 하나로 카드를 만든다. 두 번 시도해 품질 검사를 통과하지 못하면 None."""
    llm = llm or (lambda prompt: common_utils.llm_generate(prompt, timeout=120, nvidia_max_attempts=1))
    prompt = PROMPT + _material_text(issue)
    reason = ""
    for attempt in range(2):
        hint = "\n이전 답의 문제: " + reason + ". 자료에 맞춰 고치세요.\n" if attempt else ""
        card = parse(llm(prompt + hint) or "")
        reason = problem(card, issue)
        if not reason:
            source = next((s for s in issue.get("sources") or [] if s.get("url")), None)
            return {**card, "issue_id": issue.get("id", ""), "issue": _headline(issue),
                    "source": {"url": source["url"], "title": source.get("title", "")} if source else None}
    print("[-] 오늘의 보안 지식 생략: " + reason)
    return None


def attach(payload, llm=None):
    """일일 요약이 준비된 보고서에만 붙인다. 실패해도 보고서 생성은 계속된다."""
    briefing = payload.get("briefing") or {}
    briefing.pop("knowledge", None)
    if payload.get("period") != "daily" or briefing.get("status") != "ready" or not briefing.get("issues"):
        return None
    try:
        card = generate(briefing["issues"][0], llm)
    except Exception as error:
        print("[-] 오늘의 보안 지식 생성 실패: {}".format(type(error).__name__))
        card = None
    if card:
        briefing["knowledge"] = card
    return card
