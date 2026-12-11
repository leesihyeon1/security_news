"""일일 보고서의 '오늘의 보안 지식' — 그날 가장 먼저 볼 이슈 뒤에 있는 공격 원리를 세 줄로 설명한다.

예전 카드는 미리 써 둔 일반론 5개를 날짜마다 돌려 썼다("백업의 성공과 복구의 성공은 다르다").
그날의 위협과 상관이 없고 실무자가 이미 아는 내용이라 쓸모가 없었다(2026-12-11 사용자 지적).
여기서는 일일 요약의 첫 이슈를 계기로, 그 공격이 왜 통하는지를 설명하게 하고 근거에 없는
CVE·수치, 이슈 요약 반복, 대상 없는 일반론을 걸러 낸다. 통과하지 못하면 카드를 싣지 않는다.
"""

import json
import re

import common_utils
from report_briefing import CVE_RE

FIELDS = (("title", "제목", 40), ("principle", "핵심 원리", 200),
          ("pitfall", "놓치기 쉬운 점", 180), ("check", "오늘 확인할 것", 180))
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

PROMPT = """공개 보안 대시보드의 '오늘의 보안 지식' 카드를 한국어 존댓말로 작성하세요.
목적: 오늘 가장 먼저 확인할 이슈 하나를 계기로, 보안 담당자가 그 공격이 왜 통하는지 원리를 이해하게 합니다.
이슈 요약과 권고 조치는 이미 화면에 있으니 그 내용을 되풀이하지 마세요.
규칙:
- 자료에 나온 공격 방식(예: 인증 없는 원격 코드 실행, 역직렬화, 첨부파일 스피어피싱, 정상 도구 악용)에 해당하는
  널리 확립된 기술 원리만 설명합니다. 자료에 없는 제품 버전, CVE, 수치, 공격 사실을 만들지 마세요.
- 자료에 취약점의 내부 원인(어떤 입력을 어떻게 잘못 처리하는지)이 없으면 원인을 추측하지 말고,
  그 취약점 유형(예: 인증 전 원격 코드 실행, 서명 검증 오류)이 일반적으로 성립하는 원리 수준에서 설명합니다.
- 자료에 없는 설정 이름, 파일 이름, 옵션 이름, 레지스트리 키, 명령어를 쓰지 마세요. 오늘 확인할 것은
  노출 범위, 접근 경로, 로그처럼 제품 설정 이름을 몰라도 확인할 수 있는 항목으로 씁니다.
- "패치를 최신으로 유지하세요", "백업하세요", "주의하세요" 같은 누구나 아는 일반론은 쓰지 마세요.
  실무자가 새로 알게 되거나 다시 확인해 볼 만한 구체적인 메커니즘과 확인 지점을 씁니다.
- 제품명·CVE·기술 용어 외에는 영문 문장을 쓰지 마세요. 조직의 보유 자산을 추측하지 마세요.
형식: 아래 섹션 제목을 그대로 쓰고, 각 섹션은 한 문장입니다.
[제목]
원리를 담은 한국어 제목, 40자 이내
[핵심 원리]
이 공격이 성립하는 기술적 이유, 200자 이내
[놓치기 쉬운 점]
방어 측이 흔히 놓쳐 공격이 성공하는 지점, 180자 이내
[오늘 확인할 것]
이 원리에 비추어 오늘 바로 확인할 구체적 항목 하나, 180자 이내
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
    if _overlap(card["principle"], issue.get("summary", "")) > 0.6:
        return "핵심 원리가 이슈 요약을 되풀이합니다"
    if _overlap(card["check"], issue.get("action", "")) > 0.6:
        return "오늘 확인할 것이 권고 조치를 되풀이합니다"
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
