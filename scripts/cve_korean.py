"""CVE 탭 상위 항목을 한국어 제목·요약으로 바꾸고, 기사들이 부르는 취약점 별칭(NemesIIS 등)을 붙인다.

CVE 탭 상위에 NVD 원문이 그대로 실렸다 — 제목 없이 "취약점 상세", 요약은
"A flaw was found in external-secrets-operator." 한 문장(실측 2026-12-13). 상위 항목만
한 번의 모델 호출로 한국어로 옮기고, 결과는 CVE·원문 단위로 캐시해 같은 CVE를 다시 부르지 않는다.
원문에 없는 CVE·수치는 받지 않고, 실패하면 원래 값을 그대로 둔다.

별칭은 모델에 맡기지 않는다. 기사 제목·요약에 "CVE-…(NemesIIS)"처럼 번호 바로 옆에 붙었거나,
그 CVE 하나만 다룬 기사에서 따옴표로 부른 이름만 쓴다.
"""

import hashlib
import json
import re

import common_utils

TOP_ITEMS = 15
BATCH_SIZE = 8
NAMED_ITEMS = 15
CACHE_LIMIT = 3000
CACHE_PATH = common_utils.STATE_DIR / "cve-korean.json"
SOURCE_CHARS = 700
HANGUL_RE = re.compile(r"[가-힣]")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
NUMBER_RE = re.compile(r"\d+(?:\.\d+)+|\d{2,}")
# 별칭다운 이름: 안쪽 대문자나 숫자가 섞인 고유한 표기(NemesIIS, IIS2Bleed, Log4Shell).
NAME_SHAPE_RE = re.compile(r"[a-z][A-Z]|[A-Za-z]\d|\d[A-Za-z]")
NAME_STOP = {"poc", "rce", "cvss", "epss", "kev", "ios", "macos", "ipados", "watchos", "tvos", "visionos"}
QUOTED_RE = re.compile(r"[‘'\"“]([A-Za-z][A-Za-z0-9-]{2,24})[’'\"”]")
OFFICIAL_SOURCES = ("msrc", "github_advisory", "cisco_psirt", "fortinet_psirt", "paloalto_psirt", "nvd", "cisa_kev")

PROMPT = """보안 대시보드의 CVE 목록을 한국어로 정리하세요. 독자는 보안 담당자입니다.
각 항목의 text(공식 설명이나 기사)만 근거로 씁니다.
- title: "제품명 + 취약점 유형" 형태의 한국어 제목, 40자 이내. 예: "external-secrets-operator 권한 상승 취약점",
  ".NET Framework 원격 코드 실행 취약점". 제품명은 원문 표기를 그대로 두고, text 첫머리의 제목이나
  설명에 나온 제품을 products보다 먼저 씁니다(예: 제목이 IIS 취약점이면 "Windows"가 아니라 "IIS").
- summary: 공격 조건과 결과를 담은 한국어 존댓말 1~2문장, 150자 이내.
  "원격 공격자가 인증 없이 …할 수 있습니다"처럼 누가, 어떤 조건에서, 무엇을 할 수 있는지 씁니다.
- text에 없는 CVE 번호, 버전, 수치, 악용 여부를 만들지 마세요. CVE 번호와 CVSS 점수는 쓰지 마세요.
아래 JSON 형식으로만 답하세요: {"items": [{"cve": "...", "title": "...", "summary": "..."}]}
자료:
"""


def _clean(value):
    return " ".join(str(value or "").replace("**", "").split())


def _texts(events):
    """CVE마다 근거 문장과 별칭 후보를 모은다."""
    texts, names = {}, {}
    for event in events or []:
        cves = list(dict.fromkeys(str(cve).upper() for cve in event.get("cves") or [] if CVE_RE.fullmatch(str(cve))))
        if not cves:
            continue
        body = _clean(event.get("ai_summary") or event.get("summary"))
        title = _clean(event.get("title"))
        blob = title + " " + body
        for cve in cves:
            for match in re.finditer(re.escape(cve) + r"\s*\(\s*['‘\"“]?([A-Za-z][A-Za-z0-9-]{2,24})['’\"”]?\s*\)", blob, re.I):
                names.setdefault(cve, {}).setdefault(match.group(1), set()).add("adjacent")
        if len(cves) != 1:
            continue
        cve = cves[0]
        for match in QUOTED_RE.finditer(blob):
            names.setdefault(cve, {}).setdefault(match.group(1), set()).add(event.get("url") or title)
        if body:
            rank = (0 if event.get("source") in OFFICIAL_SOURCES else 1, -len(body))
            if cve not in texts or rank < texts[cve][0]:
                texts[cve] = (rank, (title + ". " if title and not CVE_RE.fullmatch(title) else "") + body)
    return {cve: text for cve, (_, text) in texts.items()}, names


def nickname(cve, candidates, products=()):
    """번호 옆에 붙은 이름은 한 번이면, 따옴표 이름은 서로 다른 기사 두 곳 이상이면 쓴다."""
    blocked = {str(product).lower() for product in products} | NAME_STOP
    best = None
    for name, seen in (candidates or {}).items():
        if name.lower() in blocked or not NAME_SHAPE_RE.search(name) or name.upper().startswith("CVE"):
            continue
        strength = (2 if "adjacent" in seen else 0) + len(seen - {"adjacent"})
        if strength >= 2 and (best is None or strength > best[0]):
            best = (strength, name)
    return best[1] if best else ""


def _needs(item):
    return not (HANGUL_RE.search(item.get("summary") or "") and HANGUL_RE.search(item.get("title") or ""))


def problem(result, source):
    title, summary = _clean(result.get("title")), _clean(result.get("summary"))
    if not HANGUL_RE.search(title) or len(title) > 40:
        return "제목"
    if not HANGUL_RE.search(summary) or len(summary) > 160:
        return "요약"
    text = title + " " + summary
    if CVE_RE.search(text):
        return "CVE"
    if set(NUMBER_RE.findall(text)) - set(NUMBER_RE.findall(source)):
        return "수치"
    return ""


def _load_cache(path):
    try:
        cache = json.loads(path.read_text(encoding="utf-8"))
        return cache if isinstance(cache, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_cache(path, cache):
    keys = list(cache)[-CACHE_LIMIT:]
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({key: cache[key] for key in keys}, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def enrich(items, events, *, limit=TOP_ITEMS, llm=None, cache_path=None):
    """items(이미 우선순위로 정렬된 공개 CVE 목록)의 상위 항목을 고친다. 몇 건을 바꿨는지 돌려준다."""
    texts, names = _texts(events)
    # 상위 항목에 더해, 총평이 이름으로 부르는 항목(실제 악용·긴급·고위험)도 정리한다.
    named = [item for item in (items or [])[limit:]
             if item.get("kev") or item.get("vendor_exploited") or item.get("level") in ("P1", "P2")][:NAMED_ITEMS]
    top = (items or [])[:limit] + named
    for item in top:
        name = nickname(item["cve"], names.get(item["cve"]), item.get("products") or [])
        if name:
            item["name"] = name
    pending = []
    cache_path = cache_path or CACHE_PATH
    cache = _load_cache(cache_path)
    for item in top:
        source = (texts.get(item["cve"]) or " ".join(filter(None, [item.get("title"), item.get("summary")])))[:SOURCE_CHARS]
        if not _needs(item) or not source:
            continue
        key = item["cve"] + ":" + hashlib.sha1(source.encode("utf-8")).hexdigest()[:12]
        if key in cache:
            item.update(cache[key])
            continue
        pending.append((item, key, source))
    llm = llm or (lambda prompt: common_utils.llm_generate(prompt, timeout=180, json_format=True,
                                                          nvidia_max_attempts=1))
    # 한 번에 너무 많이 보내면 답이 출력 한도에서 잘려 JSON이 깨진다(실측: 주간 30건). 나눠 보낸다.
    for start in range(0, len(pending), BATCH_SIZE):
        batch = pending[start:start + BATCH_SIZE]
        payload = [{"cve": item["cve"], "products": (item.get("products") or [])[:3], "text": source}
                   for item, _, source in batch]
        try:
            answer = json.loads(llm(PROMPT + json.dumps(payload, ensure_ascii=False)) or "{}")
            results = {str(row.get("cve", "")).upper(): row for row in answer.get("items", []) if isinstance(row, dict)}
        except (ValueError, AttributeError, TypeError) as error:
            print("[-] CVE 한국어 정리 보류: {}".format(type(error).__name__))
            results = {}
        except Exception as error:
            print("[-] CVE 한국어 정리 실패: {}".format(type(error).__name__))
            results = {}
        for item, key, source in batch:
            result = results.get(item["cve"])
            if result and not problem(result, source):
                cache[key] = {"title": _clean(result["title"]), "summary": _clean(result["summary"])}
                item.update(cache[key])
    if pending:
        _save_cache(cache_path, cache)
    return sum(1 for item in top if not _needs(item))
