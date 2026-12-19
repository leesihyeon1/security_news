"""Keep publication references separate from actionable indicators."""

from urllib.parse import parse_qs, urlsplit, urlunsplit
import ipaddress
import re
import analysis_trace
import research_entities

REPORT_URL_RE = re.compile(r"https?://[^\s<>\"'`]+", re.I)
REPORT_HOST_RE = re.compile(r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                            r"[a-z][a-z0-9-]{1,23}(?![\w-]|\.[a-z0-9])", re.I)


NETWORK_KINDS = {"domain", "url", "ip", "ipv4", "ip-dst", "ip-src"}
ATTACK_ROLES = {"c2", "exfiltration", "distribution"}
CONTEXT_ROLES = {"recon_target", "metadata", "non_public", "reference"}
ROLE_LABELS = {"c2": "명령·제어 후보", "exfiltration": "유출 수신지 후보",
               "distribution": "유포지 후보", "recon_target": "정찰 대상·차단 제외",
               "metadata": "클라우드 메타데이터·외부 C2 아님", "non_public": "비공인 주소·외부 조회 제외",
               "unknown": "악성 여부 미확인", "sample": "샘플 해시·출처 대조 필요",
               "attacker_source": "공격자 출발지(중계·익명화망)·과거 접속 헌팅용"}
ROLE_PATTERNS = {
    "recon_target": re.compile(r"(?:prob(?:e[ds]?|ing)|scann(?:ed|ing)|정찰|탐색).{0,90}(?:hosts?|호스트|domains?|도메인)|(?:정찰|공격)\s*대상", re.I),
    "exfiltration": re.compile(r"(?:exfiltrat\w*|유출|탈취).{0,100}(?:to|via|수신지|전송지|목적지|webhook)|(?:send|sent|post|upload|전송)\w*.{0,100}(?:credential|secret|token|environment|process\.env|data|자격\s*증명|토큰|환경\s*변수).{0,100}(?:to|via|수신지|전송지|목적지|webhook|endpoint)|(?:exfiltration|유출)\s*(?:endpoint|url|server|address|주소)", re.I),
    # 표의 유형 칸 "URL (C2)"·"C2 서버 “"처럼 괄호·여는 따옴표가 값 앞에 붙어도 C2 설명이다.
    "c2": re.compile(r"(?:command.and.control|c2|c&c)\)?\s*(?:server|domain|address|endpoint|서버|주소)?\s*"
                     r"(?:at|is|:|로|는|은)?\s*[“\"'‘(]?\s*$", re.I),
    "distribution": re.compile(r"(?:payload|malware|악성코드|페이로드).{0,70}(?:downloaded?\s+from|hosted\s+(?:at|on)|유포지|다운로드\s*주소)|(?:유포지|malware\s+distribution\s+(?:url|domain))\s*[:：]?", re.I),
    # 국문 보고서의 "공격 성공 IP 1.2.3.4, 5.6.7.8"처럼 출발지 이름표 뒤에 IP를 나열한 칸.
    # "공격 대상 IP"(피해 쪽)는 "대상"이 끼어 맞지 않는다.
    "attacker_source": re.compile(
        r"(?:공격\s*(?:성공|시도)?|공격지|공격자|출발지|스캐닝|스캔)\s*IP(?:\s*주소)?\s*[:：]?\s*"
        r"(?:\d{1,3}(?:\.\d{1,3}){3}\s*,\s*)*[“\"']?$"),
}


SUFFIX_ROLE_PATTERNS = {
    "distribution": re.compile(
        r"lure\s*(?:urls?|domains?|pages?|sites?)|fake\s+(?:captcha|verification)\s+pages?|"
        r"미끼\s*(?:페이지|도메인|URL|주소)|유포지", re.I),
}


# 국문 보고서는 역할을 값 바로 뒤의 조사로 잇는다("“1.2.3.4″에서 악성 스크립트를 받아",
# "비콘은 “https://x/…”와 통신한다"). 값 뒤 문장 전체를 훑으면 다음 값의 설명을 집으므로
# 값 끝(URL이면 남은 포트·경로, 닫는 따옴표)에 바로 붙은 표현만 본다. 실측(2026-12-17,
# 안랩 ASEC NemesIIS 보고서): IoC 표와 본문이 역할을 분명히 적었는데 네트워크 지표 35건이
# 모두 "악성 여부 미확인"으로 남아 대응 화면에 한 건도 나오지 않았다.
_VALUE_END = r"^(?:[:/?#][^\s”“\"'’‘″]*)?[”\"'’″)\]]*\s*"
_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
# 내려받은 것이 공격 도구라는 근거. "샘플"·"코드"·"PoC"는 연구자도 내려받으므로 넣지 않는다.
_PAYLOAD_WORDS = (r"악성\S*|스크립트|페이로드|실행\s*파일|바이너리|로더|백도어|드로퍼|에이전트|"
                  r"(?:코인\s*)?마이너|랜섬웨어|웹\s*셸|\S+\.(?:exe|dll|ps1|bat|vbs|hta|sh|jar|msi|scr)\b")
# 악성이라고 적지 않은 스크립트를 받는 문장은 공격 흐름 안에 있을 때만 유포지로 본다.
# "공식 사이트에서 설치 스크립트를 받아"는 유포지가 아니다.
_ATTACK_CONTEXT_RE = re.compile(r"공격|악성|침해|감염|PowerShell|파워셸|웹\s*셸|백도어|권한\s*상승|"
                                r"(?<![A-Za-z0-9])(?:C2|RCE)(?![A-Za-z0-9])|익스플로잇|exploit", re.I)
_C2_CONTEXT_RE = re.compile(r"비콘|beacon|명령\s*제어|백도어|(?<![A-Za-z0-9])(?:C2|C&C)(?![A-Za-z0-9])", re.I)
# (역할, 값 끝에 붙어야 하는 표현, 같은 문장 앞부분에 있어야 하는 맥락 또는 None)
KOREAN_SUFFIX_RULES = (
    # "″에서 추가 스크립트(i.ps1)를 내려받는다" — 이 값이 내려받는 곳이다.
    ("distribution", re.compile(_VALUE_END + r"(?:에서|로부터)\s*[^.]{0,40}?(?:" + _PAYLOAD_WORDS +
                                r")[^.]{0,15}?(?:내려\s*받|받아|받는|받았|다운로드|다운\s*받|가져)"), _ATTACK_CONTEXT_RE),
    # "”를 새로 받아 실행했다" — 이 URL 자체가 내려받아 실행한 파일이다.
    ("distribution", re.compile(_VALUE_END + r"(?:을|를)\s*(?:새로\s*|다시\s*)?(?:내려\s*받아|받아|"
                                r"다운로드\s*(?:한\s*뒤|한\s*후|후|해|하여))\s*실행"), None),
    # "비콘은 “…”와 통신한다" — 같은 문장이 비콘·C2·백도어를 말할 때만 C2로 본다.
    ("c2", re.compile(_VALUE_END + r"(?:와|과|에|으로|로)\s*(?:주기적으로\s*|지속적으로\s*)?(?:통신|접속|연결)"),
     _C2_CONTEXT_RE),
    # "″은 … 58회 공격에 성공했다", "에서 공격을 시도" — 공격을 보낸 쪽이다("공격을 받"은 피해 쪽과 다르다).
    ("attacker_source", re.compile(_VALUE_END + r"(?:은|는|이|가|에서)\s*[^.]{0,40}?"
                                   r"공격(?:에\s*성공|을\s*(?:시도|수행|감행)|\s*시도)"), None),
    # "IP 1.2.3.4, 5.6.7.8 외 명령 실행 출발지" — 나열 끝의 설명이 출발지다.
    ("attacker_source", re.compile(r"^(?:\s*,\s*" + _IPV4 + r")*\s*,?\s*(?:외\s*)?(?:[가-힣]+\s+){0,3}"
                                   r"(?:출발지|공격지)"), None),
)
# 같은 값을 여러 공격 역할로 적었으면(C2 서버가 부트스트랩 스크립트도 내려준다) 차단 근거는
# 어느 쪽이든 같다. 더 구체적인 역할 하나를 쓴다. 정찰 대상·출발지와 엇갈리면 충돌로 둔다.
ATTACK_ROLE_PRIORITY = ("c2", "exfiltration", "distribution")
_SCHEME_TAIL_RE = re.compile(r"[a-z][a-z0-9+.-]*://$", re.I)


# IOC 표의 "설명" 칸. 표는 본문으로 펼치면 "| 값 | 설명 | 다음 값 |"이 되는데, 문장
# 앞뒤만 보던 판정은 이 칸을 못 읽었다. 실측(2026-12-11, PLUME CASTLE 건): 원문 표가
# IP 18개를 모두 "Suspected Obfuscation Network IP"로 설명했는데 전부 "악성 여부
# 미확인"으로 남아 대응 화면에 한 건도 나오지 않았다.
#
# attacker_source(공격자 출발지)는 차단 후보(ATTACK_ROLES)가 아니다. 주거용 프록시·
# 중계망(ORB) 주소는 다른 사용자와 공유되고 자주 바뀌어, 상시 차단보다 지난 접속
# 기록을 찾는 데 쓴다. 앞에서부터 보고 처음 맞는 역할을 쓴다 — "C2 proxy"는 C2다.
TABLE_ROLE_PATTERNS = (
    ("c2", re.compile(r"command[- ]and[- ]control|(?<![A-Za-z0-9])(?:C2|C&C)(?![A-Za-z0-9])|beacon|"
                      r"명령\s*제어|비콘", re.I)),
    ("exfiltration", re.compile(r"exfil|유출\s*(?:서버|수신|주소)", re.I)),
    ("distribution", re.compile(r"payload\s+(?:host|server|deliver)|download|distribution|"
                                r"\bdelivery\b|staging\s+server|phishing|lure|유포|다운로드|피싱|미끼", re.I)),
    ("attacker_source", re.compile(r"obfuscation\s+network|\bORB\b|operational\s+relay|relay|proxy|"
                                   r"\bVPN\b|anonymi[sz]|exit\s+node|scann|exploitation\s+(?:source|IP)|"
                                   r"source\s+IP|residential|출발지|공격지|스캐닝|프록시|중계|익명", re.I)),
)
# 설명 칸이 아니라 다른 값이 오면 거기서 멈춘다(표의 다음 행).
TABLE_VALUE_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}|\b[a-f0-9]{32,64}\b|"
                            r"[a-z0-9-]+\.[a-z]{2,}(?:/|\s*$)", re.I)
# 종류만 적은 칸("IPv4", "Domain")은 설명이 아니니 건너뛴다.
TABLE_TYPE_CELL_RE = re.compile(r"^(?:ipv?[46]?(?:\s+address)?|domain|url|hostname|md5|sha-?1|sha-?256|"
                                r"network|type|indicator)$", re.I)


# 칸 구분자 없이 펼쳐진 표에서 지표 값을 찾는 식. 수집기 본문은 표를 "값 설명 값 설명"
# 으로 이어 붙인다(실측 2026-12-15, PLUME CASTLE 재분석: "104.175.8.179 Suspected
# Obfuscation Network IP 104.190.218.248 …" — "|"가 없어 표 칸 판정이 한 건도 안 맞았다).
FLAT_VALUE_RE = re.compile(r"(?<![\w.])(?:\d{1,3}(?:\.\d{1,3}){3}|[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32}|"
                           r"(?:[a-z0-9-]+\.)+(?:com|net|org|io|info|biz|xyz|top|ru|cn|cc|me|co|online|site|"
                           r"shop|live|app|dev|link|club|pro|us|uk|de))(?![\w])", re.I)
# 문장이 아니라 표 칸으로 볼 수 있는 설명 — 짧고, 문장 끝·연결어가 없다. "1.2.3.4 and
# the C2 at 5.6.7.8" 같은 문장 조각이 C2 설명으로 읽히지 않게 연결어를 막는다.
FLAT_CELL_MAX_CHARS = 70
FLAT_CELL_STOPWORDS_RE = re.compile(r"\b(?:and|or|the|to|from|via|at|is|was|were|are|by|which|that|"
                                    r"with|then|also|this|these|its)\b", re.I)


def _flat_cells(text):
    """펼쳐진 표의 설명 칸 — 서로 다른 지표 값 둘 이상 뒤에 똑같이 붙은 짧은 설명.

    한 번만 나온 설명은 쓰지 않는다. 같은 설명이 여러 값 뒤에 되풀이되는 것이 표의 한
    열이라는 근거다 — 본문 문장은 그렇게 되풀이되지 않는다.
    """
    cached = _FLAT_CACHE.get(id(text))
    if cached is not None and cached[0] is text:
        return cached[1]
    seen = {}
    matches = list(FLAT_VALUE_RE.finditer(text))
    for current, nxt in zip(matches, matches[1:]):
        cell = text[current.end():nxt.start()].strip()
        if not (3 <= len(cell) <= FLAT_CELL_MAX_CHARS) or ". " in cell or FLAT_CELL_STOPWORDS_RE.search(cell):
            continue
        seen.setdefault(cell, set()).add(current.group(0).lower())
    cells = sorted((cell for cell, values in seen.items() if len(values) >= 2), key=len, reverse=True)
    _FLAT_CACHE.clear()
    _FLAT_CACHE[id(text)] = (text, cells)
    return cells


_FLAT_CACHE = {}


def _flat_table_role(text, end):
    following = text[end:end + FLAT_CELL_MAX_CHARS + 2].lstrip()
    for cell in _flat_cells(text):
        # 표의 마지막 행은 뒤에 다음 값이 없고 바로 다음 제목이 붙는다("… Network IP
        # Table 3: …"). 이미 열로 확인된 설명으로 시작하는지만 본다.
        if following.startswith(cell) and not re.match(r"[\w.]", following[len(cell):len(cell) + 1]):
            for role, pattern in TABLE_ROLE_PATTERNS:
                if pattern.search(cell):
                    return role, cell
            return "", ""
    return "", ""


def _table_role(text, end):
    """값 바로 뒤 표 칸의 설명으로 정한 (역할, 설명). 표가 아니거나 못 정하면 ("", "")."""
    following = text[end:end + 240]
    if not re.match(r"\s*\|", following):
        return _flat_table_role(text, end)
    for cell in following.split("|")[1:3]:
        cell = cell.strip()
        if not cell or TABLE_TYPE_CELL_RE.match(cell):
            continue
        if TABLE_VALUE_RE.search(cell):
            return "", ""
        for role, pattern in TABLE_ROLE_PATTERNS:
            if pattern.search(cell):
                return role, cell
        return "", ""
    return "", ""


def _plain(value):
    return str(value or "").replace("[.]", ".").replace("hxxp", "http").replace("[:]", ":")


def _split(value):
    """urlsplit for indicator text, which reports defang as hxxp://1.2.3[.]4/.

    Python reads "[" in a host as an IPv6 literal and raises on "[.]". One such
    URL in a report used to abort the whole analysis (lost: two research reports
    in the autumn and the NemesIIS report on 2026-12-17), so retry the plain form
    and fall back to an empty result rather than raise.
    """
    value = str(value or "")
    for candidate in (value, _plain(value)):
        try:
            return urlsplit(candidate)
        except ValueError:
            continue
    return urlsplit("")


@analysis_trace.step("IOC 문맥·역할·조회 가능 여부 판정", kind="validation", inputs=("iocs", "documents"))
def assess_iocs(iocs, documents):
    """Classify a mention's role, not its owner's reputation. Unknown stays unknown."""
    result = []
    for original in iocs or []:
        item = dict(original)
        value = _plain(item.get("value")).strip()
        kind = str(item.get("type") or "").lower()
        item["value"] = value
        if kind not in NETWORK_KINDS:
            result.append(item)
            continue
        host = _split(value).hostname if "://" in value else value
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address:
            if kind == "domain":
                item["type"] = "ipv4" if address.version == 4 else "ipv6"
            if not address.is_global:
                item.update(role="metadata" if str(address) == "169.254.169.254" else "non_public",
                            evidence="주소 범위 판정이며 악성 여부 판정이 아닙니다.", actionable=False)
                result.append(item)
                continue
        matches = []
        for doc in documents or []:
            text = " ".join(_plain(doc.get("text")).split())
            for mention in re.finditer(re.escape(value), text, re.I):
                boundary = text.rfind(". ", 0, mention.start())
                start = max(boundary + 2 if boundary >= 0 else 0, mention.start() - 500, 0)
                prefix = text[start:mention.start()]
                table_role, cell = _table_role(text, mention.end())
                if table_role:
                    # 표 설명 칸은 그 값만을 가리킨다 — 앞 문장보다 구체적인 근거다.
                    matches.append({"role": table_role, "source_url": doc.get("url") or "",
                                    "evidence": "원문 IOC 표 설명: {} — {}".format(value, cell[:160])})
                    continue
                # URL 안의 호스트·IP는 앞이 "http://"로 끝난다. 그 앞의 설명("URL (C2) ")을 읽는다.
                described = _SCHEME_TAIL_RE.sub("", prefix)
                candidates = [(m.start(), role) for role, pattern in ROLE_PATTERNS.items()
                              for m in pattern.finditer(described)]
                if not candidates:
                    # 역할 설명이 값 뒤에 오는 문장("The domain ..., uasputnik[.]com, was
                    # registered ... and associated with lure URLs")은 앞만 봐서는 못 잡는다.
                    # 같은 문장 안의 뒤쪽만 본다 — 다음 문장은 다른 값의 설명일 수 있다.
                    end = text.find(". ", mention.end())
                    suffix = text[mention.end():end if end >= 0 else mention.end() + 300][:300]
                    candidates = [(0, role) for role, pattern, context in KOREAN_SUFFIX_RULES
                                  if pattern.match(suffix) and (context is None or context.search(prefix + suffix))][:1]
                    if not candidates:
                        candidates = [(0, role) for role, pattern in SUFFIX_ROLE_PATTERNS.items()
                                      if pattern.search(suffix)]
                if candidates:
                    _, role = max(candidates)
                    matches.append({"role": role, "source_url": doc.get("url") or "",
                                    "evidence": text[start:mention.end() + 100][:700]})
        roles = {m["role"] for m in matches}
        # Conflicting roles across reports need review, not a silent upgrade to blocking.
        if len(roles) == 1:
            item.update(matches[0])
        elif roles and roles <= ATTACK_ROLES:
            # 모든 언급이 공격 인프라라고 적었다면 차단 근거는 같다 — 가장 구체적인 역할을 쓴다.
            role = next(r for r in ATTACK_ROLE_PRIORITY if r in roles)
            item.update(next(m for m in matches if m["role"] == role))
        else:
            item.update(role="unknown", evidence=CONFLICT_EVIDENCE if roles else "원문 언급만으로 악성 인프라를 확정할 수 없습니다.")
        item["actionable"] = item["role"] in ATTACK_ROLES
        result.append(item)
    return result


CONFLICT_EVIDENCE = "역할 근거 충돌"


def _sandbox_contacts(block):
    """이 기사의 샘플이 샌드박스에서 실제로 통신한 호스트·IP(첫 관측 파일 해시와 함께)."""
    contacts = {}
    for entry in ((block or {}).get("malware") or {}).get("files") or []:
        behaviour = entry.get("behaviour") or {}
        view = entry.get("interpreted") or {}
        sample = str(entry.get("hash") or "")[:12]
        for host in (view.get("hosts") if view else behaviour.get("dns")) or []:
            contacts.setdefault(str(host).strip().strip(".").lower(), sample)
        for traffic in behaviour.get("ip_traffic") or []:
            contacts.setdefault(str(traffic).partition(":")[0].strip(), sample)
    contacts.pop("", None)
    return contacts


def corroborate(block):
    """원문이 역할을 밝히지 않은(unknown) 네트워크 지표를 독립 관측으로 끌어올린다.

    원문 문장만으로 역할을 못 정한 값은 차단에서 빠진다(assess_iocs). 그런데 실측
    (2026-09-26, Psychedelic Stealer): 원문이 "later-stage sign is traffic to
    193.178.159[.]128:8080"이라고 적고, 같은 기사의 샘플이 VT 샌드박스에서 바로 그
    IP로 통신했는데도 "악성 여부 미확인"으로 남아 차단 후보에 오르지 못했다.

    두 가지 독립 관측만 인정한다 — 원문 문장보다 강한 근거라서다:
      · 기사 샘플의 샌드박스 실제 통신 → 통신처 후보(C2 여부 미확인)
      · urlscan DOM에서 공격 표식 확인 → distribution(유포지 후보)
    원문이 지목하지 않은 값(샌드박스가 들른 정상 서비스 등)은 애초에 assessments에
    없으므로 여기서 올라가지 않는다. 역할 근거가 충돌한 값·정찰 대상·비공인 주소는
    건드리지 않는다 — 악성코드가 정찰 대상으로 통신하는 경우가 그렇다.
    반환: 역할을 바꾼 항목 목록.
    """
    assessed = (block or {}).get("indicator_assessments") or []
    contacts = _sandbox_contacts(block)
    dom_confirmed = {str(seed.get("domain") or seed.get("host") or "").lower()
                     for seed in (block or {}).get("seeds") or [] if seed.get("dom_confirmed")}
    upgraded = []
    for item in assessed:
        kind = str(item.get("type") or "").lower()
        if kind not in NETWORK_KINDS or item.get("role") != "unknown":
            continue
        if item.get("evidence") == CONFLICT_EVIDENCE:
            continue
        value = str(item.get("value") or "")
        host = _split(value).hostname if "://" in value else value.split("/")[0].split(":")[0]
        host = (host or "").lower()
        if host in contacts:
            item.update(role="unknown", actionable=False, corroborated_by="sandbox_contact",
                        evidence="원문이 지목한 통신처이며, 이 기사의 샘플({})이 샌드박스에서 실제로 "
                                 "통신했습니다. C2·페이로드 수신지·정상 서비스 여부는 HTTP 요청·응답 "
                                 "내용과 프로세스 관계로 추가 확인해야 하므로 차단 후보는 아닙니다.".format(
                                     contacts[host]))
            upgraded.append(item)
        elif host in dom_confirmed and not research_entities.shared(host):
            item.update(role="distribution", actionable=True, corroborated_by="urlscan_dom",
                        evidence="원문이 지목한 도메인이며, urlscan 페이지 DOM에서 공격 표식이 "
                                 "확인됐습니다.")
            upgraded.append(item)
    return upgraded


def lookup_iocs(iocs):
    return [i for i in iocs or [] if i.get("role") not in CONTEXT_ROLES]


@analysis_trace.step("참고 보고서 IOC 재추출", kind="extraction", inputs=("text",))
def extract_report_iocs(text, limit=200):
    """Add plain hosts from a read research report; role assessment still decides use."""
    import common_utils

    found = list(common_utils.extract_iocs(text, limit=limit))
    found.extend({"type": "url", "value": url} for url in research_entities.shared_urls(text)
                 if not any(row.get("value") == url for row in found))
    seen = {str(item.get("value") or "").lower() for item in found}
    for kind, pattern in (("url", REPORT_URL_RE), ("domain", REPORT_HOST_RE)):
        for match in pattern.finditer(text or ""):
            value = match.group(0).rstrip(".,;:)]}")
            host = common_utils.host_from_indicator(value)
            if (not host or common_utils.is_benign_ioc("domain", host)
                    or value.lower() in seen):
                continue
            found.append({"type": kind, "value": value})
            seen.add(value.lower())
            if len(found) >= limit:
                return found
    return found


def display_iocs(iocs):
    # 공격자 출발지는 차단 후보가 아니지만 원문이 공격 인프라로 밝힌 값이라 기사 지표로
    # 보여 준다. IOC 피드는 actionable·해시만 싣기 때문에 차단 목록으로 새지 않는다.
    return [i for i in iocs or [] if str(i.get("type") or "").lower() not in NETWORK_KINDS
            or i.get("actionable") is True or i.get("role") == "attacker_source"]


@analysis_trace.step("판정된 IOC로 조사 대상 제한", kind="validation", inputs=("targets", "assessed"))
def restrict_targets(targets, assessed):
    result = dict(targets or {})
    excluded = {i["value"].lower() for i in assessed if i.get("role") in CONTEXT_ROLES}
    for key in ("domains", "ips", "urls"):
        if key in result:
            result[key] = [v for v in result[key] if _plain(v).lower() not in excluded]
    return result


def article_url(value):
    value = str(value or "").strip()
    for _ in range(3):
        parsed = _split(value)
        if parsed.path != "/api/click":
            break
        inner = parse_qs(parsed.query).get("url")
        if not inner:
            break
        value = inner[0]
    return value


def canonical_url(value):
    parsed = _split(article_url(value))
    return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(),
                       parsed.path.rstrip("/"), parsed.query, ""))


def reference_hosts(urls):
    return {_split(article_url(url)).hostname.lower()
            for url in urls if _split(article_url(url)).hostname}


@analysis_trace.step("참고자료 주소를 IOC에서 제외", kind="validation", inputs=("iocs", "urls"))
def filter_iocs(iocs, urls):
    """Exclude exact source URLs and bare source hosts, not other paths on a host.

    A publication reference is not evidence that its entire host is safe.
    Explicit indicators on another path remain available for investigation.
    """
    references = {canonical_url(url) for url in urls if url}
    hosts = reference_hosts(urls)
    kept, removed = [], []
    for item in iocs or []:
        kind = str(item.get("type") or "").lower()
        value = str(item.get("value") or "").strip()
        source = ((kind == "url" and canonical_url(value) in references)
                  or (kind == "domain" and value.lower().rstrip(".") in hosts))
        (removed if source else kept).append(item)
    return kept, removed


def filter_targets(targets, urls):
    result = dict(targets or {})
    for key, kind in (("urls", "url"), ("domains", "domain")):
        if key in result:
            kept, _ = filter_iocs([{"type": kind, "value": v} for v in result[key]], urls)
            result[key] = [item["value"] for item in kept]
    return result
