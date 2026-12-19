"""Build one rolling public IOC snapshot from article, insight, and image evidence."""

import gzip
import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import common_utils
import source_evidence
from live_news import KST, public_url


FILENAME = "ioc-feed.json"
# 유형별 보존 기간(일). IP·URL은 공격자가 금방 바꿔 2주가 지나면 가치가 크게 떨어지고, 해시는 오래
# 유효하다(2026-12-11). DAYS는 이벤트를 읽는 가장 긴 기간이다.
RETENTION = {"ipv4": 14, "ipv6": 14, "url": 14, "domain": 30, "md5": 90, "sha1": 90, "sha256": 90}
DAYS = max(RETENTION.values())
MAX_ITEMS = 7500
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
ATTACK_ROLES = source_evidence.ATTACK_ROLES
MAX_PER_DAY = 250
MAX_SOURCES = 8
NETWORK_KINDS = {"domain", "url", "ipv4", "ipv6"}
# 공개 피드에는 분명한 지표만 싣는다(2026-12-10). 이전 피드 530건 중 525건이 "확인 필요"였고, 그
# 도메인에는 gitlab.com·sendgrid.net 같은 정상 서비스가 섞였다. 기사에서 평문 도메인을 넓게 뽑는
# 단계(extract_report_iocs)에서 들어온 것들이다.
#   · 파일 해시: 연구 글의 IOC 목록에서 나온 것이라 그대로 싣는다.
#   · 도메인·URL·IP: 원문이 공격 역할(C2·유포·유출)을 밝혔거나, 글쓴이가 IOC 표기(foo[.]com,
#     hxxp://)로 적은 것만 싣는다.
#   · 공용 플랫폼 도메인 자체(github.com, gitlab.com …)와 메일 추적 링크 도메인은 지표가 아니다.
#     그 위의 특정 파일 URL은 지표로 남는다.
SHARED_PLATFORM_DOMAINS = {
    "github.com", "gitlab.com", "bitbucket.org", "github.io", "githubusercontent.com",
    "amazonaws.com", "cloudfront.net", "azureedge.net", "windows.net", "googleusercontent.com",
    "google.com", "googleapis.com", "dropbox.com", "dropboxusercontent.com", "pastebin.com",
    "discord.com", "discordapp.com", "telegram.org", "t.me", "live.com", "sharepoint.com",
    "microsoft.com", "apple.com", "cloudflare.com", "b-cdn.net",
}
# 파일 공유·터널 서비스. 서비스 도메인 자체는 지표가 아니다(막으면 정상 사용도 막힌다). 그 위의 특정
# 파일 URL과 사용자별 하위 도메인(이름.trycloudflare.com)은 지표로 남는다.
FILE_SHARE_DOMAINS = {"filebin.net", "gofile.io", "trycloudflare.com", "mediafire.com", "mega.nz", "catbox.moe",
                      "transfer.sh", "temp.sh", "0x0.st", "file.io", "anonfiles.com", "myfilebase.com",
                      "ngrok-free.app", "ngrok.io", "ngrok.app", "pixeldrain.com", "sendspace.com", "wetransfer.com",
                      "files.catbox.moe", "litter.catbox.moe", "tmpfiles.org", "bashupload.com"}
# 공격자가 해킹해 미끼·악성 파일을 올려 둔 공공·교육기관 사이트. 지표로 남기되 통째로 막으면 정상
# 기관 접속이 끊기므로 "악용된 정상 사이트 · 차단 전 확인"으로 표시한다(실측: doca.gov.in, bagamati.gov.np).
INSTITUTION_RE = re.compile(r"(?:^|\.)(?:gov|edu|mil)(?:\.[a-z]{2})?$|\.(?:ac|go|gob|gouv|govt|nic)\.[a-z]{2}$", re.I)
TRACKING_DOMAINS = ("sendgrid.net", "list-manage.com", "mcusercontent.com", "mailchimp.com", "hubspotlinks.com")


# 하위 도메인까지 모두 플랫폼 자체가 운영하는 곳(api.github.com 등). 사용자가 만드는 하위 도메인
# (버킷.s3.amazonaws.com, 이름.b-cdn.net, 이름.github.io)은 공격자 것일 수 있어 여기 넣지 않는다.
FIRST_PARTY_DOMAINS = ("github.com", "gitlab.com", "bitbucket.org", "google.com", "googleapis.com",
                       "microsoft.com", "apple.com", "cloudflare.com", "live.com", "telegram.org",
                       "discord.com", "discordapp.com", "dropbox.com")


# 알려진 무해 값 — 기사 IOC 표에 섞여 들어와도 지표가 아니다(실측 2026-12-10: 빈 비밀번호 LM 해시,
# 0으로 채운 값이 실렸다).
BENIGN_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e",                                   # 빈 파일 MD5
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",                           # 빈 파일 SHA-1
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",   # 빈 파일 SHA-256
    "aad3b435b51404eeaad3b435b51404ee",                                   # 빈 비밀번호 LM
    "31d6cfe0d16ae931b73c59d7e0c089c0",                                   # 빈 비밀번호 NTLM
}
# Already persisted as MD5 before the extractor could recognize YARA hex strings.
# Scope the correction to the verified source so independent evidence is preserved.
YARA_FALSE_POSITIVES = {
    ("cloud.google.com", "/blog/topics/threat-intelligence/"
     "from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework"): {
        "0000011308110611081620004001006f",
        "00000a13061204110520000200001106",
        "a21318110a061f0d9a201c010000147e",
    },
}
# 사칭 대상이 되는 대형 서비스 — 기사가 IOC 표기로 적어도 그 서비스 도메인 자체는 지표가 아니다.
WELL_KNOWN_DOMAINS = ("claude.com", "claude.ai", "anthropic.com", "openai.com", "chatgpt.com", "amazon.com",
                      "paypal.com", "adobe.com", "zoom.us", "slack.com", "notion.so", "facebook.com",
                      "instagram.com", "whatsapp.com", "youtube.com", "x.com", "twitter.com", "linkedin.com",
                      "wordpress.org", "wordpress.com", "naver.com", "kakao.com", "daum.net")
# 악성코드가 자주 쓰지만 막으면 정상 업무가 끊기는 서비스. 빼지 않고 "차단 금지·탐지용"으로 표시한다.
NO_BLOCK_DOMAINS = ("ipify.org", "ifconfig.me", "ipinfo.io", "icanhazip.com", "ip-api.com", "ipwho.is",
                    "wtfismyip.com", "myexternalip.com", "api.myip.com", "checkip.amazonaws.com",
                    "api.telegram.org", "steamcommunity.com", "ipapi.co", "freegeoip.app")


def _benign_hash(kind, value):
    # 같은 글자만 반복된 값(0000…, ffff…)은 해시 자리를 채운 값이다.
    return kind in HASH_LENGTHS and (value in BENIGN_HASHES or len(set(value)) <= 2)


def _under(value, domains):
    return any(value == d or value.endswith("." + d) for d in domains)


def _host(kind, value):
    return (urlsplit(value).hostname or "") if kind == "url" else (value if kind == "domain" else "")


def _abused_legit(kind, value):
    # 도메인만 표시한다. 특정 파일 URL은 그대로 막아도 기관 접속이 끊기지 않는다.
    return kind == "domain" and bool(INSTITUTION_RE.search(value.lower()))


# 국가 도메인 아래의 공용 접미사(gov.in, co.kr). 그 자체는 지표가 아니다(실측: gov.in, edu.in이 실렸다).
PUBLIC_SECOND_LEVEL = {"gov", "edu", "mil", "ac", "co", "com", "net", "org", "go", "or", "ne", "gob", "gouv",
                       "govt", "nic", "res", "sch", "biz", "info", "int", "ltd", "plc", "me", "re", "pe", "gen"}


def _public_suffix(host):
    labels = host.lower().split(".")
    return len(labels) == 2 and len(labels[1]) == 2 and labels[0] in PUBLIC_SECOND_LEVEL


def _no_block(kind, value):
    host = urlsplit(value).hostname if kind == "url" else value
    return bool(host) and _under(host.lower(), NO_BLOCK_DOMAINS)


NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+-]{1,39}$")


def _names(values, limit=3):
    """맥락에 붙일 이름: 파일명·설명문·미확인 표시는 뺀다(인사이트 목록에 섞여 있다)."""
    out = []
    raw = values if isinstance(values, (list, tuple)) else re.split(r"\s*,\s*", str(values or ""))
    for value in raw:
        name = str(value or "").strip()
        if (not NAME_RE.fullmatch(name) or re.search(r"\.(exe|dll|js|ps1|bat|zip|bin|sh)$", name, re.I)
                or name.lower() in {"unknown", "n/a", "none"} or name in out):
            continue
        out.append(name)
        if len(out) >= limit:
            break
    return out


def _shared_domain(value):
    value = value.lower()
    return (value in SHARED_PLATFORM_DOMAINS
            or any(value == d or value.endswith("." + d) for d in TRACKING_DOMAINS + FIRST_PARTY_DOMAINS))


def _explicit_values(text):
    """글쓴이가 IOC 표기(foo[.]com, hxxp://, 1.2.3[.]4)로 적은 네트워크 지표."""
    values = {str(row.get("value") or "").lower() for row in common_utils.extract_iocs(text, limit=200)
              if str(row.get("type") or "").lower() in {"domain", "url"}}
    for match in re.finditer(r"\b\d{1,3}(?:\[\.\]|\(\.\)|\.)\d{1,3}(?:\[\.\]|\(\.\)|\.)\d{1,3}"
                             r"(?:\[\.\]|\(\.\)|\.)\d{1,3}\b", text or ""):
        token = match.group(0)
        if "[" in token or "(" in token:
            values.add(re.sub(r"\[\.\]|\(\.\)", ".", token))
    return values

# 수집 회차마다(5분) 갱신하는 실시간 IOC 피드. 대시보드 저장소에 커밋하면 회차마다 Vercel
# 배포가 생기므로, 최신 기사·속보처럼 Redis 키 하나에 두고 /api/ioc가 읽는다.
# Redis는 무료 플랜(용량 30MB, 가득 차면 쓰기 거부 — noeviction)이라 아래를 지킨다.
#   · 내용이 바뀐 회차에만 쓴다(항목 요약값 비교) — 하루 쓰기 수십 회 이내.
#   · gzip으로 압축해 저장한다(실측 219KB → 약 40KB). API도 압축본을 그대로 보낸다.
#   · 압축본이 MAX_REDIS_BYTES를 넘거나, 쓰고 나서 메모리가 REDIS_MEMORY_CEILING을 넘을 것 같으면
#     쓰지 않는다 — 심층분석 큐·인사이트 저장이 막히는 것을 막는다.
#   · 회차마다 인사이트 목록(insights:list, 약 10MB)을 읽지 않는다. 인사이트 IOC는 하루 한 번
#     전체 발행(publish) 때 읽고, 회차 갱신은 직전 결과(previous)로 이어 간다.
REDIS_KEY = "ioc:feed"
REDIS_TTL_SECONDS = 3 * 86400   # 수집이 멈추면 키가 사라지고 화면은 하루 한 번 발행된 정적 파일을 쓴다
MAX_REDIS_BYTES = 1_000_000
REDIS_MEMORY_CEILING = 25 * 1024 * 1024
LIVE_STATE = common_utils.STATE_DIR / "ioc-feed-live.json"
# 이벤트 로그는 수집 순서로 쌓이지만 경계 근처는 순서가 조금 섞일 수 있어 하루 여유를 둔다.
READ_MARGIN = timedelta(days=1)


def timestamp(value):
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return stamp.astimezone(timezone.utc) if stamp.tzinfo else None
    except ValueError:
        return None


def source_url(value):
    url = public_url(value)
    if not url:
        return ""
    parts = urlsplit(url)
    # Keep public article IDs, never carry query tokens from collection into the export.
    query = urlencode([(k, v) for k, v in parse_qsl(parts.query)
                       if k in {"id", "idxno", "p", "no", "articleId", "nttId", "bbsId"}
                       and re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", v)])
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


TLD_FILE = Path(__file__).resolve().parent.parent / "assets" / "iana_tlds.txt"
_TLDS = None


def _real_tld(host):
    """IANA 최상위 도메인 목록에 있는 끝말인가. 기사 속 코드(threading.thread, builder.createfile)와
    파일명(data.mdb)이 도메인으로 읽혔다(실측 2026-12-10 보강 결과). 목록 파일이 없으면 막지 않는다."""
    global _TLDS
    if _TLDS is None:
        try:
            _TLDS = {line.strip().lower() for line in TLD_FILE.read_text(encoding="utf-8").splitlines()
                     if line.strip() and not line.startswith("#")}
        except OSError:
            _TLDS = set()
    # .onion은 IANA 목록에 없는 특수 용도 도메인이지만 랜섬웨어 유출 사이트 등 실제 지표다.
    return not _TLDS or host.rsplit(".", 1)[-1].lower() in _TLDS | {"onion"}


def indicator(row):
    kind = str(row.get("type") or "").lower()
    value = str(row.get("value") or "").strip().replace("[.]", ".").replace("[:]", ":")
    value = re.sub(r"^hxxp", "http", value, flags=re.I)
    if not value or len(value) > 512 or re.search(r"[\s\x00-\x1f]", value):
        return None
    if kind in HASH_LENGTHS:
        return (kind, value.lower()) if re.fullmatch(r"[0-9a-f]+", value, re.I) and len(value) == HASH_LENGTHS[kind] else None
    if kind in {"ip", "ipv4", "ipv6", "ip-src", "ip-dst"}:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        if not address.is_global or common_utils.is_benign_ioc("ipv4", str(address)):
            return None
        return f"ipv{address.version}", str(address)
    if kind == "domain":
        value = value.lower().rstrip(".")
        if (not source_evidence.REPORT_HOST_RE.fullmatch(value) or value.endswith((".local", ".internal", ".test", ".example"))
                or not _real_tld(value) or _public_suffix(value)):
            return None
        return None if common_utils.is_benign_ioc(kind, value) else (kind, value)
    if kind == "url" and public_url(value):
        parts = urlsplit(value)
        if parts.path in ("", "/") and not parts.query and not parts.fragment and parts.port in (None, 80, 443):
            host = (parts.hostname or "").lower()
            try:
                ipaddress.ip_address(host)
                return indicator({"type": "ipv4", "value": host})
            except ValueError:
                return indicator({"type": "domain", "value": host})
        host = parts.hostname or ""
        literal_ip = re.fullmatch(r"[0-9.]+|\[?[0-9a-f:]+\]?", host, re.I)
        if (not parts.query and not parts.fragment and not common_utils.is_benign_ioc(kind, value)
                and (literal_ip or _real_tld(host))):
            return kind, urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, "", ""))
    return None


def _parsable(row):
    """IOC 표기 일부("hxxps://[.]…")는 URL 파서가 ValueError를 낸다(실측: Securelist 기사). 그 값 하나로
    기사 처리 전체가 멈추지 않게 미리 뺀다."""
    try:
        urlsplit(str(row.get("value") or ""))
        return True
    except ValueError:
        return False


THREAT_TERMS = {
    "botnet": r"botnets?|봇넷",
    "rat": r"(?-i:RATs?)|remote access trojans?|원격\s*(?:접속|제어)\s*트로이목마",
    "ransomware": r"ransomware|랜섬웨어",
    "infostealer": r"info[ -]?stealers?|information stealers?|정보\s*탈취(?:형\s*)?\s*악성코드|인포스틸러",
    "loader": r"malware loaders?|payload loaders?|악성코드\s*로더",
    "backdoor": r"backdoors?|백도어",
}
THREAT_PATTERNS = {key: re.compile(r"(?<![a-z0-9_-])(?:" + terms + r")(?![a-z0-9_-])", re.I)
                   for key, terms in THREAT_TERMS.items()}
SENTENCE_BREAK = re.compile(r"[.!?]\s+|[。！？]|[\r\n]+")
NEGATED_ATTRIBUTION = re.compile(r"\b(?:unrelated|instead|unlike|not|no evidence|rather than)\b|무관|아니|않았|미확인", re.I)


def threat_types(item, text):
    """Only associate explicit threat terms near an exact, same-sentence IOC mention."""
    normalized = indicator(item)
    if not normalized or not text:
        return []
    mention = re.compile(r"(?<![a-z0-9_./:@-])" + re.escape(normalized[1]) + r"(?![a-z0-9_/@-]|\.[a-z0-9_-])", re.I)
    text = re.sub(r"\bhxxp(?=s?[:\[])", "http", text, flags=re.I)
    text = text.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    found = set()
    for sentence in SENTENCE_BREAK.split(text):
        for match in mention.finditer(sentence):
            context = sentence[max(0, match.start() - 120):match.start()] + " " + sentence[match.end():match.end() + 120]
            if NEGATED_ATTRIBUTION.search(context):
                continue
            labels = {key for key, pattern in THREAT_PATTERNS.items() if pattern.search(context)}
            if len(labels) == 1:
                found.update(labels)
    return sorted(found)


ARTICLE_IOC_LIMIT = 300


def ioc_body_text(containers):
    """Keep block boundaries without treating HTML source indentation as a new row."""
    from bs4 import NavigableString

    blocks = {"p", "br", "li", "tr", "pre", "h1", "h2", "h3", "h4", "h5", "h6", "div"}
    parts = []
    for container in containers:
        previous = None
        for node in container.descendants:
            if node.name == "br":
                parts.append("\n")
            if type(node) is not NavigableString or not node.strip():
                continue
            block = node.find_parent(blocks)
            if block is not previous:
                parts.append("\n")
            parts.append(str(node) if block and block.name == "pre" else " ".join(node.split()))
            previous = block
        parts.append("\n")
    return " ".join(parts).strip()[:200000]


IOC_HEADING = re.compile(
    r"(?:iocs?|indicators? of compromise|침해\s*(?:사고\s*)?지표|침해\s*흔적)"
    r"(?:\s*\((?:iocs?|indicators? of compromise)\))?\s*[:：]?", re.I)
IOC_ROW = re.compile(
    r"(?:[-*•]\s*)?(?:(?:domains?|urls?|ip(?:v4| address)?|도메인|주소)(?:\s*[:：]\s*|\s+))?"
    r"(?P<value>\S+)", re.I)


def listed_values(lines):
    """Only standalone values in an explicit IOC list qualify without a role."""
    values = set()
    active = False
    for line in lines:
        if IOC_HEADING.fullmatch(line.strip("[] ")):
            active = True
        elif active:
            if re.fullmatch(r"(?:type value|유형 값|domains?|urls?|ip addresses|ips?|도메인|해시|sha-?256|md5)[:：]?", line, re.I):
                continue
            match = IOC_ROW.fullmatch(line)
            if not match or "." not in match["value"]:
                if not re.fullmatch(r"(?:(?:sha-?256|sha-?1|md5)\s+)?[a-f0-9]{32,64}", line, re.I):
                    active = False
                continue
            values.add(match["value"].rstrip(".,;"))
    return values


def article_iocs(text, url):
    """Look for context in the source body before the collector discards it."""
    if not text:
        return []
    text = text.replace("[:]", ":").replace("：", ":").replace("\u200b", "")
    # URL 전체를 먼저 식별해 경로 안의 호스트를 독립 도메인으로 중복 수집하지 않는다.
    explicit = _explicit_values(text)
    text = re.sub(r"\bhxxp(?=s?://)", "http", text, flags=re.I)
    text = re.sub(r"(?<=[a-z0-9-])[ \t]*(?:\[[ \t]*(?:\.|dot)[ \t]*\]|\(\.\))[ \t]*(?=[a-z0-9])",
                  ".", text, flags=re.I)
    text = re.sub(r"(?<=[a-zA-Z0-9])(?=(?:입니다|이다|에서|으로|은|는|이|가|을|를|로|와|과)(?![가-힣]))", " ", text)
    lines = [line for raw in text.splitlines() if (line := common_utils.clean_text(raw))]
    listed = listed_values(lines)
    text = "\n".join(lines)
    scan = "\n".join(sorted(listed) + [text]) if listed else text
    # 추출은 URL·도메인을 먼저, 해시를 나중에 담는다 — 80개로 자르면 도메인이 많은 글(Check Point 실측 176개)에서
    # 해시가 잘렸다. 원문 전체를 읽는 만큼 넉넉히 받고, 실을지는 아래 역할 판정이 정한다.
    rows = [row for row in source_evidence.extract_report_iocs(scan, limit=ARTICLE_IOC_LIMIT)
            if indicator(row) and _parsable(row)]
    rows, _ = source_evidence.filter_iocs(rows, [url])
    context = re.sub(r"(?<=:)\n", " ", text).replace("\n", ". ")
    assessed = source_evidence.assess_iocs(rows, [{"url": url, "text": context}])
    out = []
    for row in assessed:
        in_list = (row["value"] in listed and row.get("role") == "unknown"
                   and row.get("evidence") != source_evidence.CONFLICT_EVIDENCE)
        written = str(row["value"]).lower() in explicit or in_list
        # IOC 표기로 적힌 값은 역할이 적혀 있지 않아도 받는다(참고 링크·정찰 대상은 build가 뺀다).
        if not (row.get("actionable") or row["type"] in HASH_LENGTHS or written):
            continue
        item = {"type": row["type"], "value": row["value"], "role": row.get("role", ""),
                "threat_types": threat_types(row, text)}
        if written:
            item["explicit"] = True
        out.append(item)
    # 실린 URL의 호스트는 따로 싣지 않는다(위 _explicit_values와 같은 뜻). "C2 서버는 https://x/gate"의
    # x도 C2 역할을 받지만 피드에는 URL 하나면 된다. 글쓴이가 호스트를 따로 적었으면 남긴다.
    url_hosts = {common_utils.host_from_indicator(item["value"]) for item in out if item["type"] == "url"}
    return [item for item in out if item["type"] == "url" or item.get("explicit")
            or str(item["value"]).lower() not in url_hosts]


def _backfill(path):
    """ioc_backfill.py가 기사 원문을 다시 읽어 새 기준으로 뽑아 둔 결과(URL별). 본문을 받은 것만."""
    rows = {}
    try:
        with Path(path).open(encoding="utf-8") as file:
            for line in file:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if row.get("url") and row.get("body_chars"):
                    rows[row["url"]] = row
    except OSError:
        pass
    return rows


def records(events_path, oldest, include_all=False, backfill_path=None):
    """보존 기간 안의 IOC가 있는 이벤트. 로그(180MB 넘음)를 끝에서부터 읽고 기간 밖에서 멈춘다 —
    5분마다 처음부터 읽으면 회차마다 수십만 줄을 해석하게 된다.

    새 기준 이전에 수집된 기사는 보강 결과(ioc_backfill.jsonl, 같은 폴더)가 있으면 그것을 쓴다 —
    수집 로그는 보고서·통계의 원장이라 고쳐 쓰지 않는다.
    """
    backfill = {} if include_all else _backfill(backfill_path or Path(events_path).with_name("ioc_backfill.jsonl"))
    for line in common_utils.iter_lines_reverse(Path(events_path)):
        try:
            row = json.loads(line)
        except ValueError:
            continue
        stamp = timestamp(row.get("fetched_at"))
        if stamp and stamp < oldest - READ_MARGIN:
            break
        if not stamp or stamp < oldest:
            continue
        if include_all:
            yield row
            continue
        extra = backfill.get(row.get("url"))
        # 원문 전체를 다시 읽은 결과(full_text)는 수집 때 잘린 본문에서 뽑은 값보다 우선한다.
        if extra and ("ioc_article" not in row or extra.get("full_text")):
            row = dict(row, ioc_article=extra.get("ioc_article") or [],
                       ioc_images=extra.get("ioc_images") or row.get("ioc_images") or [])
        if row.get("iocs") or row.get("ioc_article") or row.get("ioc_images"):
            yield row


def redis_insights():
    url = os.environ.get("REDIS_URL", "")
    if not url:
        return []
    try:
        import redis
        with redis.from_url(url, decode_responses=True, socket_connect_timeout=2, socket_timeout=3) as client:
            return [json.loads(row) for row in client.lrange("insights:list", -120, -1)]
    except (ImportError, ValueError, OSError, RuntimeError):
        print("[!] IOC 인사이트 조회 보류")
        return []
    except Exception as error:
        print("[!] IOC 인사이트 조회 보류: {}".format(type(error).__name__))
        return []


def build(events, insights, image_results=(), previous=(), now=None):
    """지표 하나당 한 줄. 처음·마지막 확인 시각, 확인된 날짜들, 보도 수, 맥락(악성코드·그룹·역할).

    예전에는 (날짜, 지표)마다 한 줄이라 같은 값이 여러 날짜에 반복됐다(실측: 고유 471개가 524줄).
    """
    now = now or datetime.now(timezone.utc)
    today = now.astimezone(KST).date()
    starts = {kind: (today - timedelta(days=days - 1)).isoformat() for kind, days in RETENTION.items()}
    rows = {}
    events = list(events)
    articles = {}
    for event in events:
        url = source_url(event.get("url"))
        if url and event.get("source") in common_utils.SOURCE_LABELS:
            articles[url] = event

    def add(item, stamp, evidence, confirmed=False, explicit=False, context=None, dates=()):
        normalized = indicator(item)
        url = source_url(evidence.get("url"))
        if not normalized or not stamp or stamp > now or not url:
            return
        kind, value = normalized
        first_day = starts.get(kind, starts["domain"])
        if stamp.astimezone(KST).date().isoformat() < first_day:
            return
        if _benign_hash(kind, value):
            return
        if kind == "md5":
            source = urlsplit(url)
            if value in YARA_FALSE_POSITIVES.get((source.hostname, source.path.rstrip("/")), ()):
                return
        # 분명한 지표만: 네트워크 지표는 공격 역할이 밝혀졌거나 IOC 표기로 적힌 것만 받는다.
        if kind in NETWORK_KINDS and not (confirmed and evidence.get("kind") != "image") and not explicit:
            return
        if kind == "domain" and (_shared_domain(value) or _under(value, WELL_KNOWN_DOMAINS)
                                 or value.removeprefix("www.") in FILE_SHARE_DOMAINS):
            return
        if kind in ("domain", "url"):
            # Publisher links and domain references do not become indicators.
            keep, _ = source_evidence.filter_iocs([{"type": kind, "value": value}], [url])
            if not keep:
                return
        iso = stamp.isoformat(timespec="seconds")
        row = rows.setdefault((kind, value), {"type": kind, "value": value,
                                              "first_collected_at": iso, "last_collected_at": iso,
                                              "status": "candidate", "dates": [], "malware": [], "actors": [],
                                              "roles": [], "sources": []})
        row["first_collected_at"] = min(iso, row["first_collected_at"])
        row["last_collected_at"] = max(iso, row["last_collected_at"])
        for day in [stamp.astimezone(KST).date().isoformat(), *dates]:
            if day >= first_day and day not in row["dates"]:
                row["dates"].append(day)
        if confirmed and evidence.get("kind") != "image":
            row["status"] = "reported"
        if explicit:
            row["explicit"] = True
        if _no_block(kind, value):
            row["no_block"] = True
        if _abused_legit(kind, value):
            row["abused_legit"] = True
        context = context or {}
        for field in ("malware", "actors"):
            for name in _names(context.get(field) or []):
                if name not in row[field] and len(row[field]) < 3:
                    row[field].append(name)
        for role in context.get("roles") or []:
            if role in ATTACK_ROLES and role not in row["roles"]:
                row["roles"].append(role)
        article = articles.get(url, {})
        publisher = common_utils.SOURCE_LABELS.get(article.get("source")) or evidence.get("publisher")
        title = str(article.get("title") or evidence.get("title") or "")[:250]
        host = (urlsplit(url).hostname or "").removeprefix("www.")
        existing = next((source for source in row["sources"]
                         if (source["kind"], source["url"]) == (evidence["kind"], url)), None)
        if existing is None:
            if len(row["sources"]) >= MAX_SOURCES:
                return
            existing = {"kind": evidence["kind"], "url": url, "title": "", "publisher": publisher or host,
                        "threat_types": []}
            row["sources"].append(existing)
        existing["title"] = title or existing["title"]
        existing["publisher"] = publisher or existing["publisher"]
        labels = evidence.get("threat_types") or ()
        existing["threat_types"] = sorted(set(existing["threat_types"]) | (set(labels) & THREAT_TERMS.keys()))

    for row in previous:
        if not isinstance(row, dict):
            continue
        context = {"malware": row.get("malware") or [], "actors": row.get("actors") or [],
                   "roles": row.get("roles") or []}
        dates = [d for d in (row.get("dates") or [row.get("date")]) if isinstance(d, str)]
        for evidence in row.get("sources", []):
            if evidence.get("kind") not in {"article", "insight", "image"}:
                continue
            for field in ("first_collected_at", "last_collected_at"):
                add(row, timestamp(row.get(field)), evidence, row.get("status") == "reported",
                    row.get("explicit") is True, context, dates)
    for event in events:
        evidence = {"kind": "article", "url": event.get("url"), "title": event.get("title")}
        stamp = timestamp(event.get("fetched_at"))
        context = {"malware": _names(event.get("malware_family")), "actors": _names(event.get("threat_actor"))}
        items = event.get("ioc_article", event.get("iocs")) or []
        for item in items:
            if not isinstance(item, dict) or item.get("role") in source_evidence.CONTEXT_ROLES:
                continue
            # Old event logs contain bare IPs extracted without context. Keep high-signal
            # defanged hosts and hashes from those logs; do not backfill standalone IPs.
            if "ioc_article" not in event and item.get("type") in {"ip", "ipv4", "ipv6"}:
                continue
            # 예전 로그의 iocs는 IOC 표기로 적힌 도메인·URL만 뽑은 것이다(common_utils.extract_iocs).
            explicit = item.get("explicit") is True or "ioc_article" not in event
            labels = item.get("threat_types")
            if labels is None:
                labels = threat_types(item, event.get("summary"))
            add(item, stamp, {**evidence, "threat_types": labels}, item.get("role") in ATTACK_ROLES, explicit,
                dict(context, roles=[item.get("role")]))
    for entry in insights:
        evidence = {"kind": "insight", "url": entry.get("url"), "title": entry.get("title")}
        stamp = timestamp(entry.get("analyzed_at"))
        targets = entry.get("targets") or {}
        context = {"malware": _names(targets.get("malware") or []), "actors": _names(targets.get("actors") or [])}
        for item in entry.get("iocs") or []:
            if not isinstance(item, dict) or item.get("role") in source_evidence.CONTEXT_ROLES:
                continue
            if item.get("type") in HASH_LENGTHS or item.get("actionable") is True:
                proof_url = source_url(item.get("source_url"))
                same_article = not proof_url or proof_url == source_url(evidence["url"])
                add(item, stamp, {**evidence, "url": proof_url or evidence["url"],
                                  "title": evidence["title"] if same_article else "",
                                  "threat_types": threat_types(item, item.get("evidence")) if proof_url else []},
                    item.get("actionable") is True,
                    context=dict(context, roles=[item.get("role")]))
    for event, items in image_results:
        evidence = {"kind": "image", "url": event.get("url"), "title": event.get("title")}
        context = {"malware": _names(event.get("malware_family")), "actors": _names(event.get("threat_actor"))}
        for item in items:
            add(item, timestamp(event.get("fetched_at")),
                {**evidence, "threat_types": item.get("threat_types") or []}, context=context)
    items = []
    for row in rows.values():
        row["dates"] = sorted(row["dates"], reverse=True)
        row["date"] = row["dates"][0]          # 예전 화면·CSV와의 호환: 마지막으로 확인된 날
        row["reports"] = len({source["url"] for source in row["sources"]})
        items.append(row)
    items.sort(key=lambda row: row["last_collected_at"], reverse=True)
    return {"timezone": "Asia/Seoul", "retention_days": DAYS, "retention": RETENTION, "items": items[:MAX_ITEMS]}


def publish(data_dir, events_path=None, insights=None, now=None):
    from ioc_image_ocr import image_indicators

    now = now or datetime.now(timezone.utc)
    local_day = now.astimezone(KST).date() - timedelta(days=DAYS - 1)
    oldest = datetime.combine(local_day, datetime.min.time(), tzinfo=KST)
    path = Path(data_dir) / FILENAME
    try:
        previous = json.loads(path.read_text(encoding="utf-8")).get("items", [])
    except (OSError, ValueError, AttributeError):
        previous = []
    events = list(records(events_path or common_utils.DATA_DIR / "events.jsonl", oldest))
    payload = build(events, redis_insights() if insights is None else insights,
                    image_indicators(events, now), previous, now)
    # 보강 결과도 보존 기간이 지난 기사는 정리한다(하루 한 번, 계속 커지지 않게).
    try:
        import ioc_backfill
        ioc_backfill.prune(oldest, Path(events_path).with_name("ioc_backfill.jsonl") if events_path else None)
    except Exception as error:
        print("[!] IOC 보강 기록 정리 보류: {}".format(type(error).__name__))
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    tmp.replace(path)
    # 하루 한 번 전체 발행(인사이트 포함)은 실시간 피드의 기준점이기도 하다.
    try:
        _publish_live(payload, now)
    except Exception as error:
        print("[!] 실시간 IOC 피드 갱신 보류: {}".format(type(error).__name__))
    return payload


def _digest(payload):
    return hashlib.sha256(json.dumps(payload.get("items", []), ensure_ascii=False,
                                     sort_keys=True).encode("utf-8")).hexdigest()


def _load_live_state(path=None):
    try:
        state = json.loads(Path(path or LIVE_STATE).read_text(encoding="utf-8"))
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_live_state(state, path=None):
    path = Path(path or LIVE_STATE)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    tmp.replace(path)


def _redis_client():
    url = os.environ.get("REDIS_URL", "")
    if not url:
        return None
    import redis
    return redis.from_url(url, decode_responses=False, socket_connect_timeout=3, socket_timeout=5,
                          retry_on_timeout=False)


def push_redis(payload, client=None):
    """압축한 피드를 Redis에 쓴다. 용량 보호 조건에 걸리면 쓰지 않고 False."""
    body = gzip.compress(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), 6)
    if len(body) > MAX_REDIS_BYTES:
        print("[!] 실시간 IOC 피드가 {}바이트라 Redis에 쓰지 않습니다(상한 {})".format(len(body), MAX_REDIS_BYTES))
        return False
    owned = client is None
    client = client or _redis_client()
    if client is None:
        return False
    try:
        used = int((client.info("memory") or {}).get("used_memory") or 0)
        current = client.memory_usage(REDIS_KEY) or 0
        if used - current + len(body) > REDIS_MEMORY_CEILING:
            print("[!] Redis 사용량 {:.1f}MB — 상한 보호로 실시간 IOC 피드를 쓰지 않습니다".format(used / 1048576))
            return False
        client.set(REDIS_KEY, body, ex=REDIS_TTL_SECONDS)
        return True
    finally:
        if owned:
            client.close()


def _publish_live(payload, now, client=None, state_path=None):
    payload = dict(payload, updated_at=now.astimezone(timezone.utc).isoformat(timespec="seconds"))
    state = _load_live_state(state_path)
    digest = _digest(payload)
    state["items"] = payload.get("items", [])
    if digest == state.get("digest"):
        _save_live_state(state, state_path)
        return "unchanged"
    published = push_redis(payload, client=client)
    if published:
        state["digest"] = digest
        state["published_at"] = payload["updated_at"]
    _save_live_state(state, state_path)
    return "published" if published else "skipped"


def refresh_live(events_path=None, now=None, client=None, state_path=None, previous_path=None):
    """수집 회차마다 부르는 가벼운 갱신. 인사이트 목록은 읽지 않고 직전 결과에 새 기사 IOC를 더한다."""
    from ioc_image_ocr import image_indicators

    now = now or datetime.now(timezone.utc)
    local_day = now.astimezone(KST).date() - timedelta(days=DAYS - 1)
    oldest = datetime.combine(local_day, datetime.min.time(), tzinfo=KST)
    previous = _load_live_state(state_path).get("items")
    if previous is None:
        # 처음 한 번은 하루 한 번 발행된 정적 파일을 기준으로 삼는다(인사이트 IOC 포함).
        repo = os.environ.get("WEB_DASHBOARD_REPO_PATH", "")
        fallback = Path(previous_path) if previous_path else (Path(repo) / "dashboard" / "data" / FILENAME if repo else None)
        try:
            previous = json.loads(fallback.read_text(encoding="utf-8")).get("items", []) if fallback else []
        except (OSError, ValueError, AttributeError):
            previous = []
    events = list(records(events_path or common_utils.DATA_DIR / "events.jsonl", oldest))
    payload = build(events, [], image_indicators(events, now), previous, now)
    result = _publish_live(payload, now, client=client, state_path=state_path)
    print("[*] 실시간 IOC 피드: {}건 ({})".format(len(payload["items"]), {
        "unchanged": "변경 없음", "published": "Redis 갱신", "skipped": "게시 안 함"}[result]))
    return result
