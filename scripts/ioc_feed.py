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
DAYS = 30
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
TRACKING_DOMAINS = ("sendgrid.net", "list-manage.com", "mcusercontent.com", "mailchimp.com", "hubspotlinks.com")


# 하위 도메인까지 모두 플랫폼 자체가 운영하는 곳(api.github.com 등). 사용자가 만드는 하위 도메인
# (버킷.s3.amazonaws.com, 이름.b-cdn.net, 이름.github.io)은 공격자 것일 수 있어 여기 넣지 않는다.
FIRST_PARTY_DOMAINS = ("github.com", "gitlab.com", "bitbucket.org", "google.com", "googleapis.com",
                       "microsoft.com", "apple.com", "cloudflare.com", "live.com", "telegram.org",
                       "discord.com", "discordapp.com", "dropbox.com")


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
        if not source_evidence.REPORT_HOST_RE.fullmatch(value) or value.endswith((".local", ".internal", ".test", ".example")):
            return None
        return None if common_utils.is_benign_ioc(kind, value) else (kind, value)
    if kind == "url" and public_url(value):
        parts = urlsplit(value)
        if not parts.query and not parts.fragment and not common_utils.is_benign_ioc(kind, value):
            return kind, urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, "", ""))
    return None


def article_iocs(text, url):
    """Look for context in the source body before the collector discards it."""
    if not text:
        return []
    rows = [row for row in source_evidence.extract_report_iocs(text, limit=80) if indicator(row)]
    rows, _ = source_evidence.filter_iocs(rows, [url])
    assessed = source_evidence.assess_iocs(rows, [{"url": url, "text": text}])
    explicit = _explicit_values(text)
    out = []
    for row in assessed:
        written = str(row["value"]).lower() in explicit
        # IOC 표기로 적힌 값은 역할이 적혀 있지 않아도 받는다(참고 링크·정찰 대상은 build가 뺀다).
        if not (row.get("actionable") or row["type"] in HASH_LENGTHS or written):
            continue
        item = {"type": row["type"], "value": row["value"], "role": row.get("role", "")}
        if written:
            item["explicit"] = True
        out.append(item)
    return out


def records(events_path, oldest):
    """보존 기간 안의 IOC가 있는 이벤트. 로그(180MB 넘음)를 끝에서부터 읽고 기간 밖에서 멈춘다 —
    5분마다 처음부터 읽으면 회차마다 수십만 줄을 해석하게 된다."""
    for line in common_utils.iter_lines_reverse(Path(events_path)):
        try:
            row = json.loads(line)
        except ValueError:
            continue
        stamp = timestamp(row.get("fetched_at"))
        if stamp and stamp < oldest - READ_MARGIN:
            break
        if stamp and stamp >= oldest and (row.get("iocs") or row.get("ioc_article") or row.get("ioc_images")):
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
    now = now or datetime.now(timezone.utc)
    first_day = now.astimezone(KST).date() - timedelta(days=DAYS - 1)
    rows = {}

    def add(item, stamp, evidence, confirmed=False, explicit=False):
        normalized = indicator(item)
        url = source_url(evidence.get("url"))
        if not normalized or not stamp or stamp.astimezone(KST).date() < first_day or stamp > now or not url:
            return
        kind, value = normalized
        # 분명한 지표만: 네트워크 지표는 공격 역할이 밝혀졌거나 IOC 표기로 적힌 것만 받는다.
        if kind in NETWORK_KINDS and not (confirmed and evidence.get("kind") != "image") and not explicit:
            return
        if kind == "domain" and _shared_domain(value):
            return
        if kind in ("domain", "url"):
            # Publisher links and domain references do not become indicators.
            keep, _ = source_evidence.filter_iocs([{"type": kind, "value": value}], [url])
            if not keep:
                return
        day = stamp.astimezone(KST).date().isoformat()
        key = (day, kind, value)
        iso = stamp.isoformat(timespec="seconds")
        row = rows.setdefault(key, {"date": day, "type": kind, "value": value,
                                    "first_collected_at": iso, "last_collected_at": iso,
                                    "status": "candidate", "sources": []})
        row["first_collected_at"] = min(iso, row["first_collected_at"])
        row["last_collected_at"] = max(iso, row["last_collected_at"])
        if confirmed and evidence.get("kind") != "image":
            row["status"] = "reported"
        if explicit:
            row["explicit"] = True
        title = str(evidence.get("title") or "")[:250]
        evidence = {"kind": evidence["kind"], "url": url, "title": title}
        if evidence not in row["sources"] and len(row["sources"]) < MAX_SOURCES:
            row["sources"].append(evidence)

    for row in previous:
        if not isinstance(row, dict):
            continue
        for evidence in row.get("sources", []):
            if evidence.get("kind") not in {"article", "insight", "image"}:
                continue
            for field in ("first_collected_at", "last_collected_at"):
                add(row, timestamp(row.get(field)), evidence, row.get("status") == "reported",
                    row.get("explicit") is True)
    for event in events:
        evidence = {"kind": "article", "url": event.get("url"), "title": event.get("title")}
        stamp = timestamp(event.get("fetched_at"))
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
            add(item, stamp, evidence, item.get("role") in ATTACK_ROLES, explicit)
    for entry in insights:
        evidence = {"kind": "insight", "url": entry.get("url"), "title": entry.get("title")}
        stamp = timestamp(entry.get("analyzed_at"))
        for item in entry.get("iocs") or []:
            if not isinstance(item, dict) or item.get("role") in source_evidence.CONTEXT_ROLES:
                continue
            if item.get("type") in HASH_LENGTHS or item.get("actionable") is True:
                proof_url = source_url(item.get("source_url")) or evidence["url"]
                add(item, stamp, {**evidence, "url": proof_url}, item.get("actionable") is True)
    for event, items in image_results:
        evidence = {"kind": "image", "url": event.get("url"), "title": event.get("title")}
        for item in items:
            add(item, timestamp(event.get("fetched_at")), evidence)
    per_day = {}
    for row in sorted(rows.values(), key=lambda row: (row["status"] == "reported", row["last_collected_at"]), reverse=True):
        group = per_day.setdefault(row["date"], [])
        if len(group) < MAX_PER_DAY:
            group.append(row)
    return {"timezone": "Asia/Seoul", "retention_days": DAYS,
            "items": [row for day in sorted(per_day, reverse=True) for row in per_day[day]]}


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
