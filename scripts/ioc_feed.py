"""Build one rolling public IOC snapshot from article, insight, and image evidence."""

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
THREAT_TERMS = {
    "botnet": r"botnets?|봇넷",
    "rat": r"(?-i:RATs?)|remote access trojans?|원격\s*접속\s*트로이목마|원격\s*제어\s*트로이목마",
    "ransomware": r"ransomware|랜섬웨어",
    "infostealer": r"info[ -]?stealers?|information stealers?|정보\s*탈취(?:형\s*악성코드|\s*악성코드)|인포스틸러",
    "loader": r"malware loaders?|payload loaders?|악성코드\s*로더",
    "backdoor": r"backdoors?|백도어",
}
THREAT_PATTERNS = {key: re.compile(r"(?<![a-z0-9_-])(?:" + terms + r")(?![a-z0-9_-])", re.I)
                   for key, terms in THREAT_TERMS.items()}
SENTENCE_BREAK = re.compile(r"[.!?]\s+|[。！？]|[\r\n]+")
NEGATED_ATTRIBUTION = re.compile(r"\b(?:unrelated|instead|unlike|not|no evidence|rather than)\b|무관|아니|않았|미확인", re.I)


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


def threat_types(item, text):
    """Read explicit threat terms near the exact IOC mention in the same sentence."""
    normalized = indicator(item)
    if not normalized or not text:
        return []
    value = re.escape(normalized[1])
    mention = re.compile(r"(?<![a-z0-9_./:@-])" + value + r"(?![a-z0-9_/@-]|\.[a-z0-9_-])", re.I)
    text = re.sub(r"\bhxxp(?=s?[:\[])", "http", text, flags=re.I)
    text = text.replace("[.]", ".").replace("[:]", ":")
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


def article_iocs(text, url):
    """Look for context in the source body before the collector discards it."""
    if not text:
        return []
    rows = [row for row in source_evidence.extract_report_iocs(text, limit=80) if indicator(row)]
    rows, _ = source_evidence.filter_iocs(rows, [url])
    assessed = source_evidence.assess_iocs(rows, [{"url": url, "text": text}])
    return [{"type": row["type"], "value": row["value"], "role": row.get("role", ""),
             "threat_types": threat_types(row, text)}
            for row in assessed if row.get("actionable") or row["type"] in HASH_LENGTHS]


def records(events_path, oldest):
    with Path(events_path).open(encoding="utf-8") as file:
        for line in file:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            stamp = timestamp(row.get("fetched_at"))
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
    events = list(events)
    articles = {}
    for event in events:
        url = source_url(event.get("url"))
        if url and event.get("source") in common_utils.SOURCE_LABELS:
            articles[url] = event

    def add(item, stamp, evidence, confirmed=False, labels=()):
        normalized = indicator(item)
        url = source_url(evidence.get("url"))
        if not normalized or not stamp or stamp.astimezone(KST).date() < first_day or stamp > now or not url:
            return
        kind, value = normalized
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
        existing["threat_types"] = sorted(set(existing["threat_types"]) | (set(labels) & THREAT_TERMS.keys()))

    for row in previous:
        if not isinstance(row, dict):
            continue
        for evidence in row.get("sources", []):
            if evidence.get("kind") not in {"article", "insight", "image"}:
                continue
            for field in ("first_collected_at", "last_collected_at"):
                add(row, timestamp(row.get(field)), evidence, row.get("status") == "reported",
                    evidence.get("threat_types") or ())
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
            # Older events have only the saved excerpt. Use it if it contains the IOC verbatim.
            labels = item.get("threat_types")
            if labels is None:
                labels = threat_types(item, event.get("summary"))
            add(item, stamp, evidence, item.get("role") in ATTACK_ROLES, labels)
    for entry in insights:
        evidence = {"kind": "insight", "url": entry.get("url"), "title": entry.get("title")}
        stamp = timestamp(entry.get("analyzed_at"))
        for item in entry.get("iocs") or []:
            if not isinstance(item, dict) or item.get("role") in source_evidence.CONTEXT_ROLES:
                continue
            if item.get("type") in HASH_LENGTHS or item.get("actionable") is True:
                proof_url = source_url(item.get("source_url"))
                same_article = not proof_url or proof_url == source_url(evidence["url"])
                add(item, stamp, {**evidence, "url": proof_url or evidence["url"],
                                  "title": evidence["title"] if same_article else ""},
                    item.get("actionable") is True, threat_types(item, item.get("evidence")) if proof_url else ())
    for event, items in image_results:
        evidence = {"kind": "image", "url": event.get("url"), "title": event.get("title")}
        for item in items:
            add(item, timestamp(event.get("fetched_at")), evidence, labels=item.get("threat_types") or ())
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
    return payload
