import hashlib
import analysis_trace
import ipaddress
import math
import os
import json
import re
import requests
import smtplib
import time
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import urllib.parse
import urllib.request
import html

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent if BASE_DIR.name.lower() == "scripts" else BASE_DIR
STATE_DIR = PROJECT_ROOT / "state"
ASSETS_DIR = PROJECT_ROOT / "assets"
INVENTORY_FILE = ASSETS_DIR / "inventory.yml"
DATA_DIR = PROJECT_ROOT / "data"
EVENTS_FILE = DATA_DIR / "events.jsonl"
FEEDBACK_FILE = DATA_DIR / "feedback.jsonl"
SEARCH_LOG_FILE = DATA_DIR / "search_log.jsonl"
LEARNED_WEIGHTS_FILE = DATA_DIR / "learned_weights.json"

# 소스 코드명 -> 사람이 읽을 표시명. generate_report.py(리포트)와
# publish_web_dashboard.py(검색 인덱스) 둘 다 이벤트를 사람이 읽을 형태로
# 직렬화해야 해서 공용 모듈에 둔다.
SOURCE_LABELS = {
    "nvd": "NVD CVE",
    "cisa_kev": "CISA KEV",
    "kisa": "KISA/KrCERT",
    "asec": "안랩 ASEC",
    "msrc": "Microsoft 패치",
    "cisco_psirt": "Cisco PSIRT",
    "fortinet_psirt": "Fortinet PSIRT",
    "paloalto_psirt": "Palo Alto PSIRT",
    "ivanti_psirt": "Ivanti 보안 권고",
    "zdi_published": "ZDI 공개 권고",
    "zdi_blog": "ZDI Blog",
    "watchtowr": "watchTowr Labs",
    "horizon3": "Horizon3.ai",
    "github_advisory": "GitHub Advisory",
    "boannews": "보안뉴스",
    "thehackernews": "The Hacker News",
    "bleepingcomputer": "BleepingComputer",
    "sans_isc": "SANS ISC",
    "krebsonsecurity": "Krebs on Security",
    "therecord": "The Record",
    "securityweek": "SecurityWeek",
    "darkreading": "Dark Reading",
    "talos": "Cisco Talos",
    "unit42": "Unit 42",
    "checkpoint_research": "Check Point Research",
    "thedfirreport": "The DFIR Report",
    "securelist": "Securelist",
    "google_security": "Google Security Blog",
    "microsoft_security": "Microsoft Security Blog",
    "mandiant": "Google TI (Mandiant)",
    "crowdstrike": "CrowdStrike",
    "sentinelone": "SentinelOne Labs",
    "welivesecurity": "ESET WeLiveSecurity",
    "sophos": "Sophos News",
    "trendmicro": "Trend Micro Research",
    "rapid7": "Rapid7",
    "elastic_security": "Elastic Security Labs",
    "volexity": "Volexity",
    "jpcert": "JPCERT/CC",
    "cyberscoop": "CyberScoop",
    "infosecurity_magazine": "Infosecurity Magazine",
    "theregister_security": "The Register",
    "helpnetsecurity": "Help Net Security",
    "securityaffairs": "Security Affairs",
    "dailysecu": "데일리시큐",
    "estsecurity_alyac": "알약 블로그",
    "plainbit": "플레인비트",
    "inca_isarc": "잉카 ISARC",
    "s2w": "S2W",
    "nshc_threatrecon": "NSHC ThreatRecon",
    "genians": "지니언스 시큐리티 센터",
    "proofpoint": "Proofpoint",
    "malwarebytes": "Malwarebytes Labs",
    "reddit_netsec": "Reddit r/netsec",
    "reddit_cybersecurity": "Reddit r/cybersecurity",
    "reddit_reverseengineering": "Reddit r/ReverseEngineering",
    "reddit_asknetsec": "Reddit r/AskNetsec",
    "exploit_db": "Exploit-DB",
}


def source_label(source):
    return SOURCE_LABELS.get(source, source or "unknown")


# 순수 CVE/공지 피드 소스 — 제목이 "CVE-XXXX" 식이라 "기사"로 보기 어려워
# 뉴스 목록(top_items)·검색 인덱스에서 제외한다. CVE 카드·소스별 전용
# 알림이 이 소스들의 내용을 이미 별도로 다룬다.
#
# kisa는 여기 없다 — KrCERT 피드 제목은 "Fortinet 제품 보안 업데이트 권고",
# "국가배후 해킹조직의 우리 국민·기업 해킹 공격 주의 권고"처럼 보안뉴스·ASEC과
# 똑같은 성격의 기사 헤드라인이라(CVE-ID 나열이 아님) 이 그룹의 제외 사유가
# 적용되지 않는다. 예전엔 여기 포함돼 있어서 주요 뉴스·검색 인덱스에서
# 통째로 안 보였다.
# 기사가 아니라 카탈로그·어드바이저리형 소스. 대시보드 국내/해외 기사 목록과 검색
# 인덱스에서 빠지고, CVE 상관관계 카드의 근거로만 등장한다 — 벤더 PSIRT는 건당
# 정보량이 적고 발행량이 많아 기사 목록에 섞이면 목록을 잠식한다.
NON_NEWS_SOURCES = {
    "nvd", "cisa_kev", "msrc", "github_advisory", "exploit_db",
    "cisco_psirt", "fortinet_psirt", "paloalto_psirt",
    # 2026-11-20 추가: ZDI 공개 권고는 하루 10~15건 나오는 카탈로그, Ivanti는 벤더 권고다.
    "zdi_published", "ivanti_psirt",
}

# 한국어 매체·국내 벤더 리서치. 대시보드 국내/해외 탭과 공격 동향의 국내 보도 판정이 같이 쓴다.
DOMESTIC_SOURCES = {
    "kisa", "asec", "boannews", "dailysecu", "estsecurity_alyac",
    "plainbit", "inca_isarc", "s2w", "nshc_threatrecon", "genians",
}

def load_env_file(dotenv_path=None):
    if dotenv_path is None:
        dotenv_path = PROJECT_ROOT / ".env"
    else:
        dotenv_path = Path(dotenv_path)
    
    if not dotenv_path.exists():
        return
    
    with dotenv_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, val = line.split("=", 1)
                val = val.strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                    val = val[1:-1]
                os.environ[key.strip()] = val

# 모듈 로드 시 즉시 .env 파일을 읽어 환경 변수에 적재합니다.
load_env_file()

SMTP_SERVER = os.environ.get("SMTP_SERVER", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SENDER_EMAIL = os.environ.get("EMAIL_ADDRESS", "")
SENDER_PASSWORD = os.environ.get("EMAIL_APP_PASSWORD", "")
DEFAULT_TO_EMAIL = os.environ.get("TO_EMAIL") or SENDER_EMAIL
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL")
SLACK_WEBHOOK_URGENT = os.environ.get("SLACK_WEBHOOK_URGENT")
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/generate")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen3:8b")
LLM_PROVIDER = os.environ.get("LLM_PROVIDER", "ollama").strip().lower()
# 폴백 체인을 명시적으로 지정한다(쉼표 구분, 예: "nvidia" / "nvidia,ollama").
# 미지정이면 기존 동작 유지. 로컬 Ollama를 안 띄우는 환경에서 체인에 남겨두면
# 호출마다 연결 거부 예외를 맞고 그 사이 기사 분석이 통째로 유실된다
# (실측: NVIDIA 실패 748회 = Ollama 실패 748회로, 폴백이 한 번도 성공한 적 없음).
LLM_PROVIDERS = [
    name.strip().lower()
    for name in os.environ.get("LLM_PROVIDERS", "").split(",")
    if name.strip()
]
NVIDIA_API_URL = os.environ.get("NVIDIA_API_URL", "https://integrate.api.nvidia.com/v1/chat/completions")
NVIDIA_API_KEY = os.environ.get("NVIDIA_API_KEY", "")
NVIDIA_MODEL = os.environ.get("NVIDIA_MODEL", "nvidia/nemotron-3-ultra-550b-a55b")

def clean_text(value):
    if value is None:
        return ""
    return " ".join(html.unescape(str(value)).split())

def _parse_inline_list(value):
    value = value.strip()
    if not value.startswith("[") or not value.endswith("]"):
        return []

    items = []
    for item in value[1:-1].split(","):
        item = item.strip().strip("'\"")
        if item:
            items.append(item)
    return items

def _load_inventory_items(path):
    """inventory.yml을 [{name, aliases, criticality}]로 파싱.

    criticality: high(기본 — 노출·핵심 자산) | low(내부·저중요 자산).
    low로 표시된 자산만 실악용 시 P1 대신 P2로 판정된다. 미지정은 high 취급이라
    기존 인벤토리 파일은 동작이 바뀌지 않는다.
    """
    items = []
    current = None
    try:
        with path.open("r", encoding="utf-8") as file:
            for line_no, raw_line in enumerate(file, start=1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("- name:"):
                    if current and current["name"]:
                        items.append(current)
                    current = {
                        "name": line.split(":", 1)[1].strip().strip("'\""),
                        "aliases": [],
                        "criticality": "high",
                    }
                elif current is not None and line.startswith("aliases:"):
                    current["aliases"] = _parse_inline_list(line.split(":", 1)[1])
                elif current is not None and line.startswith("criticality:"):
                    value = line.split(":", 1)[1].strip().strip("'\"").lower()
                    if value in ("high", "low"):
                        current["criticality"] = value
                elif current is not None:
                    # 엔트리 진입 후(`- name:` 이후)에는 `aliases:`/`criticality:`만 인식한다.
                    # 형식이 바뀐 줄이 조용히 버려지면 자산 매칭이 소리 없이 새므로, 눈에 띄게 경고한다.
                    print(
                        "[!] {}:{} 인식 못한 형식 — 자산 매칭에서 무시됨: {}".format(
                            path.name, line_no, line
                        )
                    )
                # current가 None이면(첫 엔트리 이전, 예: 최상위 `products:` 키) 조용히 건너뛴다.
    except OSError:
        return []
    if current and current["name"]:
        items.append(current)
    return items


def inventory_canonical_map(inventory_file=None):
    """정규화된 자산 용어(이름·별칭) → 제품 대표명 매핑.

    match_inventory_terms()는 매칭된 별칭을 전부 돌려준다(예: "Palo Alto Networks
    PAN-OS GlobalProtect" → Palo Alto / Palo Alto Networks / PAN-OS / GlobalProtect).
    판정에는 그게 맞지만 집계에 그대로 쓰면 제품 하나가 별칭 수만큼 부풀려진다
    (실측 주간: Palo Alto Networks 20건 / Palo Alto 20건 / Paloalto 12건이 같은 제품).
    """
    path = Path(inventory_file) if inventory_file else INVENTORY_FILE
    if not path.exists():
        return {}
    mapping = {}
    for item in _load_inventory_items(path):
        for term in [item["name"]] + item["aliases"]:
            normalized = clean_text(term).lower()
            if normalized:
                mapping.setdefault(normalized, item["name"])
    return mapping


def inventory_product_terms(inventory_file=None):
    """인벤토리의 제품명·별칭을 원래 표기 그대로(소문자화 없이) 펼쳐서 돌려준다.

    dashboard_text.redact_asset_mentions()가 "이 문장에 우리가 실제로 보유한 제품
    이름이 나오는가"를 정규식으로 가릴 때 쓴다 — inventory_canonical_map()은 판정용
    정규화(소문자)라서 그대로 쓰면 "IOS XR"·"BIG-IP" 같은 대소문자·기호 표기가
    깨진다.
    """
    path = Path(inventory_file) if inventory_file else INVENTORY_FILE
    terms = []
    try:
        for item in _load_inventory_items(path):
            for term in [item.get("name")] + list(item.get("aliases") or []):
                term = str(term or "").strip()
                if term and term not in terms:
                    terms.append(term)
    except Exception:
        terms = []
    return terms


def environment_brief(inventory_file=None, max_products=40):
    """모델에게 줄 "우리 환경" 요약 — 보유 제품군과 정보 요구.

    왜 필요한가
        분석 프롬프트는 "우리 쪽에서 무엇이 위험한가"를 묻는데, 정작 우리가 무엇을
        쓰는지는 한 번도 알려 주지 않았다(실측 2026-09-17: 인벤토리를 분석 프롬프트에
        넣는 코드가 0곳). 자산 목록은 이미 파일에 있고 CVE 매칭에만 쓰고 있었다.

    왜 출력에는 못 쓰게 하는가
        대시보드는 공개된 곳이다. "우리가 Citrix를 쓴다"가 카드에 실리면 그것 자체가
        자산 정보 유출이다. 그래서 판단의 재료로만 주고, 결과 문장에는 제품명을
        나열하지 못하게 한다 — pirs·assets를 페이로드에서 빼는 것과 같은 원칙이다.
    """
    path = Path(inventory_file) if inventory_file else INVENTORY_FILE
    names = []
    try:
        for item in _load_inventory_items(path):
            name = str(item.get("name") or "").strip()
            if name and name not in names:
                names.append(name)
    except Exception:
        names = []
    pirs = load_pirs() or {}
    if not (names or pirs):
        return ""

    lines = ["[우리 환경 — 판단의 재료로만 쓰라]"]
    if names:
        lines.append("보유·운영 중인 제품군: " + ", ".join(names[:max_products]))
    if pirs:
        lines.append("우리가 우선해서 알고자 하는 것:")
        for pid in sorted(pirs):
            question = (pirs[pid] or {}).get("question") or ""
            if question:
                lines.append("  - {} {}".format(pid, question))
    lines.append("이 목록은 우리 내부 정보다. 기사가 지목한 제품이 여기 있으면 그 사실을 "
                 "판단에 반영하되, 결과 문장에 우리 제품명을 나열하거나 '우리는 무엇을 "
                 "쓴다'고 쓰지 마라 — 결과는 공개되는 화면에 실린다. "
                 "'사내 자산 목록과 대조가 필요한 제품' 정도로 쓰면 된다.")
    return chr(10).join(lines)


def canonical_assets(terms, inventory_file=None):
    """매칭된 자산 용어들을 제품 대표명 기준으로 중복 제거해 반환 (등장 순서 유지)."""
    mapping = inventory_canonical_map(inventory_file)
    seen = set()
    result = []
    for term in terms or []:
        name = mapping.get(clean_text(term).lower(), clean_text(term))
        if name and name not in seen:
            seen.add(name)
            result.append(name)
    return result


def inventory_criticality_map(inventory_file=None):
    """정규화된 자산 용어(이름·별칭) → criticality 매핑"""
    path = Path(inventory_file) if inventory_file else INVENTORY_FILE
    if not path.exists():
        return {}
    mapping = {}
    for item in _load_inventory_items(path):
        for term in [item["name"]] + item["aliases"]:
            normalized = clean_text(term).lower()
            if normalized:
                mapping.setdefault(normalized, item["criticality"])
    return mapping


def load_inventory_terms(inventory_file=None):
    path = Path(inventory_file) if inventory_file else INVENTORY_FILE
    if not path.exists():
        return []

    terms = []
    for item in _load_inventory_items(path):
        terms.append(item["name"])
        terms.extend(item["aliases"])

    seen = set()
    unique_terms = []
    for term in terms:
        normalized = clean_text(term).lower()
        if normalized and normalized not in seen:
            seen.add(normalized)
            unique_terms.append(term)
    return unique_terms

def match_inventory_terms(values, inventory_file=None):
    if isinstance(values, (str, bytes)):
        values = [values]

    haystack = " ".join(clean_text(value).lower() for value in values if value is not None)
    if not haystack:
        return []

    matched = []
    for term in load_inventory_terms(inventory_file):
        normalized = clean_text(term).lower()
        if not normalized:
            continue
        # 단어 경계 매칭: "ADC"가 "broadcast", "Arbor"가 "arboretum"에 매칭되는 오탐 방지
        pattern = r"(?<![0-9a-z가-힣])" + re.escape(normalized) + r"(?![0-9a-z가-힣])"
        if re.search(pattern, haystack):
            matched.append(term)
    return matched

# ===== 인텔 참조 데이터 (assets/intel/ — update_intel_data.py로 갱신) =====
INTEL_DIR = ASSETS_DIR / "intel"
_intel_cache = {}

def _load_intel(name):
    """assets/intel/<name>.json을 읽어 캐시. 파일이 없거나 깨졌으면 None (기능 자동 비활성)."""
    if name in _intel_cache:
        return _intel_cache[name]
    data = None
    try:
        with (INTEL_DIR / (name + ".json")).open("r", encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, json.JSONDecodeError):
        pass
    _intel_cache[name] = data
    return data

def normalize_threat_actor(name):
    """위협그룹 명칭을 MISP Galaxy 공식 명칭으로 정규화 (예: Hidden Cobra → Lazarus Group).

    앨리어스 사전에 없으면 원문 그대로 반환. 참조 데이터가 없어도 동작한다.
    """
    name = clean_text(name)
    if not name:
        return ""
    aliases = (_load_intel("threat_actor_aliases") or {}).get("aliases") or {}
    return aliases.get(name.lower(), name)

# ATT&CK 전술(킬체인 단계) — 공격 순서대로. 기법 ID 20~24개를 한 줄에 나열하면
# 아무도 못 읽는다. 전술로 묶어 "어느 단계에 무엇이 있는지"로 보여준다.
TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "stealth", "defense-impairment",
    "credential-access", "discovery", "lateral-movement", "collection",
    "command-and-control", "exfiltration", "impact",
]
TACTIC_LABELS = {
    "reconnaissance": "정찰",
    "resource-development": "자원 확보",
    "initial-access": "초기 침투",
    "execution": "실행",
    "persistence": "지속성",
    "privilege-escalation": "권한 상승",
    "stealth": "방어 회피",
    "defense-impairment": "보안 기능 무력화",
    "credential-access": "자격증명 접근",
    "discovery": "내부 정찰",
    "lateral-movement": "내부 이동",
    "collection": "수집",
    "command-and-control": "C2 통신",
    "exfiltration": "유출",
    "impact": "영향·파괴",
}


def attack_technique_name(technique_id):
    """기법 ID의 공식 이름. 카탈로그에 없으면 빈 문자열."""
    catalog = (_load_intel("attack_techniques") or {}).get("techniques") or {}
    return catalog.get(str(technique_id).upper().strip(), "")


def attack_tactics(technique_id):
    """기법이 속한 전술 목록(공격 순서대로). 매핑이 없으면 빈 목록."""
    mapping = (_load_intel("attack_techniques") or {}).get("tactics") or {}
    stages = mapping.get(str(technique_id).upper().strip()) or []
    return sorted(stages, key=lambda stage: TACTIC_ORDER.index(stage)
                  if stage in TACTIC_ORDER else len(TACTIC_ORDER))


def group_attack_techniques(technique_ids, labels=None):
    """기법 ID를 전술별로 묶는다.

    한 기법이 여러 전술에 속하면 공격 순서상 가장 앞선 전술에만 넣는다 — 같은 항목이
    두 번 보이면 개수를 오해한다. 전술 매핑이 없는 기법은 마지막에 따로 모은다.
    """
    labels = labels or {}
    buckets = {}
    unmapped = []
    for raw in technique_ids or []:
        # 옛 기록은 "T1566.001 (피싱: 표적형)"처럼 설명까지 한 문자열로 저장돼 있다.
        # ID만 떼어내고, 괄호 안 설명이 있으면 라벨로 쓴다.
        text = str(raw).strip()
        match = ATTACK_TECHNIQUE_RE.search(text.upper())
        if not match:
            continue
        technique_id = match.group(0)
        inline = re.search(r"\(([^)]{2,90})\)", text)
        stages = attack_tactics(technique_id)
        entry = {"id": technique_id,
                 "label": (labels.get(technique_id)
                           or (inline.group(1).strip() if inline else "")
                           or attack_technique_name(technique_id))}
        if stages:
            buckets.setdefault(stages[0], []).append(entry)
        else:
            unmapped.append(entry)

    grouped = [{"tactic": stage, "label": TACTIC_LABELS.get(stage, stage),
                "items": buckets[stage]}
               for stage in TACTIC_ORDER if stage in buckets]
    if unmapped:
        grouped.append({"tactic": "", "label": "분류 없음", "items": unmapped})
    return grouped


# ID와 이름의 대조에 쓰지 않는 낱말 — 기법 이름 여럿에 두루 붙어 서로 다른 기법을
# 같은 것으로 보이게 만든다("Windows Service"와 "Windows Command Shell").
ATTACK_NAME_STOPWORDS = {
    "the", "and", "for", "via", "over", "with", "from", "into", "using", "windows",
    "linux", "macos", "unix", "system", "systems",
}


def _attack_name_key(text):
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


# ATT&CK 공식 이름이 풀어 쓴 약어. 약어로 쓴 맞는 이름("Event Triggered Execution:
# WMI" = T1546.003 Windows Management Instrumentation Event Subscription)을 틀렸다고
# 보지 않게 펼쳐서 대조한다.
ATTACK_NAME_ABBREVIATIONS = {
    "wmi": "windows management instrumentation", "rdp": "remote desktop protocol",
    "com": "component object model", "dcom": "distributed component object model",
    "smb": "smb admin shares", "lsa": "lsa secrets", "lsass": "lsass memory",
    "dns": "dns", "uac": "bypass user account control", "ntds": "ntds",
    "adcs": "steal or forge authentication certificates", "mfa": "multi-factor authentication",
    "ssp": "security support provider", "gpo": "group policy modification",
    "vnc": "vnc", "ssh": "ssh", "efi": "system firmware", "uefi": "system firmware",
}


def _attack_name_tokens(text):
    tokens = set()
    text = str(text or "").lower()
    text += " " + " ".join(ATTACK_NAME_ABBREVIATIONS.get(word, "")
                           for word in re.findall(r"[a-z0-9]+", text))
    for word in re.findall(r"[a-z0-9]+", text):
        if len(word) < 3 or word in ATTACK_NAME_STOPWORDS:
            continue
        # 복수형 차이(Services/Service)만 맞춘다. Access처럼 ss로 끝나는 낱말은 그대로.
        if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
            word = word[:-1]
        tokens.add(word)
    return tokens


def attack_label_matches(technique_id, label):
    """LLM이 기법 ID 옆에 쓴 이름이 그 ID의 공식 이름을 가리키는가.

    실측(2026-12-11, PLUME CASTLE 건): ID는 카탈로그에 있는 진짜 값이었지만 이름은
    다른 기법이었다 — "T1021.004 (Pass the Hash)"(공식: SSH), "T1055.012 (Memory
    Module)"(공식: Process Hollowing). ID만 검증하면 화면에는 맞는 이름과 틀린 ID가
    같이 나간다. 우리말로 옮긴 이름은 공식 영문 이름과 낱말로 대조할 수 없어 맞는
    것으로 둔다.
    """
    technique_id = str(technique_id or "").upper().strip()
    label = clean_text(label)
    official = attack_technique_name(technique_id)
    if not official or not label or re.search(r"[가-힣]", label) \
            or not re.search(r"[A-Za-z]{3,}", label):
        return True
    head, _, tail = label.rpartition(":")
    name = (tail or label).strip()
    if _attack_name_tokens(name) & _attack_name_tokens(official):
        return True
    # 하위 기법에 상위 기법 이름만 쓴 경우("Signed Binary Proxy Execution" → T1218.010)
    parent = attack_technique_name(technique_id.split(".")[0]) if "." in technique_id else ""
    return bool(parent and not head.strip()
                and _attack_name_tokens(name) & _attack_name_tokens(parent))


def resolve_attack_label(label):
    """기법 이름("상위 기법: 하위 기법" 또는 이름 하나)에 맞는 현행 기법 ID. 못 정하면 "".

    카탈로그에는 폐기된 옛 ID(T1075 Pass the Hash)와 모바일 행렬 기법도 같은 이름으로
    들어 있다. 전술 매핑이 있는(엔터프라이즈) 것을 먼저, 그중 하위 기법 ID를 고른다.
    그래도 하나로 줄지 않으면 고르지 않는다 — 틀린 ID를 다른 틀린 ID로 바꾸지 않는다.
    """
    data = _load_intel("attack_techniques") or {}
    catalog = data.get("techniques") or {}
    tactics = data.get("tactics") or {}
    label = clean_text(label)
    if not catalog or not label:
        return ""
    head, _, tail = label.rpartition(":")
    name_key, head_key = _attack_name_key(tail or label), _attack_name_key(head)

    def pick(ids):
        ids = [tid for tid in ids if tactics.get(tid)] or list(ids)
        if len(ids) > 1:
            subs = [tid for tid in ids if "." in tid]
            ids = subs if len(subs) == 1 else ids
        return ids[0] if len(ids) == 1 else ""

    exact = [tid for tid, name in catalog.items() if _attack_name_key(name) == name_key]
    if not head_key:
        return pick(exact)
    parents = [tid for tid, name in catalog.items()
               if "." not in tid and _attack_name_key(name) == head_key]
    under = [tid for tid in exact if tid.split(".")[0] in parents]
    if under:
        return pick(under)
    # 앞부분이 전술 이름("Lateral Movement: Pass the Hash")이면 뒷부분만으로 찾는다.
    found = pick(exact)
    if found:
        return found
    # 하위 기법 이름은 카탈로그에 없지만 상위 기법은 맞다("Process Injection: Memory
    # Module") — 상위 기법으로 올린다.
    return pick(parents)


def attack_display_name(technique_id):
    """화면용 공식 이름. 하위 기법은 "상위: 하위"로 붙인다("Network Devices"만으로는 모른다)."""
    technique_id = str(technique_id or "").upper().strip()
    name = attack_technique_name(technique_id)
    if name and "." in technique_id:
        parent = attack_technique_name(technique_id.split(".")[0])
        return "{}: {}".format(parent, name) if parent else name
    return name


def validate_attack_techniques(candidates):
    """LLM이 제시한 ATT&CK 기법 ID 후보를 공식 카탈로그로 검증해 환각을 차단.

    카탈로그(assets/intel/attack_techniques.json)가 없으면 전부 폐기한다 —
    검증 불가능한 LLM 출력을 통과시키는 것보다 놓치는 쪽이 안전하다.
    """
    catalog = (_load_intel("attack_techniques") or {}).get("techniques") or {}
    if not catalog or not isinstance(candidates, list):
        return []
    validated = []
    seen = set()
    for candidate in candidates:
        match = ATTACK_TECHNIQUE_RE.search(str(candidate).upper().strip())
        technique = match.group(0) if match else ""
        if technique and technique in catalog and technique not in seen:
            seen.add(technique)
            validated.append(technique)
    return validated

def _benign_ioc_sets():
    """warninglists 기반 벤인 인프라 조회 구조 (ips set / CIDR 네트워크 / domains set)"""
    if "_benign_parsed" in _intel_cache:
        return _intel_cache["_benign_parsed"]
    data = _load_intel("benign_iocs")
    parsed = None
    if data:
        networks = []
        for cidr in data.get("cidrs") or []:
            try:
                networks.append(ipaddress.ip_network(cidr))
            except ValueError:
                continue
        parsed = {
            "ips": set(data.get("ips") or []),
            "networks": networks,
            "domains": set(data.get("domains") or []),
        }
    _intel_cache["_benign_parsed"] = parsed
    return parsed

def _is_benign_domain(domain, benign):
    domain = domain.lower().strip(".")
    return domain in benign["domains"] or any(
        domain.endswith("." + suffix) for suffix in benign["domains"]
    )

def is_benign_ioc(ioc_type, value):
    """공용 DNS·CDN·대형 벤더 도메인 등 차단 지표로 무의미한 값인지 판별 (MISP warninglists)"""
    benign = _benign_ioc_sets()
    if not benign:
        return False
    if ioc_type == "ipv4":
        if value in benign["ips"]:
            return True
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(address in network for network in benign["networks"])
    if ioc_type == "domain":
        return _is_benign_domain(value, benign)
    if ioc_type == "url":
        host = urllib.parse.urlparse(value).hostname or ""
        return bool(host) and _is_benign_domain(host, benign)
    return False

CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
# MITRE ATT&CK Enterprise 기법 ID (T1566, T1566.001 등). LLM 환각을 피하기 위해 정규식으로만 추출.
# re.ASCII: 한글 조사("T1059를")가 \b에 걸리지 않는 문제 방지
ATTACK_TECHNIQUE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b", re.ASCII)

def extract_attack_techniques(*texts):
    """텍스트에 명시된 MITRE ATT&CK 기법 ID를 추출해 중복 제거한 목록 반환"""
    found = []
    seen = set()
    for text in texts:
        if not text:
            continue
        for match in ATTACK_TECHNIQUE_RE.findall(str(text)):
            if match not in seen:
                seen.add(match)
                found.append(match)
    return found

def extract_cves(*texts):
    """텍스트(기사 제목·요약·본문 등)에서 CVE 번호를 추출해 정규화·중복 제거한 목록 반환"""
    found = []
    seen = set()
    for text in texts:
        if not text:
            continue
        for match in CVE_ID_RE.findall(str(text)):
            cve = match.upper()
            if cve not in seen:
                seen.add(cve)
                found.append(cve)
    return found

# ===== IOC 추출 (기사·블로그 본문에서 파일 해시 / 공인 IP / 디팽된 도메인·URL) =====
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
# re.ASCII: 한글 조사("...net을")가 \w·\b에 걸려 도메인에 붙어 나오는 것을 방지
DEFANGED_DOMAIN_RE = re.compile(
    r"\b[A-Za-z0-9][A-Za-z0-9-]*(?:(?:\.|\[\.\])[A-Za-z0-9-]+)*\[\.\][A-Za-z]{2,}\b",
    re.ASCII,
)
# 국문 보고서는 URL을 “…”·″…″로 감싸고 조사를 바로 붙인다("…/win.exe”를"). 따옴표와 한글에서
# 끊지 않으면 "…/win.exe”를"이 그대로 지표가 되어 차단 목록에 엉뚱한 값이 오른다(실측 2026-12-17,
# 안랩 ASEC NemesIIS 보고서).
HXXP_URL_RE = re.compile(r"\bhxxps?://[^\s\"'<>“”‘’″′\u3131-\u318e\uac00-\ud7a3]+", re.IGNORECASE)

# 16진수 덩어리가 해시가 아니라 도메인의 한 조각인 경우가 있다.
#
# 실측(2026-09-18, Anthropic 위협 보고서 기사): 1차 자료에 적힌
# soraki-proxy[.]20245aad98d27b1b1a2f0f103e1d7ee0[.]workers[.]dev에서 가운데 조각이
# MD5로 잡혔다. 그 값으로 VT를 조회해 "미등록 해시"라는 결론이 났고, 조치 항목의
# 차단 대상 "파일 해시 3건"에도 그대로 올라갔다. 실재하지 않는 해시를 차단 목록에
# 넣는 것은 목록을 못 믿게 만든다.
#
# 다만 해시 뒤에 확장자가 붙는 표기(be99….exe, ….tar.gz)는 해시가 맞다 — 파일명으로
# 쓴 것뿐이다. 그래서 마지막 조각이 확장자면 그대로 둔다.
HASH_TAIL_RE = re.compile(r"(?:\.[A-Za-z0-9-]+)+", re.ASCII)
HASH_LEAD_RE = re.compile(r"[A-Za-z0-9-]\.$", re.ASCII)
# A YARA hex string may contain runs of 32, 40 or 64 hex characters between
# wildcards. Strip just the byte pattern so hash metadata and IOC tables survive.
YARA_HEX_STRING_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\s*=\s*"
                                r"\{[\da-f\s?~\[\]()|\-]+\}", re.I | re.ASCII)
FILE_EXTENSIONS = {
    "7z", "apk", "bat", "bin", "cab", "cmd", "dat", "dll", "dmg", "doc", "docx",
    "exe", "gz", "hta", "img", "iso", "jar", "js", "lnk", "log", "msi", "pdf",
    "ps1", "rar", "scr", "sys", "tar", "tmp", "txt", "vbs", "xls", "xlsx", "zip",
}


# 호스트명의 마지막 조각(TLD)으로는 쓰이지 않는 파일 확장자. FILE_EXTENSIONS와 달리
# zip·mov처럼 실제 TLD인 것은 넣지 않는다 — 진짜 .zip 도메인을 버리면 안 된다.
NON_TLD_FILE_EXTENSIONS = {
    "php", "asp", "aspx", "jsp", "cgi", "html", "htm", "js", "css", "json", "xml",
    "png", "jpg", "jpeg", "gif", "svg", "ico", "txt", "log", "exe", "dll", "msi",
    "ps1", "bat", "cmd", "vbs", "hta", "lnk", "scr", "sys", "jar", "apk", "dmg",
    "iso", "img", "doc", "docx", "xls", "xlsx", "pdf", "rar", "7z", "gz", "tar", "tmp",
    # ASP.NET 처리기(trace.axd 등). 경로의 파일명이 도메인으로 잡혀 RDAP 조회까지 갔다.
    "axd", "ashx", "asmx", "ascx",
}
HOSTNAME_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$", re.I)


# 서명이 붙은 임시 다운로드 주소 — 몇 분 뒤 만료되고, 서명·세션 토큰 자체가 남의
# 자격 증명 조각이다. 실측(2026-12-11): OTX 펄스 참고 링크로 들어온 S3 서명 주소
# (X-Amz-Credential·X-Amz-Security-Token 포함, 만료 1,134초)가 공개 화면에 그대로 실렸다.
SIGNED_URL_RE = re.compile(
    r"[?&](?:amp;)?(?:X-Amz-(?:Signature|Credential|Security-Token)|X-Goog-(?:Signature|Credential)|"
    r"Signature|sig|Key-Pair-Id|AWSAccessKeyId)=", re.I)


def is_signed_url(url):
    return bool(SIGNED_URL_RE.search(str(url or "")))


def host_from_indicator(value):
    """IOC 값에서 호스트(도메인·IP)를 꺼낸다. 호스트가 없으면(경로·파일명) "".

    실측(2026-09-26, ClickFix·Psychedelic Stealer 건): 모델이 URL 칸에 경로만 적었다
    ("admin777111777.php", "/api/v1/agent/"). 그걸 호스트로 받아 유포지 조사 칸 3개를
    다 채우는 바람에, 정작 악성 도메인 uasputnik.com은 조사되지 않았다. 파일명
    ("tracker.js")도 디팽 표기라 도메인으로 잡혔다.
    """
    text = str(value or "").strip().replace("[.]", ".").replace("[:]", ":")
    text = re.sub(r"^hxxp", "http", text, flags=re.I)
    if not text or text.startswith(("/", "\\")):
        return ""
    if "://" in text:
        try:
            host = urllib.parse.urlsplit(text).hostname or ""
        except ValueError:
            return ""
    else:
        host = re.split(r"[/?#]", text, maxsplit=1)[0].split("@")[-1]
        if host.count(":") == 1:
            host = host.split(":")[0]
    host = host.strip(".").lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not HOSTNAME_RE.match(host) or host.rsplit(".", 1)[-1] in NON_TLD_FILE_EXTENSIONS:
        return ""
    return host


def _is_hostname_label(text, start, end):
    """이 자리의 16진수가 도메인 이름의 한 조각인가.

    앞에 다른 조각이 붙어 있고 뒤로도 이어지면(a.HEX.b) 호스트명이다. 앞이 비어 있어도
    뒤로 두 조각 이상 이어지면(HEX.workers.dev) 마찬가지다. 뒤가 한 조각뿐이면
    파일명으로 본다 — 확장자를 붙여 쓴 해시가 훨씬 흔하다.
    """
    tail = HASH_TAIL_RE.match(text, end)
    labels = [piece for piece in (tail.group(0).split(".") if tail else []) if piece]
    if labels and labels[-1].lower() in FILE_EXTENSIONS:
        return False
    if labels and HASH_LEAD_RE.search(text[max(0, start - 64):start]):
        return True
    return len(labels) >= 2

_PRIVATE_IP_PREFIXES = ("0.", "10.", "127.", "169.254.", "192.168.", "224.", "255.")

def _is_public_ip(ip):
    if ip.startswith(_PRIVATE_IP_PREFIXES) or ip.endswith(".0"):
        return False
    octets = ip.split(".")
    if octets[0] == "172" and 16 <= int(octets[1]) <= 31:
        return False
    return True

def extract_iocs(*texts, limit=50):
    """텍스트에서 IOC를 추출해 [{"type": "sha256|sha1|md5|ipv4|domain|url", "value": ...}]로 반환.

    MISP/STIX 관행대로 타입을 함께 저장해 리포트에서 타입별 분류·차단 목록 변환이 가능하다.
    일반 도메인·URL은 뉴스 본문 오탐이 많아 제외하고, 작성자가 의도적으로
    디팽(defang)한 것(example[.]com, hxxp://)만 IOC로 간주한다.
    공용 DNS·CDN 등 벤인 인프라(MISP warninglists)는 걸러낸다.
    """
    found = []
    seen = set()

    def add(ioc_type, value):
        value = value.strip().strip(".,;:)]}")
        key = value.lower()
        if not value or key in seen:
            return
        seen.add(key)
        if is_benign_ioc(ioc_type, value):
            return
        found.append({"type": ioc_type, "value": value})

    for text in texts:
        if not text:
            continue
        text = str(text)

        for match in HXXP_URL_RE.findall(text):
            add("url", re.sub(r"^hxxp", "http", match.replace("[.]", "."), flags=re.IGNORECASE))
        # URL로 이미 수집된 구간은 제외하고 디팽된 도메인만 스캔 (중복 방지)
        for match in DEFANGED_DOMAIN_RE.findall(HXXP_URL_RE.sub(" ", text)):
            # "tracker[.]js"처럼 디팽한 파일명은 도메인이 아니다.
            if host_from_indicator(match):
                add("domain", match.replace("[.]", "."))

        refanged = text.replace("[.]", ".")
        hash_text = YARA_HEX_STRING_RE.sub(" ", refanged)
        for pattern, ioc_type in ((SHA256_RE, "sha256"), (SHA1_RE, "sha1"), (MD5_RE, "md5")):
            for match in pattern.finditer(hash_text):
                if _is_hostname_label(hash_text, match.start(), match.end()):
                    continue
                add(ioc_type, match.group(0).lower())
        for match in IPV4_RE.findall(refanged):
            if _is_public_ip(match):
                add("ipv4", match)

    return found[:limit]

# ===== PIR (우선 정보 요구사항 — assets/pir.json) =====
PIR_FILE = ASSETS_DIR / "pir.json"

def load_pirs():
    """PIR 정의를 {"PIR-1": {"question", "weight"}}로 반환. 파일이 없으면 빈 dict."""
    if "_pirs" not in _intel_cache:
        pirs = {}
        try:
            with PIR_FILE.open("r", encoding="utf-8") as file:
                data = json.load(file)
            for entry in data.get("pirs") or []:
                pid = clean_text(entry.get("id")).upper()
                question = clean_text(entry.get("question"))
                if pid and question:
                    pirs[pid] = {
                        "question": question,
                        "weight": str(entry.get("weight") or "medium").lower(),
                    }
        except (OSError, json.JSONDecodeError, AttributeError):
            pass
        _intel_cache["_pirs"] = pirs
    return _intel_cache["_pirs"]

def validate_pirs(candidates):
    """LLM이 판정한 PIR ID 후보를 정의 목록으로 검증·정규화"""
    pir_defs = load_pirs()
    validated = []
    if not isinstance(candidates, list):
        return validated
    for candidate in candidates:
        pid = clean_text(candidate).upper().replace(" ", "")
        if pid in pir_defs and pid not in validated:
            validated.append(pid)
    return validated

# ===== LLM 호출 공용 계층 (LLM_PROVIDER: nvidia = NVIDIA NIM API, ollama = 로컬) =====
THINK_TAG_RE = re.compile(r"<think>.*?</think>", re.DOTALL)

NVIDIA_RETRY_DELAY_SECONDS = 5
NVIDIA_RATE_LIMIT_DELAY_SECONDS = 15
# 고정 간격으로 재시도하면 몇 초짜리 장애 구간 안에서 시도를 다 소진한다
# (실측: 주간 총평이 5초 간격 3회 모두 HTTP 404로 실패 → 그 주 리포트에 AI 해석 없음).
# 시도할수록 간격을 2배로 늘려 장애 구간을 넘긴다.
NVIDIA_RETRY_BACKOFF_MAX_SECONDS = 120
# 실패 응답의 본문에 실제 사유가 들어 있는데 그동안 상태 코드만 남겨 원인을 알 수 없었다.
NVIDIA_ERROR_BODY_LOG_CHARS = 300


def _nvidia_retry_delay(base_seconds, attempt):
    return min(base_seconds * (2 ** (attempt - 1)), NVIDIA_RETRY_BACKOFF_MAX_SECONDS)

# LLM 응답 본문에 U+FFFD(치환 문자)가 섞여 오는 일이 있다 — 프로바이더가 멀티바이트
# 글자를 토큰 경계에서 쪼갠 뒤 조각별로 디코딩하면 한글 한 음절이 "??"(U+FFFD 2개)로
# 바뀐다. 2026-08-13~14 수집분에서 기사 요약의 약 80%가 이렇게 깨진 채 저장됐다
# ("윈도우"의 "윈"이 U+FFFD 2개로, "랜섬웨어"의 "랜섬웨"가 6개로). 파이프라인 안에는
# 문자를 깨뜨릴 지점이 없고(events.jsonl 쓰기는 strict UTF-8이라 깨진 바이트가 있으면
# 예외가 난다) 응답이 이미 깨진 채 도착하는 것이라, 생성 단계에서 걸러내야 한다.
REPLACEMENT_CHAR = "\ufffd"
# 깨진 응답을 받았을 때 같은 프로바이더로 다시 받아볼 횟수. 서빙 계층에서 생기는
# 산발적 손상이라 같은 프롬프트로 다시 부르면 대개 멀쩡하게 온다.
BROKEN_RESPONSE_ATTEMPTS = 2

def has_broken_chars(text):
    """LLM 응답이 깨진 문자를 포함하는지. 정상 텍스트에 U+FFFD가 들어갈 일은 없다."""
    return REPLACEMENT_CHAR in (text or "")

NVIDIA_DEFAULT_MAX_TOKENS = 8192


# 제한 시간을 거의 다 쓰고 끊긴 호출은 같은 요청으로 다시 보내도 같은 자리에서 끊긴다.
# 실측(2026-11-19, 실행 기록이 남은 심층분석 13건): 이렇게 끊긴 뒤의 재시도 8회가 모두
# 실패했고, 끊길 때까지 기다린 시간만 97분(건당 약 7분)이었다. 빨리 실패한 호출(연결
# 거부·5xx·429)은 그대로 재시도한다 — 그쪽은 재시도에서 성공한 기록이 있다.
SLOW_FAILURE_RATIO = 0.8


def _slow_failure(error, elapsed, timeout):
    return (isinstance(error, (requests.exceptions.Timeout, requests.exceptions.ConnectionError))
            and isinstance(timeout, (int, float)) and elapsed >= timeout * SLOW_FAILURE_RATIO)


def _generate_nvidia(prompt, timeout, max_attempts=2, json_format=False, max_tokens=None,
                     retry_slow_failures=True):
    """예전엔 429(rate limit)만 한 번 재시도하고 그 외(타임아웃·일시적 5xx·연결
    오류)는 즉시 실패 처리했다 — ai_narrative()처럼 큰 digest를 8192 토큰까지
    생성하는 호출은 이런 일시적 문제가 드물지 않은데, 한 번 실패하면 바로
    "(AI 해석을 생성하지 못해 통계 요약만 제공합니다.)"로 떨어졌다.

    max_attempts 기본값(2)은 예전보다 한 번만 더 시도하는 수준으로 보수적으로
    잡았다 — 수백 건을 순회하는 기사별 enrichment(enrich_article 등)에서 NVIDIA가
    통째로 안 되는 날이면 매 건마다 재시도가 쌓여 전체 실행시간이 크게 늘어날 수
    있어서다. 실패해도 바로 로컬 Ollama로 폴백되니(llm_generate) 기사별 호출은
    이 기본값으로 충분하고, 실패 시 대체 수단이 없는 총평 같은 단발성 고가치
    호출만 max_attempts를 더 크게 넘겨서 쓴다."""
    payload = {
        "model": NVIDIA_MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.2,
        "max_tokens": max_tokens or NVIDIA_DEFAULT_MAX_TOKENS,
        "stream": False,
    }
    # JSON을 받기로 한 호출에는 형식을 API 차원에서 못박는다. 지금까지는 프롬프트에
    # "JSON만 출력하라"고 적고 중괄호를 잘라내는 것이 전부였다 — json_format 인자는
    # 있었지만 Ollama 경로에만 전달돼서, NVIDIA를 쓰는 지금은 한 번도 켜진 적이 없다.
    # 모델이 지원하지 않으면 400이 오므로, 그때는 이 항목만 빼고 한 번 더 부른다.
    if json_format:
        payload["response_format"] = {"type": "json_object"}
    headers = {"Authorization": "Bearer {}".format(NVIDIA_API_KEY)}

    last_error = None
    for attempt in range(1, max_attempts + 1):
        started = time.monotonic()
        try:
            response = analysis_trace.llm_request(requests.post, NVIDIA_API_URL, headers=headers,
                                                  payload=payload, timeout=timeout, provider="nvidia")
        except requests.exceptions.RequestException as error:
            last_error = error
            if not retry_slow_failures and _slow_failure(error, time.monotonic() - started, timeout):
                print("[-] NVIDIA 호출이 제한 시간({}초) 끝까지 응답하지 않아 재시도하지 않습니다: {}".format(
                    timeout, type(error).__name__))
                break
            if attempt < max_attempts:
                delay = _nvidia_retry_delay(NVIDIA_RETRY_DELAY_SECONDS, attempt)
                print("[-] NVIDIA 호출 실패, 재시도 {}/{} ({}초 후): {}".format(
                    attempt, max_attempts, delay, error))
                time.sleep(delay)
            continue

        if response.status_code == 429:
            # 무료 티어 40 RPM 제한 — 다른 오류보다 더 오래 대기 후 재시도
            last_error = RuntimeError("HTTP 429")
            if attempt < max_attempts:
                delay = _nvidia_retry_delay(NVIDIA_RATE_LIMIT_DELAY_SECONDS, attempt)
                print("[-] NVIDIA 호출 제한(429), 재시도 {}/{} ({}초 후)".format(attempt, max_attempts, delay))
                time.sleep(delay)
            continue

        if (response.status_code == 400 and "response_format" in payload
                and "response_format" in (response.text or "")):
            # 이 모델은 JSON 모드를 안 받는다. 끄고 다시 — 프롬프트의 지시만으로 돌아간다.
            print("[-] 이 모델은 JSON 모드를 지원하지 않아 끄고 다시 부릅니다.")
            payload.pop("response_format", None)
            continue

        if response.status_code != 200:
            # 상태 코드만으로는 모델명 오류인지 일시 장애인지 구분이 안 된다 — 본문을 남긴다.
            body = (response.text or "").strip().replace("\n", " ")[:NVIDIA_ERROR_BODY_LOG_CHARS]
            last_error = RuntimeError("HTTP {}: {}".format(response.status_code, body))
            if attempt < max_attempts:
                delay = _nvidia_retry_delay(NVIDIA_RETRY_DELAY_SECONDS, attempt)
                print("[-] NVIDIA 호출 실패, 재시도 {}/{} ({}초 후): {}".format(
                    attempt, max_attempts, delay, last_error))
                time.sleep(delay)
            continue

        choices = (response.json() or {}).get("choices") or []
        if not choices:
            last_error = RuntimeError("빈 choices 응답")
            if attempt < max_attempts:
                delay = _nvidia_retry_delay(NVIDIA_RETRY_DELAY_SECONDS, attempt)
                print("[-] NVIDIA 빈 응답, 재시도 {}/{} ({}초 후)".format(attempt, max_attempts, delay))
                time.sleep(delay)
            continue

        # 추론 모델은 생각에 쓴 토큰도 max_tokens에서 깎는다. 상한에 닿으면 본문이
        # 중간에서 잘린 채로 200이 오는데, 예전에는 그걸 알릴 곳이 없어 JSON 파싱
        # 실패가 "원인 불명"으로만 남았다(실측 2026-09-26: 종합 판단이 추론 15.7k자 +
        # 본문 7.2k자에서 8192 토큰에 잘려, 로그에 실패 흔적 없이 판단이 비었다).
        if choices[0].get("finish_reason") == "length":
            print("[-] NVIDIA 응답이 max_tokens({})에서 잘렸습니다 — 본문이 불완전할 수 있습니다."
                  .format(payload["max_tokens"]))
        return (choices[0].get("message") or {}).get("content") or ""

    raise last_error or RuntimeError("NVIDIA 호출 실패")

def _generate_ollama(prompt, timeout, json_format):
    payload = {"model": OLLAMA_MODEL, "prompt": prompt, "stream": False}
    if json_format:
        payload["format"] = "json"
    response = analysis_trace.llm_request(requests.post, OLLAMA_URL, payload=payload,
                                          timeout=timeout, provider="ollama")
    if response.status_code != 200:
        raise RuntimeError("HTTP {}".format(response.status_code))
    return (response.json() or {}).get("response", "")

@analysis_trace.step("LLM 결과 생성", kind="llm", inputs=("prompt", "json_format", "max_tokens"), empty="failed")
def llm_generate(prompt, timeout=120, json_format=False, nvidia_max_attempts=2, max_tokens=None,
                 retry_slow_failures=True):
    """설정된 프로바이더로 LLM 텍스트를 생성한다. <think> 태그 제거 후 반환, 실패 시 None.

    LLM_PROVIDER=nvidia 이면 NVIDIA NIM을 먼저 시도하고 실패 시 로컬 Ollama로 폴백한다.
    nvidia_max_attempts는 실패 시 대체 수단이 없는 단발성 고가치 호출(예: 일간/주간
    AI 총평)에서만 기본값(2)보다 크게 넘겨라 — 기사별 enrichment처럼 대량 호출되는
    곳에서 크게 잡으면 NVIDIA 장애 시 전체 실행시간이 크게 늘어난다.

    응답에 깨진 문자(U+FFFD)가 섞여 있으면 실패로 보고 같은 프로바이더로 다시 받아본
    뒤(BROKEN_RESPONSE_ATTEMPTS) 그래도 깨져 있으면 다음 프로바이더로 넘어간다. 모든
    시도가 깨진 경우에만 마지막 수단으로 깨진 텍스트를 그대로 돌려준다 — 요약이 통째로
    비면 카테고리까지 "기타"로 떨어져서, 한 음절 깨진 요약보다 손해가 크기 때문이다.

    retry_slow_failures=False는 실패해도 대체 경로가 있는 호출용이다(심층분석의 판단·
    조회 계획·패턴·종합·검토). 제한 시간을 다 쓰고 끊긴 호출을 다시 보내지 않는다.
    """
    providers = LLM_PROVIDERS or (["nvidia", "ollama"] if LLM_PROVIDER == "nvidia" else ["ollama"])
    broken_text = None
    for provider in providers:
        for attempt in range(1, BROKEN_RESPONSE_ATTEMPTS + 1):
            try:
                if provider == "nvidia":
                    if not NVIDIA_API_KEY:
                        raise RuntimeError("NVIDIA_API_KEY 미설정")
                    text = _generate_nvidia(prompt, timeout,
                                           max_attempts=nvidia_max_attempts,
                                           json_format=json_format,
                                           max_tokens=max_tokens,
                                           retry_slow_failures=retry_slow_failures)
                else:
                    text = _generate_ollama(prompt, timeout, json_format)
                text = THINK_TAG_RE.sub("", text).strip()
                if not text:
                    raise RuntimeError("빈 응답")
                if not has_broken_chars(text):
                    return text
                # 처음 받은 것만 남긴다 — 뒤로 갈수록 폴백 프로바이더라 품질이 낮다.
                broken_text = broken_text or text
                print("[-] LLM 응답에 깨진 문자 포함 ({}, {}/{}회)".format(
                    provider, attempt, BROKEN_RESPONSE_ATTEMPTS))
            except Exception as error:
                # 호출 자체가 실패한 경우의 재시도는 _generate_nvidia 안에서 이미 했다.
                print("[-] LLM 생성 실패 ({}): {}".format(provider, error))
                break
    if broken_text:
        print("[-] 모든 시도의 응답에 깨진 문자가 남아 그대로 사용합니다.")
    return broken_text

# ===== LLM 기사 분석 (수집 시점 enrichment — 보안뉴스/ASEC 등 기사형 소스 공용) =====

ENRICH_PROMPT = """당신은 보안관제(SOC) 조직의 위협 인텔리전스 분석가이다.
아래 보안 기사를 분석해 JSON 하나만 출력하라. JSON 외 다른 텍스트를 출력하지 마라.

형식:
{{"summary": "핵심 내용 3문장 이내 요약(한국어)",
  "severity": "critical|high|medium|low|info 중 하나",
  "category": "취약점|악성코드|침해사고|개인정보유출|공격캠페인|공급망공격|피싱사기|정책규제|기술동향|제품행사|기타 중 하나",
  "category_reason": "이 카테고리를 고른 근거 한 문장(한국어) — 아래 기준 중 어느 것에 해당하는지 명시",
  "affected_products": ["영향받는 제품·서비스명. 영문 공식 명칭으로 정규화 (예: Fortinet FortiGate, Apache Tomcat)"],
  "affected_versions": ["영향받는 버전·버전 범위. 기사에 명시된 것만 (예: 7.2.0~7.2.4, 3.x 전체). 없으면 빈 배열"],
  "product_scope": "기사가 다루는 핵심 영향 대상의 유형: endpoint_app(사용자 PC·업무 단말에 설치해 쓰는 프로그램. 메신저·브라우저와 확장 프로그램·문서/PDF 프로그램·원격제어·압축 등 유틸리티·백신/인증서 같은 보안 프로그램·개발 도구·게임/미디어 프로그램, 또는 그 설치 파일·업데이트 경로)|os(운영체제 자체)|server(서버·웹 애플리케이션·기업 업무 시스템)|network(네트워크·보안 장비)|cloud(클라우드·SaaS 서비스)|mobile(모바일 전용 앱·기기)|none(특정 제품이 핵심이 아님) 중 하나",
  "threat_actor": "언급된 공격 그룹명(영문 공식 명칭, 예: Lazarus). 없으면 빈 문자열",
  "malware_family": "언급된 악성코드·랜섬웨어 패밀리명(영문). 없으면 빈 문자열",
  "attack_techniques": ["기사에 서술된 공격 기법의 MITRE ATT&CK Enterprise 기법 ID (예: T1566, T1059.001). 기사 내용상 명확한 것만, 최대 5개. 불확실하면 빈 배열"],
  "exploitation": "기사가 보도 시점 기준으로 전하는 악용 상태: active(현재 실제 악용·공격 진행 중을 보도)|poc(공격 코드·PoC 공개까지만 보도)|none(그 외. 과거 사건 회고, 일반 동향, 연구 결과 소개는 none)",
  "fix_available": "패치·수정본 상태: yes(패치 배포됨을 보도)|no(패치가 아직 없음이 명시됨)|unknown(언급 없음) 중 하나",
  "patch_info": "패치 버전·완화책 한 줄 (예: 7.2.5로 업데이트, 워크어라운드로 SSL-VPN 비활성화). 없으면 빈 문자열",
  "novelty": "정보의 새로움: new(새 위협·기법·캠페인의 최초 보도)|update(알려진 위협의 새 전개·변형)|known(기존에 알려진 내용의 정리·재보도) 중 하나",
{pir_field}
  "relevance": "국내 IT·게임 기업 보안팀 관점의 중요도: high|medium|low 중 하나",
  "content_depth": "기사 유형: analysis(자체 조사·기술 분석을 담은 심층 분석)|report(보고서·통계·조사 결과 전달)|news(사건·발표 단신)|opinion(칼럼·의견) 중 하나",
  "analyst_review": {{"technical_detail": "이 기사가 제공하는 구체적 기술 정보(공격 경로, 사용된 기법, 설정값, IOC 등)를 서술. 사실 전달뿐이면 '기술적 디테일 없음'이라고 명시",
    "technical_substance": "위 서술에 근거해 0~3점: 0=사실 전달만(기술 디테일 없음) / 1=기술 용어는 있으나 피상적 / 2=구체적 공격경로·기법 명시 / 3=IOC·설정값·재현절차 등 검증 가능한 상세 분석",
    "actionable_guidance": "보안담당자가 이 기사만 보고 실제로 취할 수 있는 조치를 서술. 막연하면 '막연함'이라고 명시",
    "actionability": "위 서술에 근거해 0~3점: 0=조치사항 없음/막연 / 1=일반적 권고(버전 등 명시 없음) / 2=구체적 조치(특정 버전·설정·차단할 IOC 명시) / 3=즉시 실행 가능한 상세 가이드(탐지룰·정확한 패치경로 등)",
    "credibility_note": "출처의 신뢰성 근거(1차 소스 인용, 벤더·당국 확인, 복수 소스 교차확인 여부 등)를 서술",
    "credibility": "위 서술에 근거해 0~2점: 0=출처 불명/익명 / 1=단일 소스의 자체 주장(교차확인 없음) / 2=공식 확인 또는 복수 소스 교차확인"}},
  "confidence": "위 분석에 대한 확신도: high|medium|low 중 하나 (기사 정보가 모호하면 low)",
  "recommended_actions": ["보안담당자 권고 조치(최대 3개)"]}}

카테고리 기준:
- 개인정보유출: 개인정보·고객정보 유출이 핵심인 사고 (시스템 침해가 있어도 유출이 본질이면 이쪽)
- 침해사고: 유출 외의 기업·기관 시스템 침해·해킹 피해
- 공급망공격: 오픈소스 패키지·벤더·업데이트 경로를 통한 공격
- 공격캠페인: 조직을 노리는 표적형 캠페인·APT 활동
- 피싱사기: 일반 소비자 대상 스미싱·보이스피싱·사기 (조직 표적 피싱은 공격캠페인)
- 기술동향: 신기술 담론·연구·통계·보고서·칼럼·컨퍼런스 논의 (양자보안, AI 보안 등)
- 제품행사: 기업의 제품·서비스 출시와 홍보, 제휴·MOU·공동사업 발표, 전시회·수상·인터뷰 기사
- 정책규제: 정부·규제기관·국제기구가 제정·시행·권고하는 법·제도·가이드라인 (주체가 당국일 때만. 기업이 규제 대응 사업·제휴·서비스를 발표하는 기사는 제품행사)

헷갈리기 쉬운 경계 사례 예시:
- "통신사가 유럽 공급망 규제 대응을 위해 데이터 플랫폼 기업과 협력" → 제품행사 (규제가 배경일 뿐 기사의 본질은 기업의 제휴·사업 발표, 제목에 "공급망"이 있어도 공급망공격이 아님)
- "각국 사이버 기관이 AI용 SBOM 가이드라인 공동 발표" → 정책규제 (당국이 권고하는 가이드라인)
- "쇼핑몰 해킹으로 회원 10만 명 개인정보 유출" → 개인정보유출 (시스템 침해가 있었지만 기사의 본질은 유출된 개인정보 그 자체)
- "쇼핑몰 서버 침해, 관리자 권한 탈취 확인(유출 언급 없음)" → 침해사고 (침해는 있으나 유출이 핵심이 아님)
- "APT 그룹이 npm 패키지에 악성코드 심어 유포" → 공급망공격 (공격 경로가 오픈소스 패키지)
- "APT 그룹이 특정 방산업체를 스피어피싱으로 표적 공격" → 공격캠페인 (조직을 노린 표적형 캠페인이 본질, 수단이 피싱이어도)
- "문자로 택배 미수령 사칭해 개인정보 요구" → 피싱사기 (불특정 소비자 대상 스미싱)
주의: 기사에 없는 사실을 만들어내지 마라. 해당 정보가 없으면 빈 배열/빈 문자열 또는 "info"를 사용하라.
{pir_block}
제목: {title}

본문:
{body}
"""

ENRICH_SEVERITIES = ("critical", "high", "medium", "low", "info")
ENRICH_CATEGORIES = (
    "취약점", "악성코드", "침해사고", "개인정보유출", "공격캠페인", "공급망공격",
    "피싱사기", "정책규제", "기술동향", "제품행사", "기타",
)
ENRICH_RELEVANCES = ("high", "medium", "low")
ENRICH_DEPTHS = ("analysis", "report", "news", "opinion")
ENRICH_NOVELTIES = ("new", "update", "known")
# 최신 기사 탭의 'PC·업무용 프로그램 보안' 구역이 endpoint_app을 고른다. 제품 이름 목록으로는
# 목록 밖 프로그램(FL Studio, OpenCode 등)을 놓쳐 기사 분석 단계에서 유형을 함께 받는다.
ENRICH_PRODUCT_SCOPES = ("endpoint_app", "os", "server", "network", "cloud", "mobile", "none")
ENRICH_BODY_MAX_CHARS = 4000

def _clean_str_list(value, limit):
    if not isinstance(value, list):
        return []
    return [clean_text(item) for item in value if clean_text(item)][:limit]

def _build_enrich_prompt(title, body):
    """PIR 정의(있으면)를 프롬프트에 주입해 완성한다"""
    pirs = load_pirs()
    if pirs:
        pir_field = '  "pirs": ["기사가 명확히 답하는 PIR ID 목록 (아래 정의 참조, 예: PIR-1). 해당 없으면 빈 배열"],'
        pir_block = "\n조직의 우선 정보 요구사항(PIR) — 기사가 아래 질문에 답하는 경우에만 해당 ID를 부여하라:\n{}\n".format(
            "\n".join("{}: {}".format(pid, pir["question"]) for pid, pir in pirs.items())
        )
    else:
        pir_field = ""
        pir_block = ""
    return ENRICH_PROMPT.format(
        title=title, body=body[:ENRICH_BODY_MAX_CHARS],
        pir_field=pir_field, pir_block=pir_block,
    )

def _clamp_rubric_score(value, max_value):
    try:
        score = int(value)
    except (TypeError, ValueError):
        return None
    return score if 0 <= score <= max_value else None

def _parse_analyst_review(raw):
    """사람 분석가의 검토 과정을 흉내낸 rubric(기술적 실체·실행가능성·신뢰성) 파싱.

    각 점수는 근거 서술(reasoning)에서 도출되게 강제해 LLM이 근거 없이 바로
    라벨부터 뱉는 것을 막는다. 세 점수 중 하나라도 유효하면 반환하고, 근거
    텍스트는 사람이 나중에 라벨링할 때 "왜 이 점수인지" 확인할 수 있게 남긴다.
    """
    if not isinstance(raw, dict):
        return None
    technical_substance = _clamp_rubric_score(raw.get("technical_substance"), 3)
    actionability = _clamp_rubric_score(raw.get("actionability"), 3)
    credibility = _clamp_rubric_score(raw.get("credibility"), 2)
    if technical_substance is None and actionability is None and credibility is None:
        return None
    return {
        "technical_substance": technical_substance,
        "actionability": actionability,
        "credibility": credibility,
        "reasoning": {
            "technical_detail": clean_text(raw.get("technical_detail"))[:300] or None,
            "actionable_guidance": clean_text(raw.get("actionable_guidance"))[:300] or None,
            "credibility_note": clean_text(raw.get("credibility_note"))[:200] or None,
        },
    }

def ai_enrich_article(title, body):
    """기사 본문을 LLM으로 분석해 구조화된 enrichment를 반환. 실패 시 None.

    본문을 못 가져온 경우(스크래핑 실패·RSS에 요약 자체가 없는 소스 등)에도 제목만으로
    최소한의 분류는 시도한다 — 여기서 바로 포기하면 카테고리를 포함한 모든 필드가
    통째로 비어 리포트에서 "기타"와 구분이 안 되는 진짜 분류 실패가 돼버린다.
    """
    if not title and not body:
        return None

    text = llm_generate(_build_enrich_prompt(title, body), timeout=120, json_format=True)
    if not text:
        return None

    try:
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end <= start:
            return None
        data = json.loads(text[start:end + 1])

        severity = str(data.get("severity") or "").lower()
        category = clean_text(data.get("category"))
        relevance = str(data.get("relevance") or "").lower()
        confidence = str(data.get("confidence") or "").lower()
        exploitation = str(data.get("exploitation") or "").lower()
        content_depth = str(data.get("content_depth") or "").lower()
        novelty = str(data.get("novelty") or "").lower()
        product_scope = str(data.get("product_scope") or "").strip().lower()
        fix_raw = str(data.get("fix_available") or "").lower()
        return {
            "summary": clean_text(data.get("summary"))[:500] or None,
            "severity": severity if severity in ENRICH_SEVERITIES else None,
            "exploitation": exploitation if exploitation in ("active", "poc", "none") else None,
            "content_depth": content_depth if content_depth in ENRICH_DEPTHS else None,
            "novelty": novelty if novelty in ENRICH_NOVELTIES else None,
            "analyst_review": _parse_analyst_review(data.get("analyst_review")),
            "fix_available": True if fix_raw == "yes" else (False if fix_raw == "no" else None),
            "patch_info": clean_text(data.get("patch_info"))[:200] or None,
            "category": category if category in ENRICH_CATEGORIES else ("기타" if category else None),
            "category_reason": clean_text(data.get("category_reason"))[:200] or None,
            "affected_products": _clean_str_list(data.get("affected_products"), 10),
            "affected_versions": _clean_str_list(data.get("affected_versions"), 10),
            "product_scope": product_scope if product_scope in ENRICH_PRODUCT_SCOPES else None,
            "threat_actor": clean_text(data.get("threat_actor")) or None,
            "malware_family": clean_text(data.get("malware_family")) or None,
            "attack_techniques": validate_attack_techniques(data.get("attack_techniques")),
            "pirs": validate_pirs(data.get("pirs")),
            "relevance": relevance if relevance in ENRICH_RELEVANCES else None,
            "confidence": confidence if confidence in ENRICH_RELEVANCES else None,
            "recommended_actions": _clean_str_list(data.get("recommended_actions"), 3),
        }
    except Exception as error:
        print("[-] AI enrichment 실패: {}".format(error))
        return None

# AI 기사 분석이 실패한 기사는 바로 '미분류'로 적재하지 않고 다음 실행(5분 뒤)에서 다시 분석한다.
# 실패는 대부분 일시적이다(모델 응답 시간 초과, 중간에 잘린 JSON) — RSS 수집기는 이미 이렇게 하고 있고,
# 보안뉴스·KISA 수집기는 한 번 실패하면 그대로 미분류로 남았다(30일 미분류 93건 중 30건).
# 같은 기사가 계속 앞을 막지 않도록 횟수를 제한하고, 한도에 닿으면 분석 없이 적재한다.
ENRICH_MAX_ATTEMPTS = 3
ENRICH_ATTEMPTS_KEPT = 200


def defer_failed_enrichment(items, attempts, max_attempts=ENRICH_MAX_ATTEMPTS):
    """분석에 실패한 기사를 다음 실행으로 미룬다.

    items: "id"와 "enrichment"(실패면 빈 값)를 가진 기사 목록. attempts: 기사 id별 실패 횟수(상태 파일 값).
    반환: (이번에 처리할 기사, 미룬 기사, 갱신된 실패 횟수).
    """
    attempts = dict(attempts or {})
    ready, deferred = [], []
    for item in items:
        key = item["id"]
        if item.get("enrichment"):
            attempts.pop(key, None)
            ready.append(item)
            continue
        count = attempts.get(key, 0) + 1
        if count < max_attempts:
            attempts[key] = count
            deferred.append(item)
        else:
            attempts.pop(key, None)
            item["enrichment_failed_attempts"] = count
            ready.append(item)
    # 피드에서 사라져 다시 오지 않는 기사의 기록이 쌓이지 않게 최근 것만 남긴다.
    return ready, deferred, dict(list(attempts.items())[-ENRICH_ATTEMPTS_KEPT:])

def enrichment_response_bits(enrichment):
    """알림 메시지에 붙일 대응 판단 정보 조각(영향 버전, 패치 상태). 없으면 빈 리스트."""
    enrichment = enrichment or {}
    bits = []
    versions = enrichment.get("affected_versions") or []
    if versions:
        products = enrichment.get("affected_products") or []
        prefix = "{} ".format(products[0]) if products else ""
        bits.append("영향: {}{}".format(prefix, ", ".join(versions[:3])))
    patch = enrichment.get("patch_info") or ""
    fix = enrichment.get("fix_available")
    if patch or fix is True:
        bits.append("조치: {}".format(patch or "패치 배포됨"))
    elif fix is False:
        bits.append("조치: 패치 미출시 — 완화책 검토 필요")
    return bits

# ===== 긴급도 분류 (CISA SSVC 간소화: 악용 상태 → 자산 매칭 → 기술 영향) =====
EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_POC_THRESHOLD = float(os.environ.get("EPSS_POC_THRESHOLD", "0.1"))
EPSS_ACTIVE_THRESHOLD = float(os.environ.get("EPSS_ACTIVE_THRESHOLD", "0.5"))

EXPLOIT_ACTIVE_KEYWORDS = [
    "actively exploited", "exploitation detected", "exploited in the wild",
    "in the wild", "known exploited", "제로데이 공격", "실제 악용", "악용 확인",
    "악용 사례", "악용되고", "실제 공격", "공격 확산", "유포 중",
]
EXPLOIT_POC_KEYWORDS = [
    "proof of concept", "proof-of-concept", "poc released", "poc 공개",
    "exploit code", "exploit available", "metasploit", "공격 코드 공개",
    "익스플로잇 공개",
]
TOTAL_IMPACT_KEYWORDS = [
    "remote code execution", "원격 코드 실행", "원격코드실행",
    "elevation of privilege", "privilege escalation", "권한 상승",
    "authentication bypass", "인증 우회", "unauthenticated",
]

def fetch_epss_scores(cve_ids, timeout=20):
    """FIRST.org EPSS API에서 CVE별 '30일 내 악용될 확률'(0~1)을 일괄 조회. 실패 시 빈 dict."""
    ids = sorted({cve for cve in (cve_ids or []) if cve})
    scores = {}
    for start in range(0, len(ids), 100):
        batch = ids[start:start + 100]
        url = "{}?cve={}".format(EPSS_API_URL, ",".join(urllib.parse.quote(cve) for cve in batch))
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "boannews-mail-triage/1.0"})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
            for row in data.get("data", []):
                try:
                    scores[row["cve"]] = float(row["epss"])
                except (KeyError, TypeError, ValueError):
                    continue
        except Exception as error:
            print("[-] EPSS 조회 실패({}건): {}".format(len(batch), error))
    return scores

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GITHUB_SEARCH_REPOS_URL = "https://api.github.com/search/repositories"

def check_github_poc(cve_id, timeout=15):
    """GitHub 저장소 검색으로 해당 CVE의 PoC/exploit 리포짓 공개 여부를 확인한다.

    MSRC 등 일부 소스만 갖고 있던 'PoC 공개' 신호를 소스 불문 모든 CVE로 확장한다.
    실패 시 None(호출부는 항상 폴백 가능해야 함). GITHUB_TOKEN 있으면 인증 사용(레이트리밋 완화),
    없어도 동작(비인증 검색 API 분당 10회 제한 — 카드 상위 몇 건에만 쓰는 용도라 충분).
    """
    if not cve_id:
        return None
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if GITHUB_TOKEN:
        headers["Authorization"] = "Bearer {}".format(GITHUB_TOKEN)
    # 따옴표로 구문 검색 강제 — 안 그러면 GitHub가 토큰 단위로 느슨하게 매칭해서
    # 존재하지 않는 CVE에도 무관한 저장소가 잡히는 오탐이 난다.
    params = {"q": '"{}"'.format(cve_id), "sort": "updated", "order": "desc", "per_page": 5}
    try:
        response = requests.get(GITHUB_SEARCH_REPOS_URL, headers=headers, params=params, timeout=timeout)
        if response.status_code != 200:
            raise RuntimeError("HTTP {}".format(response.status_code))
        items = (response.json() or {}).get("items") or []
        if not items:
            return {"count": 0, "latest_url": "", "latest_created_at": ""}
        latest = items[0]
        return {
            "count": len(items),
            "latest_url": latest.get("html_url") or "",
            "latest_created_at": (latest.get("created_at") or "")[:10],
        }
    except Exception as error:
        print("[-] GitHub PoC 검색 실패 ({}): {}".format(cve_id, error))
        return None

HN_ALGOLIA_SEARCH_URL = "https://hn.algolia.com/api/v1/search"
HN_BUZZ_CACHE_FILE = DATA_DIR / "hn_buzz_cache.json"
HN_BUZZ_CACHE_TTL_DAYS = 3  # 이 기간 내 재조회분은 캐시로 대체. 실패(False)는 캐싱하지 않고 다음 실행에서 재시도
HN_BUZZ_CACHE_RETENTION_DAYS = 14  # 이보다 오래된 항목은 캐시에서도 삭제 — 주간 리포트가 보는
                                    # 최대 집계 기간(7일)보다 오래된 기사는 다시 후보가 될 일이
                                    # 없어 캐시에 남겨둘 이유가 없다(sent_ids류 리스트 트리밍과
                                    # 달리 URL 키 딕셔너리라 개수가 아닌 나이 기준으로 정리)

def _hn_buzz_cache():
    """실행(run) 간 영속 캐시 — 프로세스 내에서는 1회만 로드해 재사용."""
    if "_hn_buzz_cache" not in _intel_cache:
        _intel_cache["_hn_buzz_cache"] = load_json_state(HN_BUZZ_CACHE_FILE)
    return _intel_cache["_hn_buzz_cache"]

def _prune_hn_buzz_cache(cache):
    cutoff = datetime.utcnow() - timedelta(days=HN_BUZZ_CACHE_RETENTION_DAYS)
    stale_urls = []
    for url, entry in cache.items():
        try:
            checked_at = datetime.fromisoformat(str(entry.get("checked_at")).replace("Z", "+00:00")).replace(tzinfo=None)
        except (TypeError, ValueError):
            stale_urls.append(url)
            continue
        if checked_at < cutoff:
            stale_urls.append(url)
    for url in stale_urls:
        del cache[url]

def check_hn_buzz(url, timeout=10):
    """Hacker News에서 해당 URL이 논의됐는지 조회 — 무료·무인증 공개 API.

    내부 휴리스틱만으로는 못 잡는 '지금 업계가 주목하는 것' 신호를 보완한다.
    반환값 3가지: dict(발견), None(정상 조회했지만 논의 없음), False(조회 자체가
    실패 — 호출부가 이 경우만 서킷브레이커로 구분해서 반복 실패를 피할 수 있게).

    curator(4시간마다)·일간·주간 리포트가 같은 이벤트를 반복해서 후보로 보는
    경우가 많아, 조회 결과를 파일에 캐싱해 HN_BUZZ_CACHE_TTL_DAYS 동안 재사용한다.
    """
    if not url:
        return None

    cache = _hn_buzz_cache()
    cached = cache.get(url)
    if cached:
        try:
            checked_at = datetime.fromisoformat(str(cached.get("checked_at")).replace("Z", "+00:00")).replace(tzinfo=None)
        except (TypeError, ValueError):
            checked_at = None
        if checked_at and datetime.utcnow() - checked_at < timedelta(days=HN_BUZZ_CACHE_TTL_DAYS):
            return cached.get("result")

    try:
        response = requests.get(
            HN_ALGOLIA_SEARCH_URL,
            params={"query": url, "restrictSearchableAttributes": "url", "tags": "story"},
            timeout=timeout,
        )
        if response.status_code != 200:
            raise RuntimeError("HTTP {}".format(response.status_code))
        hits = (response.json() or {}).get("hits") or []
        if not hits:
            result = None
        else:
            top = max(hits, key=lambda hit: hit.get("points") or 0)
            result = {
                "points": top.get("points") or 0,
                "num_comments": top.get("num_comments") or 0,
                "hn_url": "https://news.ycombinator.com/item?id={}".format(top.get("objectID")),
            }
    except Exception as error:
        print("[-] HN 화제성 조회 실패: {}".format(error))
        return False

    cache[url] = {"result": result, "checked_at": utc_now_iso()}
    _prune_hn_buzz_cache(cache)
    save_json_state(HN_BUZZ_CACHE_FILE, cache)
    return result

def classify_urgency(match_values, cvss_score=None, kev=False, exploited=False, poc_public=False, epss=None,
                     exclude_assets=None):
    """SSVC 간소화 트리로 P1/P2/P3 판정.

    P1: 실제 악용 중 + 자사 자산 매칭
    P2: 실제 악용 중 / (PoC 공개 또는 Critical 영향) + 자산 매칭
    P3: 그 외

    exclude_assets: 자산 매칭에서 무시할 용어 목록. 벤더 리서치 블로그가
    본문에 항상 자사명을 넣어(예: Unit 42 → "Palo Alto Networks") 생기는
    상시 오탐을 소스별로 걸러낼 때 사용한다.
    """
    if isinstance(match_values, (str, bytes)):
        match_values = [match_values]
    text = " ".join(clean_text(value).lower() for value in (match_values or []) if value is not None)
    reasons = []

    # 결정점 1: 악용 상태 (none / poc / active).
    # basis는 판정 근거 구분 — fact(KEV/MSRC/EPSS/공식 플래그)는 LLM 판정으로도
    # 뒤집히지 않고, keyword는 refine_triage_with_enrichment에서 LLM 판정이 대체한다.
    exploitation = "none"
    basis = "none"
    if kev:
        exploitation, basis = "active", "fact"
        reasons.append("실제 악용 확인(CISA KEV)")
    elif exploited:
        exploitation, basis = "active", "fact"
        reasons.append("실제 악용 확인(MSRC)")
    elif any(keyword in text for keyword in EXPLOIT_ACTIVE_KEYWORDS):
        exploitation, basis = "active", "keyword"
        reasons.append("악용 정황 키워드")
    elif epss is not None and epss >= EPSS_ACTIVE_THRESHOLD:
        exploitation, basis = "active", "fact"
        reasons.append("악용 확률 높음(EPSS {:.0%})".format(epss))
    elif poc_public:
        exploitation, basis = "poc", "fact"
        reasons.append("공격 코드 공개")
    elif epss is not None and epss >= EPSS_POC_THRESHOLD:
        exploitation, basis = "poc", "fact"
        reasons.append("악용 확률 주의(EPSS {:.0%})".format(epss))
    elif any(keyword in text for keyword in EXPLOIT_POC_KEYWORDS):
        exploitation, basis = "poc", "keyword"
        reasons.append("PoC 공개 키워드")

    # 결정점 2: 자사 자산 매칭 (+ 자산 중요도 — low 자산만 매칭이면 P1 대신 P2)
    matched_assets = match_inventory_terms(match_values or [])
    if exclude_assets:
        excluded = {clean_text(term).lower() for term in exclude_assets}
        matched_assets = [term for term in matched_assets if clean_text(term).lower() not in excluded]
    criticality_map = inventory_criticality_map() if matched_assets else {}
    asset_high_value = any(
        criticality_map.get(clean_text(term).lower(), "high") == "high" for term in matched_assets
    )
    if matched_assets:
        note = "" if asset_high_value else " — 중요도 low"
        reasons.append("자사 자산 매칭({}){}".format(", ".join(matched_assets), note))

    # 결정점 3: 기술 영향 (partial / total)
    impact = "partial"
    try:
        score_value = float(cvss_score) if cvss_score not in (None, "") else 0.0
    except (TypeError, ValueError):
        score_value = 0.0
    if score_value >= 9.0:
        impact = "total"
        reasons.append("CVSS {}".format(cvss_score))
    elif any(keyword in text for keyword in TOTAL_IMPACT_KEYWORDS):
        impact = "total"
        reasons.append("고위험 유형(RCE/권한상승 등)")

    return {
        "level": _urgency_level(exploitation, matched_assets, impact, asset_high_value),
        "exploitation": exploitation,
        "exploitation_basis": basis,
        "impact": impact,
        "matched_assets": matched_assets,
        "asset_high_value": asset_high_value,
        "epss": epss,
        "reasons": reasons,
    }

def refine_triage_with_enrichment(triage, enrichment):
    """LLM 악용 판정(enrichment.exploitation)을 반영해 갱신된 트리아지를 반환.

    사실 신호(KEV/MSRC/EPSS/공식 PoC 플래그) 판정은 유지한다. 키워드 판정은
    문맥을 모르므로(과거 사건 회고 기사도 매칭) LLM 판정이 있으면 상향·하향
    모두 LLM을 따르고, LLM 판정이 없으면(실패 등) 키워드 판정이 폴백으로 남는다.
    """
    triage = triage or {}
    llm = str((enrichment or {}).get("exploitation") or "").lower()
    if llm not in ("active", "poc", "none"):
        return triage
    if triage.get("exploitation_basis") == "fact" or llm == triage.get("exploitation"):
        return triage

    updated = dict(triage)
    reasons = [r for r in (triage.get("reasons") or []) if r not in ("악용 정황 키워드", "PoC 공개 키워드")]
    if llm != "none":
        reasons.insert(0, "악용 정황(LLM 판정: {})".format(llm))
    elif triage.get("exploitation") != "none":
        reasons.append("키워드 악용 신호를 LLM이 비진행형(회고·동향)으로 판정 — 하향")
    updated["exploitation"] = llm
    updated["exploitation_basis"] = "llm" if llm != "none" else "none"
    updated["reasons"] = reasons
    updated["level"] = _urgency_level(
        llm, triage.get("matched_assets"), triage.get("impact"),
        triage.get("asset_high_value", True),
    )
    return updated

def _urgency_level(exploitation, matched_assets, impact, asset_high_value=True):
    """SSVC 판정 매트릭스 — classify_urgency와 refine_triage_with_enrichment가 공유.

    asset_high_value: 매칭 자산 중 criticality high가 있는가. low 자산만
    매칭된 실악용 건은 P1 대신 P2 (알림은 되지만 긴급 채널 승격 없음).
    """
    if exploitation == "active" and matched_assets and asset_high_value:
        return "P1"
    if exploitation == "active":
        return "P2"
    if matched_assets and (exploitation == "poc" or impact == "total"):
        return "P2"
    return "P3"

# ===== 피드백 라벨 (알림 유용성 학습용 — feedback.py / slack_feedback_poller.py가 기록) =====
def event_ref(event_id):
    """이벤트 ID의 10자리 참조 해시. 슬랙 메시지·CLI에서 긴 ID 대신 사용한다."""
    return hashlib.sha1(str(event_id).encode("utf-8")).hexdigest()[:10]

CLICK_TRACK_BASE_URL = os.environ.get("CLICK_TRACK_BASE_URL", "").rstrip("/")

def tracking_url(event_id, url):
    """리포트/알림 링크를 클릭 추적 서버(Vercel) 경유 URL로 변환.

    CLICK_TRACK_BASE_URL이 설정 안 돼 있으면(기본값) 원본 URL을 그대로 반환 —
    추적 인프라 없이도 항상 정상 동작한다. click_feedback_puller.py가 나중에
    이 ref로 클릭 로그를 이벤트에 역매핑해 useful 라벨을 자동 기록한다.
    """
    if not CLICK_TRACK_BASE_URL or not url:
        return url
    ref = event_ref(event_id) if event_id else ""
    return "{}/api/click?ref={}&url={}".format(
        CLICK_TRACK_BASE_URL.rstrip("/"), ref, urllib.parse.quote(url, safe=""),
    )

def load_feedback(feedback_file=None):
    """피드백 라벨을 {event_id: 최신 레코드}로 반환 (같은 이벤트는 마지막 라벨 우선)"""
    path = Path(feedback_file) if feedback_file else FEEDBACK_FILE
    labels = {}
    if not path.exists():
        return labels
    with path.open("r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("event_id") and record.get("label") in ("useful", "noise"):
                labels[record["event_id"]] = record
    return labels

def feedback_confidence_weight(record):
    """via=click(자동, 약한 신호)은 슬랙 반응·수동 라벨(via=slack/manual 등, 강한 신호)보다
    낮은 가중치로 취급한다 — 클릭은 "읽고 싶어서 눌렀다"는 신호일 뿐, 슬랙 이모지의
    "읽어보니 유용했다"는 명시적 판단과 같은 무게로 두면 안 되기 때문. click_count(같은
    기사가 여러 번 클릭된 횟수)가 쌓일수록 신뢰도를 조금씩 올리되, 명시적 판단(1.0)에는
    못 미치도록 상한을 둔다. train_weights.py(학습 반영 비중)와 generate_report.py
    (추천기사 insight_score 가산)가 함께 쓴다."""
    if record.get("via") != "click":
        return 1.0
    click_count = record.get("click_count") or 1
    return min(0.8, 0.4 + 0.1 * (click_count - 1))

def load_recent_search_terms(days=7, search_log_file=None, min_count=1):
    """최근 N일간 대시보드 검색창에 입력된 검색어 중 min_count회 이상 반복 검색된 것만,
    검색어별 단어 리스트로 반환.

    search_log.jsonl은 search_log_puller.py가 append-only로 쌓으며 대체로 시간순이라
    (Redis에서 온 순서 그대로) 끝에서부터 거슬러 읽다가 cutoff보다 오래된 로그를 만나면
    멈춘다. 각 검색어는 공백 기준으로 토큰화한다 — generate_report.py의 추천기사
    가산(search_interest)이 "이 검색어의 모든 단어가 기사 텍스트에 있는가"로 매칭하는데,
    이게 대시보드 History 탭 자체의 다중 단어 AND 검색과 같은 방식이라 일관성이 있다.
    2자 미만 토큰(조사·잡음)은 제외한다.

    min_count(기본 1=문턱 없음)를 올리면 한 번만 입력된 검색어(우연한 호기심일 수 있음)는
    빼고, 같은 검색어(정규화된 문자열 기준)가 반복 입력된 것만 "관심사"로 인정한다 —
    feedback_confidence_weight가 클릭 1회를 약한 신호로 보는 것과 같은 취지.
    """
    path = Path(search_log_file) if search_log_file else SEARCH_LOG_FILE
    if not path.exists():
        return []
    cutoff = datetime.utcnow() - timedelta(days=days)
    counts = Counter()
    words_by_query = {}
    for line in iter_lines_reverse(path):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        try:
            ts = datetime.fromisoformat(str(record.get("ts")).replace("Z", "+00:00")).replace(tzinfo=None)
        except (TypeError, ValueError):
            continue
        if ts < cutoff:
            break  # append-only, 대체로 시간순 — 이 지점부터는 전부 더 오래된 로그
        query = str(record.get("query") or "").strip().lower()
        if not query:
            continue
        counts[query] += 1
        words_by_query.setdefault(query, [w for w in query.split() if len(w) >= 2])
    return [words for query, words in words_by_query.items() if words and counts[query] >= min_count]

def append_feedback(records, feedback_file=None):
    path = Path(feedback_file) if feedback_file else FEEDBACK_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        for record in records:
            file.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

# ===== 중요도 스코어링 (뉴스 소스 확대에 따른 알림 필터링) =====
# 점수 미달 기사는 즉시 알림을 생략하고 events.jsonl에만 적재해 일간 리포트에서 다룬다.
# 기본 45: Moderate 밴드 상한(64)에 신뢰도 C 배수(x0.75)가 적용되면 48이 되므로,
# 50이면 C 소스는 점수로 알림이 불가능해진다. 45는 "Moderate 상단을 채운 C 소스
# 기사"를 알림 경계에 둔다.
IMPORTANCE_ALERT_THRESHOLD = int(os.environ.get("NEWS_ALERT_MIN_SCORE", "45"))

# Recorded Future식 밴드 스코어링: 가장 강한 규칙이 밴드(하한~상한)를 결정하고,
# 나머지 규칙은 밴드 안에서 점수를 밀어올린다. 약한 신호가 아무리 쌓여도
# 강한 신호 없이는 High 밴드(65+)에 못 들어가므로, "65점 이상 = 강한 신호 실재"가 보장된다.
IMPORTANCE_BANDS = {"high": (65, 100), "moderate": (30, 64), "info": (5, 24)}
IMPORTANCE_PUSH = {"high": 15, "moderate": 8, "info": 3}
_BAND_ORDER = {"high": 0, "moderate": 1, "info": 2}
PRODUCT_EVENT_SCORE_CAP = 20  # 제품행사 기사는 다른 신호와 무관하게 이 점수를 넘지 못한다

# Admiralty 간소화(3단계) 소스 신뢰도 → 점수 배수.
# A: 당국·당사자 1차 소스 / B: 자체 텔레메트리 기반 벤더 리서치 / C: 2차 전달 매체.
# 미지정 소스는 중립(1.0)으로 둔다. P1/P2 판정은 사실 신호 기반이라 배수와 무관하게 알림된다.
RELIABILITY_MULTIPLIERS = {"A": 1.0, "B": 0.9, "C": 0.75}

# 학습 모델(train_weights.py)과 규칙 스코어링이 공유하는 이진 특징 정의.
# 새 특징을 추가하면 두 경로 모두 자동 반영되도록 여기서만 정의한다.
IMPORTANCE_FEATURE_LABELS = {
    "exploitation_active": "실제 악용 정황",
    "exploitation_poc": "PoC/악용 가능성",
    "asset_match": "자사 자산 매칭",
    "impact_total": "고위험 유형(RCE/권한상승 등)",
    "severity_critical": "심각도 critical",
    "severity_high": "심각도 high",
    "severity_medium": "심각도 medium",
    "relevance_high": "관련성 high",
    "relevance_medium": "관련성 medium",
    "category_취약점": "분류 취약점",
    "category_악성코드": "분류 악성코드",
    "category_침해사고": "분류 침해사고",
    "category_개인정보유출": "분류 개인정보유출",
    "category_공격캠페인": "분류 공격캠페인",
    "category_공급망공격": "분류 공급망공격",
    "category_피싱사기": "분류 피싱사기",
    "category_정책규제": "분류 정책규제",
    "category_기술동향": "분류 기술동향",
    "category_제품행사": "분류 제품행사",
    "has_cve": "CVE 언급",
    "has_actor": "위협 그룹/악성코드 특정",
    "confidence_low": "LLM 확신도 low",
    "reliability_a": "소스 신뢰도 A",
    "reliability_b": "소스 신뢰도 B",
    "reliability_c": "소스 신뢰도 C",
    "pir_high": "PIR 매칭(high)",
    "pir_other": "PIR 매칭(medium)",
}

def importance_features(exploitation="none", asset_matched=False, impact="", severity="",
                        relevance="", category="", has_cve=False, has_actor=False, reliability="",
                        pir_ids=(), confidence=""):
    """중요도 판단에 쓰는 신호를 0/1 특징 벡터(dict)로 변환"""
    severity = str(severity or "").lower()
    relevance = str(relevance or "").lower()
    category = clean_text(category)
    reliability = str(reliability or "").strip().upper()
    confidence = str(confidence or "").lower()
    pir_defs = load_pirs()
    pir_weights = {(pir_defs.get(pid) or {}).get("weight") for pid in (pir_ids or ())}
    features = {
        "pir_high": "high" in pir_weights,
        "pir_other": bool(pir_weights - {"high", None}),
        "exploitation_active": exploitation == "active",
        "exploitation_poc": exploitation == "poc",
        "asset_match": bool(asset_matched),
        "impact_total": impact == "total",
        "severity_critical": severity == "critical",
        "severity_high": severity == "high",
        "severity_medium": severity == "medium",
        "relevance_high": relevance == "high",
        "relevance_medium": relevance == "medium",
        "has_cve": bool(has_cve),
        "has_actor": bool(has_actor),
        "confidence_low": confidence == "low",
        "reliability_a": reliability == "A",
        "reliability_b": reliability == "B",
        "reliability_c": reliability == "C",
    }
    for name in ENRICH_CATEGORIES:
        key = "category_{}".format(name)
        if key in IMPORTANCE_FEATURE_LABELS:
            features[key] = category == name
    return {name: int(value) for name, value in features.items()}

def load_learned_weights():
    """train_weights.py가 생성한 학습 가중치. 없으면 None (규칙 기반으로 동작)."""
    if "_learned_weights" not in _intel_cache:
        data = None
        try:
            with LEARNED_WEIGHTS_FILE.open("r", encoding="utf-8") as file:
                loaded = json.load(file)
            if isinstance(loaded.get("weights"), dict):
                data = loaded
        except (OSError, json.JSONDecodeError, AttributeError):
            pass
        _intel_cache["_learned_weights"] = data
    return _intel_cache["_learned_weights"]

def _score_with_learned(features, learned, reliability):
    """학습된 로지스틱 회귀로 '유용할 확률'을 0~100 점수로 환산"""
    weights = learned["weights"]
    z = float(learned.get("bias") or 0.0)
    reasons = []
    for name, active in features.items():
        weight = float(weights.get(name) or 0.0)
        if active and weight:
            z += weight
            reasons.append("{}({:+.2f})".format(IMPORTANCE_FEATURE_LABELS.get(name, name), weight))
    score = int(round(100.0 / (1.0 + math.exp(-z))))
    reasons.append("학습 모델 적용(라벨 {}건)".format(learned.get("samples") or "?"))
    return {"score": score, "reasons": reasons, "reliability": reliability, "mode": "learned"}

def _triage_evidence(triage, prefixes):
    """classify_urgency가 남긴 상세 근거(EPSS 수치, 매칭 자산명 등)에서 해당 항목을 찾는다"""
    for reason in (triage or {}).get("reasons") or []:
        if any(reason.startswith(prefix) for prefix in prefixes):
            return reason
    return ""

def _collect_risk_rules(triage, enrichment, cves):
    """트리거된 위험 규칙 목록을 [{"id", "criticality", "label", "evidence"}]로 반환.

    evidence에는 판단 근거 값(EPSS 수치, 매칭된 자산명, LLM 판정값 등)을 담아
    알림·리포트에서 "왜 이 점수인가"를 추적할 수 있게 한다.
    """
    rules = []

    def add(rule_id, criticality, label, evidence=""):
        rules.append({"id": rule_id, "criticality": criticality, "label": label, "evidence": evidence})

    exploitation = triage.get("exploitation") or "none"
    if exploitation == "active":
        add("active_exploitation", "high", "실제 악용 정황",
            _triage_evidence(triage, ("실제 악용", "악용 정황", "악용 확률 높음")))
    elif exploitation == "poc":
        add("poc_available", "moderate", "PoC/악용 가능성",
            _triage_evidence(triage, ("공격 코드", "PoC", "악용 확률 주의")))

    if triage.get("matched_assets"):
        add("asset_match", "moderate", "자사 자산 매칭", ", ".join(triage["matched_assets"]))

    if triage.get("impact") == "total":
        add("impact_total", "moderate", "고위험 유형",
            _triage_evidence(triage, ("CVSS",)) or "RCE/권한상승 등")

    severity = str(enrichment.get("severity") or "").lower()
    if severity in ("critical", "high"):
        add("severity_{}".format(severity), "moderate", "심각도 {}".format(severity), "LLM 판정")
    elif severity == "medium":
        add("severity_medium", "info", "심각도 medium", "LLM 판정")

    relevance = str(enrichment.get("relevance") or "").lower()
    if relevance == "high":
        add("relevance_high", "moderate", "관련성 high", "LLM 판정")
    elif relevance == "medium":
        add("relevance_medium", "info", "관련성 medium", "LLM 판정")

    category = clean_text(enrichment.get("category"))
    if category == "공급망공격":
        # 자산 매칭이 구조적으로 안 되는 유형이라 카테고리 자체를 moderate 신호로 취급
        add("category_supply_chain", "moderate", "분류 공급망공격")
    elif category in ("취약점", "악성코드", "침해사고", "개인정보유출", "공격캠페인"):
        add("category_threat", "info", "분류 {}".format(category))
    elif category in ("정책규제", "피싱사기"):
        add("category_{}".format("policy" if category == "정책규제" else "consumer_scam"),
            "penalty", "분류 {}".format(category))
    elif category == "제품행사":
        add("category_product_event", "suppress", "분류 제품행사")

    if cves:
        cve_list = [cve for cve in cves if cve]
        evidence = ", ".join(cve_list[:3]) + (" 외 {}건".format(len(cve_list) - 3) if len(cve_list) > 3 else "")
        add("cve_present", "info", "CVE 언급", evidence)

    actor = enrichment.get("threat_actor") or ""
    malware = enrichment.get("malware_family") or ""
    if actor or malware:
        add("named_threat", "info", "위협 그룹/악성코드 특정", ", ".join(filter(None, [actor, malware])))

    pir_defs = load_pirs()
    for pid in enrichment.get("pirs") or []:
        pir = pir_defs.get(pid)
        if pir is None:
            continue
        criticality = "moderate" if pir["weight"] == "high" else "info"
        add("pir_{}".format(pid.lower()), criticality, "PIR 매칭 {}".format(pid), pir["question"][:40])

    if str(enrichment.get("confidence") or "").lower() == "low":
        add("confidence_low", "penalty", "LLM 확신도 low")

    return rules

def score_importance(triage=None, enrichment=None, cves=None, reliability=None):
    """기사 중요도를 0~100 점수로 산정해 {"score", "reasons", "reliability", "mode"}를 반환.

    기본은 규칙 기반 밴드 스코어링(Recorded Future식): 트리거된 규칙 중 가장 강한
    것이 밴드를 결정하고(High 65~100 / Moderate 30~64 / Info 5~24), 나머지 규칙이
    밴드 안에서 점수를 밀어올린다. 약한 신호 누적만으로는 High 밴드에 못 들어간다.
    각 근거에는 판단 상세(EPSS 수치, 매칭 자산명 등)가 붙는다.

    학습 가중치(data/learned_weights.json — 피드백 라벨로 훈련)가 있으면 규칙 대신
    로지스틱 회귀의 '유용 확률 x100'을 점수로 쓴다. 신뢰도는 특징으로 포함되므로
    학습 모드에서는 배수를 따로 곱하지 않는다.
    """
    triage = triage or {}
    enrichment = enrichment or {}

    normalized_reliability = str(reliability or "").strip().upper() or None
    learned = load_learned_weights()
    if learned:
        features = importance_features(
            exploitation=triage.get("exploitation") or "none",
            asset_matched=bool(triage.get("matched_assets")),
            impact=triage.get("impact") or "",
            severity=enrichment.get("severity"),
            relevance=enrichment.get("relevance"),
            category=enrichment.get("category"),
            has_cve=bool(cves),
            has_actor=bool(enrichment.get("threat_actor") or enrichment.get("malware_family")),
            reliability=normalized_reliability or "",
            pir_ids=enrichment.get("pirs") or (),
            confidence=enrichment.get("confidence") or "",
        )
        return _score_with_learned(features, learned, normalized_reliability)

    rules = _collect_risk_rules(triage, enrichment, cves)
    reasons = []
    positive = sorted(
        (rule for rule in rules if rule["criticality"] in IMPORTANCE_BANDS),
        key=lambda rule: _BAND_ORDER[rule["criticality"]],
    )

    score = 0
    if positive:
        band = positive[0]["criticality"]
        floor, cap = IMPORTANCE_BANDS[band]
        score = floor + sum(IMPORTANCE_PUSH[rule["criticality"]] for rule in positive[1:])
        score = min(score, cap)
        for rule in positive:
            reasons.append(
                "{} — {}".format(rule["label"], rule["evidence"]) if rule["evidence"] else rule["label"]
            )
        reasons.append("판정 밴드 {}({}~{})".format(band.capitalize(), floor, cap))

    for rule in rules:
        if rule["criticality"] == "penalty":
            score = max(0, score - 5)
            reasons.append("{}(-5)".format(rule["label"]))
        elif rule["criticality"] == "suppress":
            score = min(score, PRODUCT_EVENT_SCORE_CAP)
            reasons.append("{} — 점수 상한 {}".format(rule["label"], PRODUCT_EVENT_SCORE_CAP))

    multiplier = RELIABILITY_MULTIPLIERS.get(normalized_reliability)
    if multiplier is not None and multiplier != 1.0 and score > 0:
        score = int(round(score * multiplier))
        reasons.append("소스 신뢰도 {}(x{})".format(normalized_reliability, multiplier))

    return {"score": score, "reasons": reasons, "reliability": normalized_reliability, "mode": "rules"}

def should_alert(importance, triage=None, min_score=None):
    """즉시 알림 여부 판정. P1/P2는 점수와 무관하게 항상 알림."""
    if (triage or {}).get("level") in ("P1", "P2"):
        return True
    threshold = IMPORTANCE_ALERT_THRESHOLD if min_score is None else int(min_score)
    return (importance or {}).get("score", 0) >= threshold

def iter_lines_reverse(path, chunk_size=65536):
    """텍스트 파일을 끝에서부터 청크 단위로 거슬러 읽어 한 줄씩(최신 줄 먼저) 반환.

    events.jsonl류 append-only 로그는 시간순으로 계속 쌓이기만 하는데, 여태
    소비처들이 readlines()[-N:]으로 "최근 것만 본다"고 흉내냈지만 그건 파일
    전체를 메모리에 다 읽은 "다음에" 자르는 거라 파일이 커질수록 매번 전체를
    읽는 비용이 그대로였다. 이 제너레이터는 파일 끝에서부터 실제로 필요한
    만큼만 읽으므로, 호출부가 원하는 시점에 break하면 그 이후는 아예 안 읽는다.

    UTF-8 멀티바이트 문자가 청크 경계에서 잘릴 수 있어 완결된 줄 단위로만
    디코드한다(마지막 미완성 조각은 다음 청크와 합쳐서 처리). 텍스트 모드로 쓰인
    파일은 Windows에서 줄바꿈이 \r\n으로 저장되므로 \r도 함께 벗겨낸다.
    """
    path = Path(path)
    if not path.exists():
        return
    with path.open("rb") as file:
        file.seek(0, 2)
        remaining = file.tell()
        buffer = b""
        while remaining > 0:
            read_size = min(chunk_size, remaining)
            remaining -= read_size
            file.seek(remaining)
            buffer = file.read(read_size) + buffer
            lines = buffer.split(b"\n")
            buffer = lines[0]  # 청크 경계에서 잘렸을 수 있으니 다음 청크와 합칠 몫으로 남겨둠
            for line in reversed(lines[1:]):
                line = line.rstrip(b"\r")
                if line:
                    yield line.decode("utf-8", errors="replace")
        buffer = buffer.rstrip(b"\r")
        if buffer:
            yield buffer.decode("utf-8", errors="replace")

# ===== 크로스소스 클러스터링 (수집 시점 — 같은 사건의 중복 알림 억제 + 교차 보도 가점) =====
CLUSTER_WINDOW_HOURS = int(os.environ.get("CLUSTER_WINDOW_HOURS", "72"))
CLUSTER_CVE_CONTAINMENT = 0.5   # 겹친 CVE 수 / min(양쪽 CVE 수) — 대형 종합기사의 체인 병합 방지
CLUSTER_TITLE_JACCARD = 0.5     # 제목 토큰 유사도 — 오병합이 미병합보다 해로우므로 보수적
CORROBORATION_CAP = 20

# 취약점 카탈로그형 소스는 "보도"가 아니므로 클러스터링에서 제외
# (NVD는 모든 CVE를 수록하므로 교차 확인 신호가 아니고, 뉴스 알림을 억제해서도 안 된다)
CATALOG_SOURCES = {"nvd", "github_advisory", "exploit_db"}

# events.jsonl에 importance.reliability가 없는 소스의 신뢰도 폴백 (교차 보도 가점용)
SOURCE_RELIABILITY_FALLBACK = {
    "cisa_kev": "A", "msrc": "A", "kisa": "A", "asec": "B", "boannews": "C",
}

_TITLE_STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with",
    "from", "by", "at", "as", "is", "are", "its", "new", "via", "after",
    "amid", "under", "over", "how", "what", "why", "now",
}

def _title_tokens(title):
    tokens = re.findall(r"[0-9a-z가-힣]{2,}", clean_text(title).lower())
    return {token for token in tokens if token not in _TITLE_STOPWORDS}


def title_tokens(title):
    """제목 토큰 집합 — 카드 묶기(generate_report)와 클러스터링이 같은 기준을 쓰도록 공개."""
    return _title_tokens(title)


def title_similarity(left, right):
    """두 제목의 토큰 자카드 유사도(0~1). 한쪽이라도 토큰이 없으면 0."""
    a, b = _title_tokens(left), _title_tokens(right)
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)

def _read_recent_events(hours, events_file=None):
    """events.jsonl 뒤쪽에서 시간 창 안의 이벤트만 파싱 (카탈로그형 소스 제외).

    append-only라 시간순으로 쌓인다는 전제하에 끝에서부터 거슬러 읽다가 cutoff보다
    오래된 이벤트를 만나면 즉시 멈춘다 — 파일 전체 크기와 무관하게 창 크기만큼만 읽는다.
    """
    path = Path(events_file) if events_file else EVENTS_FILE
    cutoff = datetime.utcnow() - timedelta(hours=hours)
    events = []
    for line in iter_lines_reverse(path):
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        try:
            fetched = datetime.fromisoformat(str(event.get("fetched_at")).replace("Z", "+00:00")).replace(tzinfo=None)
        except (TypeError, ValueError):
            continue
        if fetched < cutoff:
            break  # 이 지점부터는 전부 더 오래된 이벤트 — 조기 종료
        if (event.get("source") or "") in CATALOG_SOURCES:
            continue
        events.append(event)
    return events

def find_related_events(cves, title, hours=None, exclude_source=None, events_file=None):
    """최근 이벤트 중 같은 사건으로 판단되는 것들을 반환.

    매칭 기준(둘 중 하나):
    - CVE containment: 겹친 CVE 수 / min(양쪽 CVE 수) >= 0.5
    - 제목 토큰 Jaccard >= 0.5 (CVE 없는 침해사고·캠페인 보도용)
    같은 소스의 후속 기사는 교차 확인이 아니므로 exclude_source로 제외한다.
    """
    cve_set = {str(cve).upper() for cve in (cves or []) if cve}
    tokens = _title_tokens(title)
    related = []
    for event in _read_recent_events(hours or CLUSTER_WINDOW_HOURS, events_file):
        if exclude_source and event.get("source") == exclude_source:
            continue

        matched = False
        event_cves = {str(cve).upper() for cve in (event.get("cves") or []) if cve}
        if cve_set and event_cves:
            overlap = len(cve_set & event_cves)
            if overlap and overlap / min(len(cve_set), len(event_cves)) >= CLUSTER_CVE_CONTAINMENT:
                matched = True
        if not matched and tokens:
            event_tokens = _title_tokens(event.get("title"))
            union = tokens | event_tokens
            if union and len(tokens & event_tokens) / len(union) >= CLUSTER_TITLE_JACCARD:
                matched = True
        if matched:
            related.append(event)
    return related

def _event_reliability(event):
    reliability = str((event.get("importance") or {}).get("reliability") or "").upper()
    return reliability or SOURCE_RELIABILITY_FALLBACK.get(event.get("source") or "", "")

def _event_delivered(event):
    delivery = event.get("delivery") or {}
    return bool(delivery.get("email_sent") or delivery.get("slack_sent"))

def build_cluster_context(related_events, triage=None):
    """관련 이벤트들로부터 교차 보도 가점과 중복 알림 억제 여부를 판정.

    - bonus: 소스별 최고 신뢰도 기준 A/B +10, C·미상 +5 (순환 보도 할인), 상한 20
    - already_alerted: 클러스터에서 이미 알림이 나갔는가
    - escalated: 새 기사의 트리아지가 기존 알림보다 높으면(P3→P1 등) 억제하지 않고 재알림
    """
    sources = {}
    for event in related_events or []:
        source = event.get("source") or "unknown"
        reliability = _event_reliability(event)
        if reliability in ("A", "B"):
            sources[source] = 10
        else:
            sources.setdefault(source, 5)
    bonus = min(sum(sources.values()), CORROBORATION_CAP)

    alerted = [event for event in related_events or [] if _event_delivered(event)]
    level_rank = {"P1": 0, "P2": 1}
    current_rank = level_rank.get((triage or {}).get("level"), 2)
    best_alerted_rank = min(
        (level_rank.get(((event.get("triage") or {}).get("level")), 2) for event in alerted),
        default=2,
    )
    return {
        "related_ids": [event.get("id") for event in related_events or []],
        "corroborating_sources": sorted(sources),
        "bonus": bonus,
        "already_alerted": bool(alerted),
        "escalated": bool(alerted) and current_rank < best_alerted_rank,
    }

# P1/P2/P3는 SSVC 판정 결과를 저장·정렬하는 내부 코드다. 사람이 읽는 자리에서는
# 코드 대신 무엇을 해야 하는지가 바로 읽히는 문구를 쓴다 — 데이터 값은 그대로 둔다.
LEVEL_LABELS = {"P1": "긴급 대응", "P2": "주의", "P3": "참고"}


def level_label(level):
    return LEVEL_LABELS.get(level or "", "")


def triage_marker(triage):
    level = (triage or {}).get("level")
    if level == "P1":
        return "🚨 *긴급 대응* "
    if level == "P2":
        return "⚠️ 주의 "
    return ""

def triage_note(triage):
    triage = triage or {}
    if triage.get("level") in ("P1", "P2") and triage.get("reasons"):
        return "\n> 판정: {}".format("; ".join(triage["reasons"]))
    return ""

def pick_webhook(default_webhook, triages):
    """P1 항목이 하나라도 있으면 긴급 채널로 라우팅"""
    p1_triages = [t for t in (triages or []) if (t or {}).get("level") == "P1"]
    if p1_triages and SLACK_WEBHOOK_URGENT:
        reasons = sorted({reason for t in p1_triages for reason in t.get("reasons", [])})
        print("[!] P1 {}건 → 긴급 채널로 발송 ({})".format(len(p1_triages), "; ".join(reasons)))
        return SLACK_WEBHOOK_URGENT
    return default_webhook

def load_json_state(state_file, default_factory=dict):
    path = Path(state_file)
    if not path.exists():
        return default_factory()
    try:
        with path.open("r", encoding="utf-8") as file:
            state = json.load(file)
            if state is None:
                return default_factory()
            return state
    except (json.JSONDecodeError, OSError):
        return default_factory()

def save_json_state(state_file, state_data, max_items=None, keys_to_trim=None):
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    
    # 리스트 데이터의 크기 제한 처리
    if max_items:
        if isinstance(state_data, list):
            state_data = state_data[-max_items:]
        elif isinstance(state_data, dict) and keys_to_trim:
            for key in keys_to_trim:
                if key in state_data and isinstance(state_data[key], list):
                    state_data[key] = state_data[key][-max_items:]

    with path.open("w", encoding="utf-8") as file:
        json.dump(state_data, file, ensure_ascii=False, indent=2)

def utc_now_iso():
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"

def make_event(source, item_id, title, url="", summary="", severity="", score=None,
               cves=None, published_at="", ai_summary=None, email_sent=False, slack_sent=False,
               triage=None, category="", affected_products=None, epss=None,
               threat_actor="", malware_family="", kev=False, iocs=None, relevance="",
               references=None, fix_available=None, remediation="", due_date="",
               ransomware_use=None, confidence="", attack_techniques=None, importance=None,
               cluster=None, pirs=None, content_depth="", body_chars=None,
               recommended_actions=None, affected_versions=None, novelty="", category_reason="",
               analyst_review=None, affected_packages=None, image_url="", body_source="",
               classification_quality="", source_updated_at="", cvss_vector="", cwes=None,
               product_scope="", ioc_article=None):
    """모든 수집 스크립트가 공유하는 통합 이벤트 스키마. 일간/주간 리포트의 입력이 됩니다.

    epss/exploitation_status는 명시하지 않으면 triage 결과에서 물려받는다.
    iocs는 [{"type": "sha256|sha1|md5|ipv4|domain|url", "value": ...}] 형식(extract_iocs 산출물).
    confidence는 LLM enrichment 분석의 확신도(high/medium/low) — API 소스 사실 필드에는 사용하지 않는다.
    """
    if triage:
        matched_assets = triage.get("matched_assets") or []
        if epss is None:
            epss = triage.get("epss")
    else:
        matched_assets = match_inventory_terms([title, summary])
    return {
        "id": "{}:{}".format(source, item_id),
        "source": source,
        "title": clean_text(title),
        "url": url,
        "image_url": image_url,
        "summary": clean_text(summary),
        "severity": clean_text(severity),
        "score": score,
        "cves": [cve for cve in (cves or []) if cve],
        "matched_assets": matched_assets,
        "category": clean_text(category),
        "category_reason": clean_text(category_reason),
        "affected_products": [clean_text(p) for p in (affected_products or []) if clean_text(p)],
        "product_scope": product_scope if product_scope in ENRICH_PRODUCT_SCOPES else "",
        "epss": epss,
        "exploitation_status": (triage or {}).get("exploitation") or "none",
        "kev": bool(kev) or source == "cisa_kev",
        "ransomware_use": ransomware_use,
        "threat_actor": normalize_threat_actor(threat_actor),
        "malware_family": clean_text(malware_family),
        "attack_techniques": [t for t in (attack_techniques or []) if t],
        "pirs": [p for p in (pirs or []) if p],
        "iocs": [ioc for ioc in (iocs or []) if ioc],
        **({"ioc_article": ioc_article} if ioc_article is not None else {}),
        "relevance": clean_text(relevance).lower(),
        "content_depth": clean_text(content_depth).lower(),
        "novelty": clean_text(novelty).lower(),
        "affected_versions": _clean_str_list(affected_versions or [], 10),
        "affected_packages": [
            {key: clean_text(entry.get(key) or "") for key in ("product", "affected", "fixed")}
            for entry in (affected_packages or []) if isinstance(entry, dict) and entry.get("product")
        ][:20],
        "body_chars": body_chars,
        "body_source": clean_text(body_source),
        "classification_quality": clean_text(classification_quality),
        "analyst_review": analyst_review or None,
        "recommended_actions": _clean_str_list(recommended_actions or [], 3),
        "references": [r for r in (references or []) if r],
        # 취약점 인시던트의 '원격 공격 가능' 판정 근거(AV:N 등). 예전에는 파싱 후 버렸다.
        "cvss_vector": clean_text(cvss_vector),
        "cwes": [c for c in (cwes or []) if c][:5],
        "fix_available": fix_available,
        "remediation": clean_text(remediation),
        "due_date": clean_text(due_date),
        "confidence": clean_text(confidence).lower(),
        "published_at": published_at or "",
        "source_updated_at": source_updated_at or "",
        "fetched_at": utc_now_iso(),
        "ai_summary": ai_summary,
        "triage": triage,
        "importance": importance,
        "cluster": cluster,
        "delivery": {"email_sent": bool(email_sent), "slack_sent": bool(slack_sent)},
    }

def append_events(events, events_file=None):
    if not events:
        return
    path = Path(events_file) if events_file else EVENTS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
    if events_file is None:
        from live_news import publish_events
        publish_events(events)

def send_email_message(subject, text_body, html_body=None, to_email=None):
    to_email = to_email or DEFAULT_TO_EMAIL

    if not SENDER_EMAIL or not SENDER_PASSWORD or not to_email:
        print("[-] Email skipped: EMAIL_ADDRESS, EMAIL_APP_PASSWORD, or TO_EMAIL is not configured.")
        return False
    
    message = MIMEMultipart("alternative") if html_body else MIMEMultipart()
    message["From"] = SENDER_EMAIL
    message["To"] = to_email
    message["Subject"] = subject

    if text_body:
        message.attach(MIMEText(text_body, "plain", "utf-8"))
    if html_body:
        message.attach(MIMEText(html_body, "html", "utf-8"))

    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.sendmail(SENDER_EMAIL, to_email, message.as_string())
        print(f"[+] 메일 발송 성공 -> {to_email}")
        return True
    except Exception as e:
        print(f"[-] 메일 발송 실패: {e}")
        return False

# Slack 메시지 하드 리밋: 블록 50개, section 텍스트 3,000자 초과 시 발송 자체가 400으로 실패합니다.
SLACK_MAX_BLOCKS = 50
SLACK_MAX_SECTION_TEXT = 3000

def _sanitize_slack_payload(payload):
    if not isinstance(payload, dict):
        return payload
    blocks = payload.get("blocks")
    if not isinstance(blocks, list):
        return payload

    for block in blocks:
        if not isinstance(block, dict):
            continue
        text = block.get("text")
        if isinstance(text, dict) and isinstance(text.get("text"), str):
            if len(text["text"]) > SLACK_MAX_SECTION_TEXT:
                text["text"] = text["text"][:SLACK_MAX_SECTION_TEXT - 1] + "…"

    if len(blocks) > SLACK_MAX_BLOCKS:
        omitted = len(blocks) - (SLACK_MAX_BLOCKS - 1)
        payload["blocks"] = blocks[:SLACK_MAX_BLOCKS - 1] + [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "⚠️ 메시지 한도 초과로 {}개 블록이 생략되었습니다.".format(omitted),
                },
            }
        ]
    return payload

def send_slack_webhook(payload, webhook_url=None):
    url = webhook_url or SLACK_WEBHOOK_URL
    if not url:
        print("[-] 슬랙 알림 실패: Webhook URL이 설정되지 않았습니다.")
        return False

    payload = _sanitize_slack_payload(payload)
    # 링크 미리보기(unfurl) 끄기 — 안 끄면 Slack이 메시지 속 링크(click-tracker 경유)를
    # 사람이 열어보기 전에 자동으로 미리 가져와서, 클릭 피드백에 가짜 "클릭"이 찍힌다.
    payload.setdefault("unfurl_links", False)
    payload.setdefault("unfurl_media", False)

    try:
        data = json.dumps(payload).encode('utf-8')
        req = urllib.request.Request(
            url, 
            data=data, 
            headers={'Content-Type': 'application/json'}
        )
        with urllib.request.urlopen(req) as response:
            if response.status == 200:
                print("[+] 슬랙 메시지 발송 성공")
                return True
            else:
                print(f"[-] 슬랙 메시지 발송 실패 (Status Code: {response.status})")
                return False
    except Exception as e:
        print(f"[-] 슬랙 발송 중 오류 발생: {e}")
        return False
