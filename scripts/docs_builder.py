# -*- coding: utf-8 -*-
"""Docs 탭의 공격 그룹·악성코드 문서를 수집 기사로 만든다.

문서의 근거는 이 저장소가 모은 기사다. MISP Galaxy는 별칭·배후 국가·표적 분야를 보탤
뿐이다. 검증(2026-12-17)에서 MISP에 배후 국가가 있는 것은 국가 배후 그룹 위주였고,
최근 악성코드(ARTEX, DarkSword 등)는 참조 DB에 아예 없었다.

같은 검증에서 확인해 여기서 막는 것:
- 이름이 갈라진다. "Lazarus"와 "Lazarus Group", "INC"와 "INC Ransom"을 따로 셌고,
  행위자 "Akira"는 MISP 별칭으로 Storm-1567이 되어 악성코드 "Akira"와 다른 대상이 됐다.
- 그룹이 아닌 이름이 섞인다. "BYOD"(기사 10건), "Russia"(9건).
- 묶음 기사가 CVE를 대량으로 붙인다. ShinyHunters에 CVE 153개, Armory Castle에 241개가
  붙었는데, CVE가 다섯 개 이하인 기사만 세면 9개, 8개다.
- 기사 분석이 스스로 막연하다고 평가한(actionability 0) 권고가 43%였다
  ("랜섬웨어 대응 체계 점검"). actionability 2 이상인 기사의 권고만 싣는다.

문장을 지어내지 않는다. 문서의 글은 건수·날짜·출처 같은 사실과, 기사마다 이미 만들어 둔
한국어 요약이다. 분류(배후 국가, 악성코드 유형)에는 판단 근거를 함께 싣는다.

공개 대시보드에 실리므로 내부 자산·PIR 필드(matched_assets, pirs)는 읽지 않는다.
"""

import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import common_utils
import ioc_feed
import source_evidence
from campaign_radar import GENERIC_NAME_RE, STOPNAMES, is_roundup

SCHEMA_VERSION = 1
WINDOW_DAYS = 180
RECENT_DAYS = 30
MIN_ARTICLES = 3          # 한두 건짜리 이름은 오탐(제품명·일반명사)이 많다
MIN_SOURCES = 2           # 한 매체가 연달아 쓴 기사만으로는 문서를 만들지 않는다
TIMELINE_LIMIT = 12       # 날짜 수
TIMELINE_OTHERS = 8       # 같은 날 다른 보도
ACTION_LIMIT = 6
ACTIONS_PER_ARTICLE = 3
ACTIONABLE_MIN = 1        # 분석 점수(0~3) 하한. 2점만 받으면 Turla 문서의 Exchange 탐지 권고(1점)까지 빠졌다
TECHNIQUE_LIMIT = 12
CVE_LIMIT = 10
CVE_PER_ARTICLE_MAX = 5   # 이보다 많으면 패치 묶음·주간 정리 기사다
IOC_LIMIT = 60
RELATED_LIMIT = 6
SUMMARY_CHARS = 180
ALIAS_LIMIT = 12

CURATION_FILE = common_utils.ASSETS_DIR / "docs" / "entities.json"

# 공격 동향 카드는 이 도구 이름들로 서로 무관한 사건이 묶여 막았지만, Docs에서는
# "이 도구가 최근 어디에 쓰였나"가 그 자체로 찾는 정보라 문서로 만든다.
TOOL_NAMES = {"cobalt strike", "mimikatz", "metasploit", "anydesk", "screenconnect", "teamviewer",
              "rclone", "ngrok", "cloudflared", "psexec", "sliver", "brute ratel", "havoc"}
COUNTRY_WORDS = {"china", "chinese", "russia", "russian", "iran", "iranian", "north korea", "dprk",
                 "south korea", "korea", "ukraine", "israel", "united states", "usa", "vietnam",
                 "india", "pakistan", "belarus", "turkey", "중국", "러시아", "북한", "이란", "한국"}
EXCLUDED = (set(STOPNAMES) - TOOL_NAMES) | COUNTRY_WORDS

COUNTRY_LABELS = {"KP": "북한", "CN": "중국", "RU": "러시아", "IR": "이란", "VN": "베트남",
                  "IN": "인도", "PK": "파키스탄", "BY": "벨라루스", "TR": "튀르키예", "KR": "한국",
                  "US": "미국", "IL": "이스라엘", "LB": "레바논", "UA": "우크라이나", "SY": "시리아",
                  "AE": "아랍에미리트", "KZ": "카자흐스탄"}
STATE_LEAVES = {"KP": "groups/state/kp", "CN": "groups/state/cn", "RU": "groups/state/ru",
                "IR": "groups/state/ir"}
TARGET_LABELS = {"government": "정부", "private sector": "민간 기업", "military": "군",
                 "civil society": "시민사회"}

# 보안 업체 명명 규칙 — 이름만으로 배후를 알 수 있다. 확실한 규칙만 넣는다.
NAMING_RULES = [
    (r"\bSleet$", "KP", "Microsoft 명명 규칙(Sleet=북한)"),
    (r"\bTyphoon$", "CN", "Microsoft 명명 규칙(Typhoon=중국)"),
    (r"\bBlizzard$", "RU", "Microsoft 명명 규칙(Blizzard=러시아)"),
    (r"\bSandstorm$", "IR", "Microsoft 명명 규칙(Sandstorm=이란)"),
    (r"\bChollima$", "KP", "CrowdStrike 명명 규칙(Chollima=북한)"),
    (r"\bPanda$", "CN", "CrowdStrike 명명 규칙(Panda=중국)"),
    (r"\bBear$", "RU", "CrowdStrike 명명 규칙(Bear=러시아)"),
    (r"\bKitten$", "IR", "CrowdStrike 명명 규칙(Kitten=이란)"),
    (r"\bPisces$", "KP", "Unit 42 명명 규칙(Pisces=북한)"),
    (r"\bTaurus$", "CN", "Unit 42 명명 규칙(Taurus=중국)"),
    (r"\bUrsa$", "RU", "Unit 42 명명 규칙(Ursa=러시아)"),
    (r"\bSerpens$", "IR", "Unit 42 명명 규칙(Serpens=이란)"),
    (r"\bManticore$", "IR", "Check Point 명명 규칙(Manticore=이란)"),
]
CRIME_RULES = [
    (r"\bSpider$", "CrowdStrike 명명 규칙(Spider=금전 목적 범죄)"),
    (r"\bTempest$", "Microsoft 명명 규칙(Tempest=금전 목적 범죄)"),
    (r"\bLibra$", "Unit 42 명명 규칙(Libra=금전 목적 범죄)"),
    (r"^FIN\d+$", "Mandiant 명명 규칙(FIN=금전 목적 범죄)"),
]
# 보안 업체가 정체를 밝히기 전에 붙인 추적 번호. 기사 표현만으로 범죄 조직으로 분류하지 않는다.
TRACKING_RE = re.compile(r"^(?:Storm|UNC|UTA|UAT|TA|UAC|DEV|TAG|CL-(?:STA|CRI|UNK)|GTG)[- ]?\d{2,5}$", re.I)
HACKTIVIST_RULES = [(r"\bJackal$", "CrowdStrike 명명 규칙(Jackal=핵티비스트)")]
SPYWARE_RULES = [(r"\bTsunami$", "Microsoft 명명 규칙(Tsunami=민간 공격 업체)")]

# 기사 문장에서 배후 국가를 읽는다: "China-linked", "북한 연계" 같은 표현만 센다.
COUNTRY_TEXT = {
    "KP": r"north korea(?:n)?|dprk|북한",
    "CN": r"china|chinese|중국",
    "RU": r"russia(?:n)?|러시아",
    "IR": r"iran(?:ian)?|이란",
}
ATTRIBUTION_CONTEXT = (r"(?:[- ](?:linked|nexus|backed|sponsored|aligned|based|affiliated)|"
                       r"\s*(?:state|government|intelligence|military|정부|국가|정보부|정보기관|군)|"
                       r"\s*(?:연계|배후|지원|소속|추정))")
AGENCY_TEXT = {
    "IR": r"\bIRGC\b|혁명수비대|\bMOIS\b|이란\s*정보부",
    "RU": r"\bGRU\b|\bFSB\b|\bSVR\b|러시아\s*(?:정보총국|연방보안국|해외정보국)",
    "CN": r"\bMSS\b|국가안전부|인민해방군",
    "KP": r"정찰총국|\bRGB\b",
}
CRIME_LABELS = {"extortion": "협박·데이터 유출", "hacktivist": "핵티비스트", "spyware_vendor": "상용 스파이웨어 업체",
                "crime": "사이버범죄 조직"}
CRIME_TEXT = {
    "extortion": r"extortion|extort|leak site|ransom demand|claimed|협박|갈취|몸값|다크웹|탈취\S*\s*주장|유출\S*\s*주장",
    "hacktivist": r"hacktivis|핵티비스트|핵티비즘|해킹\s*활동가",
    # 국가 배후가 없는 그룹만 이 표현으로 범죄 조직에 둔다(Black Axe: "나이지리아 기반 사이버 범죄 조직").
    "crime": r"사이버\s*범죄\s*(?:조직|그룹|집단|단체)|범죄\s*조직|조직\s*범죄|financially[ -]motivated|"
             r"cyber\s*crim\w*\s+(?:group|gang|crew|ring|organi[sz]ation|syndicate)",
    "spyware_vendor": r"(?:commercial|mercenary) spyware|spyware (?:vendor|maker|company|firm|developer|seller)|"
                      r"상용\s*스파이웨어|스파이웨어\s*(?:업체|개발사|개발\s*업체|제조사|판매|공급)",
}

# 악성코드 유형. IOC 탭의 위협 유형(봇넷·RAT·랜섬웨어·인포스틸러·로더·백도어)과 이름을 맞춘다.
TYPE_LABELS = {
    "ransomware": "랜섬웨어", "infostealer": "인포스틸러", "rat": "RAT·백도어", "backdoor": "RAT·백도어",
    "loader": "로더·드로퍼", "botnet": "봇넷", "webshell": "웹셸", "wiper": "와이퍼",
    "miner": "코인 채굴", "spyware": "스파이웨어", "banking": "뱅킹 트로이목마",
    "rootkit": "루트킷·부트킷", "worm": "웜", "tool": "공격 도구", "other": "기타·미분류",
}
TYPE_LEAVES = {key: "malware/" + ("rat" if key == "backdoor" else key) for key in TYPE_LABELS}
TYPE_WORDS = {
    "ransomware": r"ransomware|랜섬웨어",
    "infostealer": r"info[- ]?stealer|information stealer|stealer|인포스틸러|정보\s*탈취형",
    "rat": r"remote access trojan|\bRAT\b|원격\s*제어\s*(?:트로이|악성)",
    "backdoor": r"backdoor|백도어",
    "loader": r"loader|dropper|downloader|로더|드로퍼|다운로더",
    "botnet": r"botnet|봇넷",
    "webshell": r"web\s?shell|웹\s?[셸쉘]",
    "wiper": r"wiper|와이퍼",
    "miner": r"(?:crypto|coin)?\s?miner|cryptojack|채굴",
    "spyware": r"spyware|스파이웨어",
    "banking": r"banking (?:trojan|malware)|뱅킹",
    "rootkit": r"rootkit|bootkit|루트킷|부트킷",
    "worm": r"\bworm\b|웜",
}
NAME_SUFFIX_TYPES = [
    (r"rat$", "rat"), (r"door$", "backdoor"), (r"loader$", "loader"), (r"stealer$", "infostealer"),
    (r"webshell$", "webshell"), (r"locker$", "ransomware"), (r"miner$", "miner"), (r"wiper$", "wiper"),
]

TREE = [
    ("groups", "공격 그룹", [
        ("groups/state", "국가 배후", [
            ("groups/state/kp", "북한"), ("groups/state/cn", "중국"), ("groups/state/ru", "러시아"),
            ("groups/state/ir", "이란"), ("groups/state/other", "기타 국가"),
        ]),
        ("groups/crime", "사이버범죄", [
            ("groups/crime/ransomware", "랜섬웨어 운영"), ("groups/crime/extortion", "데이터 탈취·협박"),
            ("groups/crime/other", "기타 금전 목적"),
        ]),
        ("groups/hacktivist", "핵티비스트", []),
        ("groups/spyware", "상용 스파이웨어 업체", []),
        ("groups/unknown", "배후 미확인", []),
    ]),
    ("malware", "악성코드", [
        (TYPE_LEAVES[key], TYPE_LABELS[key], [])
        for key in ("ransomware", "infostealer", "rat", "loader", "botnet", "webshell", "wiper", "miner",
                    "spyware", "banking", "rootkit", "worm", "tool", "other")
    ]),
]

SPLIT_RE = re.compile(r"\s*(?:,|;|·|\band\b)\s*", re.I)
SLASH_RE = re.compile(r"\s*/\s*")
PAREN_RE = re.compile(r"\(([^)]*)\)")
ALIAS_RE = re.compile(r"\b(?:aka|a\.k\.a\.?|alias)\b", re.I)
SUFFIX_RE = re.compile(r"\s+(?:operators?|group|gang|actors?|team|crew|ransomware(?:\s+(?:group|gang|operators?))?|"
                       r"ransom)\s*$", re.I)
KOREAN_PAIR_RE = re.compile(r"((?:[가-힣]+\s+){0,3}[가-힣]+)\s*\(\s*([A-Za-z][A-Za-z0-9 .\-]{1,40}?)\s*\)")
KOREAN_STOPWORDS = {"그룹", "조직", "도구", "인프라", "에이전트", "주장", "랜섬웨어", "악성코드", "해커", "해킹",
                    "공격자", "캠페인", "위협", "보안", "기업", "업체", "연구원", "연구진", "이름", "일명", "소위",
                    "이른바", "및", "등", "또는", "최근", "신종", "변종", "새로운", "추정", "관련",
                    # 유형·일반 명사 — "백도어(XCPE)", "클라이언트(SCKit)"처럼 설명이 이름 자리에 왔다
                    "백도어", "취약점", "보안취약점", "채굴기", "클라이언트", "익스플로잇", "서버", "파일",
                    "프로그램", "플랫폼", "서비스", "모듈", "패키지", "라이브러리", "프레임워크", "봇넷", "웹셸",
                    "스틸러", "로더", "트로이목마", "정보탈취", "원격제어", "스파이웨어", "와이퍼", "루트킷", "웜",
                    "피싱", "공격", "사이버", "국가", "정부", "기관", "정보부", "제로데이", "툴킷", "드로퍼"}
# 한국어 이름 후보가 기사 전체에서 쓰이는 횟수가 "한국어(영문)" 짝으로 쓰인 횟수의 이만큼을 넘으면
# 고유한 이름이 아니라 흔한 말로 본다.
KOREAN_GENERIC_RATIO = 20
TOKEN_RE = re.compile(r"[가-힣A-Za-z0-9.\-]{2,}")
# "North Korean group", "Chinese hackers"처럼 정체가 아니라 설명인 이름
DESCRIPTIVE_RE = re.compile(r"^(?:north korean|chinese|russian|iranian|pro-russian|pro-ukrainian|state[- ]sponsored|"
                            r"unknown|unidentified|financially motivated|nation[- ]state)\b|\b(?:hackers|attackers)$", re.I)
# 여러 소식을 한데 모은 글. 공격 동향의 묶음 기사 판정(is_roundup)에 더해 월간·주간 동향 보고서를 뺀다 —
# 알약·ASEC 월간 보고서 한 편이 그룹 열 개에 같은 권고와 CVE를 붙였다.
DOCS_ROUNDUP_RE = re.compile(r"(?:월간|주간|분기|연간)\s*(?:보안|위협|APT)?\s*(?:동향|리포트|보고서|이슈)|"
                             r"동향\s*(?:보고서|리포트)|주요\s*APT\s*그룹\s*동향|monthly|quarterly|"
                             r"threat (?:landscape|roundup)|year in review|what we missed|\d+h\s*recap", re.I)
MULTI_ENTITY_ARTICLE = 5   # 이름이 이만큼 붙은 기사는 개별 대상의 기사로 보지 않는다
NON_SECURITY_CATEGORIES = {"제품행사", "기타"}


def name_key(name):
    """같은 이름의 표기 차이를 지운 키. "The Gentlemen"="Gentlemen", "APT-43"="APT43", "Shai Hulud"="Shai-Hulud"."""
    key = (name or "").casefold().strip()
    key = re.sub(r"^the\s+", "", key)
    return re.sub(r"[\s\-_.·]+", "", key)


def slugify(name):
    """문서 주소(#docs/<slug>). 화면 제목으로 만든다 — 내부 대표 이름은 MISP 별칭 때문에 다른 이름일 수
    있다(Akira의 대표 이름이 Storm-1567). 표기가 바뀌어 옛 주소로 들어오면 화면이 별칭으로 찾아 넘겨 준다."""
    slug = re.sub(r"[^a-z0-9]+", "-", (name or "").casefold()).strip("-")
    return slug or "doc-" + hashlib.sha1(name_key(name).encode("utf-8")).hexdigest()[:8]


def _now(now=None):
    return now or datetime.now(timezone.utc)


def _date(event):
    return (event.get("published_at") or event.get("fetched_at") or "")[:10]


def _load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def load_curation(path=None):
    data = _load_json(path or CURATION_FILE)
    return {
        "aliases": {name_key(k): str(v) for k, v in (data.get("aliases") or {}).items()},
        "exclude": {name_key(name) for name in data.get("exclude") or []},
        "display": {name_key(k): str(v) for k, v in (data.get("display") or {}).items()},
        "types": {name_key(k): str(v) for k, v in (data.get("types") or {}).items() if v in TYPE_LABELS},
        "korean": {name_key(k): [str(x) for x in v] for k, v in (data.get("korean") or {}).items()},
        "leaf": {name_key(k): str(v) for k, v in (data.get("leaf") or {}).items()},
        "country": {name_key(k): str(v).upper() for k, v in (data.get("country") or {}).items()},
        "pin": {name_key(name) for name in data.get("pin") or []},
    }


def _clean_name(value):
    name = common_utils.clean_text(ALIAS_RE.sub(" ", value or "")).strip(" .-–—'\"“”‘’")
    return re.sub(r"\s+", " ", name)


def _valid(name, excluded):
    if not name or len(name) < 2 or len(name) > 40 or not re.search(r"[A-Za-z가-힣]", name):
        return False
    return (name.casefold() not in excluded and name_key(name) not in excluded
            and not GENERIC_NAME_RE.search(name) and not DESCRIPTIVE_RE.search(name))


def _chunks(raw):
    """쉼표·세미콜론으로 나눈다. 괄호 안의 쉼표는 별칭 목록이라 나누지 않는다."""
    parts, start, depth = [], 0, 0
    text = raw or ""
    for index, char in enumerate(text):
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and char in ",;·":
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    out = []
    for part in parts:
        out.extend(piece for piece in re.split(r"\s+and\s+(?![^()]*\))", part) if piece.strip())
    return out


def split_names(raw, excluded=EXCLUDED):
    """기사 필드의 이름을 [(이름, [별칭…]), …]로 나눈다.

    "Royal (BlackSuit)", "BlackCat/ALPHV"처럼 괄호·빗금으로 붙은 이름은 앞 이름의 별칭이다.
    쉼표로 나열된 이름("Qilin, Akira")은 서로 다른 대상이다.
    """
    result = []
    for chunk in _chunks(raw):
        inner = [_clean_name(item) for alias in PAREN_RE.findall(chunk) for item in SPLIT_RE.split(alias)]
        heads = [_clean_name(item) for item in SLASH_RE.split(PAREN_RE.sub(" ", chunk))]
        names = [name for name in heads + inner if _valid(name, excluded)]
        if names:
            result.append((names[0], names[1:]))
    return result


class Resolver:
    """이름 → 문서 하나의 키. 같은 대상의 다른 이름을 한 키로 모은다."""

    def __init__(self, aliases, profiles, curation):
        self.aliases = {}
        for alias, name in (aliases or {}).items():
            self.aliases.setdefault(name_key(alias), name)
        self.official = {}
        for name in list((aliases or {}).values()) + list(profiles or {}):
            self.official.setdefault(name_key(name), name)
        self.curated = curation.get("aliases") or {}

    def canonical(self, name):
        stripped = SUFFIX_RE.sub("", name).strip() or name
        for candidate in (name_key(name), name_key(stripped)):
            if candidate in self.curated:
                return self.curated[candidate]
            # 다른 그룹의 별칭 목록에 들어 있어도, 그 자체로 MISP 공식 명칭이면 따로 둔다
            # (MISP는 Andariel·Bluenoroff를 Lazarus Group 별칭에도 넣었다).
            if candidate in self.official:
                return self.official[candidate]
            if candidate in self.aliases:
                return self.aliases[candidate]
            if candidate + "group" in self.official:
                return self.official[candidate + "group"]
        return stripped

    def is_official(self, name):
        return name_key(name) in self.official


def mine_korean_names(events, resolver=None):
    """한국어 기사의 "김수키(Kimsuky)" 같은 표기에서 한국어 이름을 모은다.

    영문 이름의 단어 수만큼 앞의 한국어 단어를 가져온다("스캐터드 스파이더(Scattered Spider)").
    두 번 이상 나온 표기만 쓴다.
    """
    pairs = defaultdict(Counter)
    for event in events:
        text = (event.get("title") or "") + " " + (event.get("ai_summary") or "")
        for korean, english in KOREAN_PAIR_RE.findall(text):
            words = english.split()
            tokens = korean.split()[-len(words):]
            if not tokens or all(token in KOREAN_STOPWORDS for token in tokens):
                continue
            if tokens[-1] in KOREAN_STOPWORDS and len(tokens) == 1:
                continue
            pairs[english.strip().casefold()][" ".join(tokens)] += 1
    out = defaultdict(Counter)
    for english, counter in pairs.items():
        # "Lazarus"→"Lazarus Group"처럼 같은 이름의 긴 표기로만 합친다. 별칭으로 합치면
        # "페이머스 촐리마(Famous Chollima)"가 WageMole의 한국어 이름이 됐다.
        target = resolver.canonical(english) if resolver else english
        own, other = name_key(english), name_key(target)
        if not (other.startswith(own) or own.startswith(other)):
            target = english
        out[name_key(target)].update(counter)
    candidates = {name for counter in out.values() for name, count in counter.items() if count >= 2}
    usage = Counter()
    for event in events:
        text = _blob(event)
        if re.search(r"[가-힣]", text):
            usage.update(name for name in candidates if name in text)
    for key, counter in out.items():
        for name in list(counter):
            if usage[name] > counter[name] * KOREAN_GENERIC_RATIO:
                del counter[name]
    return {key: [name for name, count in counter.most_common(3) if count >= 2] for key, counter in out.items()}


def _name_pattern(names):
    alternatives = []
    for name in sorted({n for n in names if n}, key=len, reverse=True):
        escaped = re.escape(name)
        if re.search(r"[가-힣]", name):
            alternatives.append(r"(?<![가-힣])" + escaped)
        else:
            alternatives.append(r"(?<![A-Za-z0-9])" + escaped + r"(?![A-Za-z0-9])")
    return re.compile("|".join(alternatives), re.I) if alternatives else None


def _blob(event):
    return (event.get("title") or "") + " " + (event.get("ai_summary") or "")


def curated(mapping, entity, display=""):
    for key in [entity.key, name_key(display)] + [name_key(name) for name in entity.variants]:
        if key in mapping:
            return mapping[key]
    return None


class Entity:
    def __init__(self, key):
        self.key = key
        self.canonical = ""
        self.variants = Counter()
        self.aliases = set()
        self.kinds = Counter()
        self.articles = {}
        self.korean = []

    @property
    def names(self):
        return [self.canonical] + list(self.variants) + sorted(self.aliases) + self.korean

    def display(self, curation):
        override = curated(curation["display"], self)
        if override:
            return override
        # 제목에 "랜섬웨어"를 붙이지 않는다: "Lynx ransomware" → "Lynx"
        counts = Counter()
        for name, count in self.variants.items():
            short = re.sub(r"\s+ransomware$", "", name, flags=re.I)
            counts[short if len(short) >= 2 else name] += count
        def rank(item):
            name, count = item
            mixed = name != name.upper() and name != name.lower()
            return (count, mixed, name == self.canonical)
        return max(counts.items(), key=rank)[0] if counts else self.canonical


def skip_article(event):
    """대상별 기사로 세지 않을 글: 묶음 기사, 월간·주간 동향 보고서, 제품·행사 소식."""
    title = event.get("title") or ""
    return bool(is_roundup(event) or DOCS_ROUNDUP_RE.search(title)
                or event.get("category") in NON_SECURITY_CATEGORIES)


MALWARE_SUFFIX_RE = re.compile(r"\s+(?:stealer|rat|loader|botnet|backdoor|malware|trojan)$", re.I)


def collect(events, resolver, curation):
    """기사 → 대상별 기사 묶음."""
    excluded = EXCLUDED | curation["exclude"]
    entities = {}

    def add(name, kind, event, aliases=()):
        canonical = resolver.canonical(name)
        key = name_key(canonical)
        if key in excluded or not key:
            return
        entity = entities.setdefault(key, Entity(key))
        entity.canonical = entity.canonical or canonical
        entity.variants[name] += 1
        entity.aliases.update(alias for alias in aliases if name_key(alias) != key)
        entity.kinds[kind] += 1
        entity.articles[event["url"]] = event

    for event in events:
        if not event.get("url") or skip_article(event):
            continue
        parsed = [(field, kind, name, aliases)
                  for field, kind in (("threat_actor", "group"), ("malware_family", "malware"))
                  for name, aliases in split_names(event.get(field) or "", excluded)]
        if len({name_key(resolver.canonical(name)) for _, _, name, _ in parsed}) >= MULTI_ENTITY_ARTICLE:
            continue
        for field, kind, name, aliases in parsed:
            own = resolver.canonical(name)
            # "Lazarus Group (TraderTraitor)"의 괄호 속 이름이 따로 있는 MISP 그룹이면 별칭이 아니라
            # 함께 언급된 다른 그룹이다. 별칭으로 붙이면 Lazarus 문서에 TraderTraitor의 한국어 이름이 붙었다.
            separate = [alias for alias in aliases
                        if resolver.is_official(resolver.canonical(alias))
                        and name_key(resolver.canonical(alias)) != name_key(own)]
            add(name, kind, event, [alias for alias in aliases if alias not in separate])
            for alias in separate:
                add(alias, kind, event)

    # "Lumma"와 "Lumma Stealer"처럼 유형 단어만 다른 이름은 한 문서로 합친다.
    for key in list(entities):
        entity = entities.get(key)
        if not entity:
            continue
        base = name_key(MALWARE_SUFFIX_RE.sub("", entity.canonical))
        if base != key and base in entities and len(base) >= 3:
            target = entities[base]
            target.variants.update(entity.variants)
            target.aliases.update(entity.aliases | {entity.canonical})
            target.kinds.update(entity.kinds)
            target.articles.update(entity.articles)
            del entities[key]
    return entities


def focal_articles(entity):
    """이름(한국어 이름 포함)이 제목이나 요약에 나오는 기사. 필드에만 이름이 있는 기사는
    지나가며 언급한 글이 많았다 — Lazarus 문서에 보안 업체 제품 소개가 섞였다."""
    pattern = _name_pattern(entity.names)
    events = sorted(entity.articles.values(), key=_date, reverse=True)
    return [event for event in events if pattern and pattern.search(_blob(event))]


def eligible(entity, focal, pinned=False):
    """문서를 만들 대상. 운영자가 고정한 대상(pin)은 이름이 나온 기사가 한 건만 있어도 만든다 —
    APT37·Andariel처럼 국내에서 꼭 찾는 그룹이 조용한 달에 사라지면 안 된다."""
    if pinned:
        return len(focal) >= 1
    sources = {event.get("source") for event in focal}
    return len(focal) >= MIN_ARTICLES and len(sources) >= MIN_SOURCES


def _ro(word):
    """조사 '로/으로'. 받침이 있으면 '으로'(ㄹ 받침은 '로')."""
    word = re.sub(r"\s*\([^)]*\)\s*$", "", word).rstrip()
    last = word[-1:]
    if "가" <= last <= "힣" and (ord(last) - 0xAC00) % 28 not in (0, 8):
        return "으로"
    return "로"


def _vote(texts, words, minimum):
    counts = Counter()
    for text in texts:
        for key, regex in words.items():
            if re.search(regex, text, re.I):
                counts[key] += 1
    return counts


def infer_country(entity, profile, display, focal_events, curation):
    """배후 국가와 근거. MISP Galaxy → 보안 업체 명명 규칙 → 기사 표현("China-linked") 순서로 본다."""
    code = curated(curation["country"], entity, display)
    if code is not None:
        return (code, "운영자 지정") if code else ("", "")
    if profile.get("country"):
        return profile["country"], "MISP Galaxy"
    for regex, code, basis in NAMING_RULES:
        for name in [display, entity.canonical] + list(entity.variants):
            if re.search(regex, name):
                return code, basis
    counts, mentioned = Counter(), 0
    for event in focal_events:
        text = _blob(event)
        hits = {code for code, words in COUNTRY_TEXT.items()
                if re.search(r"(?:" + words + r")" + ATTRIBUTION_CONTEXT, text, re.I)}
        hits |= {code for code, words in AGENCY_TEXT.items() if re.search(words, text)}
        if hits:
            mentioned += 1
            counts.update(hits)
    if counts:
        code, count = counts.most_common(1)[0]
        if count >= 2 and count * 10 >= mentioned * 6 and count * 10 >= len(focal_events) * 3:
            return code, "기사 {}건 중 {}건이 {} 연계로 설명".format(len(focal_events), count, COUNTRY_LABELS[code])
    return "", ""


def _adjacent_types(entity, focal_events):
    """이름 바로 옆의 유형 표현("Akira 랜섬웨어", "ransomware group Qilin")이 나온 기사 수."""
    pattern = _name_pattern(entity.names)
    adjacent = Counter()
    if not pattern:
        return adjacent
    for event in focal_events:
        text = _blob(event)
        for key, words in TYPE_WORDS.items():
            near = r"(?:{0})\W{{0,3}}(?:{1})|(?:{1})\W{{0,3}}(?:{0})".format(pattern.pattern, words)
            if re.search(near, text, re.I):
                adjacent[key] += 1
    return adjacent


def infer_type(entity, display, curation, known, focal_events):
    """악성코드 유형과 그 근거.

    그룹 이름으로 더 많이 쓰인 대상은 기사에 이름 바로 옆 유형 표현이 여러 번 나와야 유형을 붙인다.
    MISP 랜섬웨어 목록만 보고 ShinyHunters(데이터 탈취·협박 조직)를 랜섬웨어로 분류했었다.
    """
    chosen = curated(curation["types"], entity, display)
    if chosen:
        return chosen, "운영자 지정"
    if entity.key in {name_key(name) for name in TOOL_NAMES}:
        return "tool", "공개·상용 도구"
    names = [display, entity.canonical] + list(entity.variants)
    for name in names:
        for regex, key in NAME_SUFFIX_TYPES:
            # 앞에 두 글자 이상 붙은 경우만 — "TZRat"은 RAT, "RAT" 혼자는 이름이 아니다.
            if re.search(r"^\S.+" + regex, name, re.I):
                return key, "이름({})".format(name)
    group_first = entity.kinds["group"] > entity.kinds["malware"]
    adjacent = _adjacent_types(entity, focal_events)
    if adjacent:
        key, count = adjacent.most_common(1)[0]
        if count >= 2 and count * 5 >= len(focal_events):
            label = TYPE_LABELS[key]
            return key, "기사 {}건 중 {}건이 '{}'{} 설명".format(len(focal_events), count, label, _ro(label))
    if group_first:
        return "", ""
    if any(known.get(name.casefold()) == "ransomware" for name in names):
        return "ransomware", "MISP Galaxy 랜섬웨어 목록"
    counts = _vote([_blob(event) for event in focal_events], TYPE_WORDS, 1)
    if counts:
        key, count = counts.most_common(1)[0]
        if count >= 2 and count * 2 >= len(focal_events):
            return key, "기사 {}건 중 {}건에 '{}' 언급".format(len(focal_events), count, TYPE_LABELS[key])
    return "other", ""


def group_leaf(entity, country, malware_type, focal_events, display, curation, synonyms=()):
    """공격 그룹 트리의 위치와 근거. 핵티비스트·스파이웨어 업체는 출신 국가가 있어도 그쪽에 둔다
    (MISP의 country는 배후가 아니라 출신인 경우가 있다 — 벨라루스 핵티비스트 Cyber Partisans)."""
    leaf = curated(curation["leaf"], entity, display)
    if leaf:
        return "groups/" + leaf, "운영자 지정"
    names = [display, entity.canonical] + list(entity.variants)
    counts = _vote([_blob(event) for event in focal_events], CRIME_TEXT, 1)

    def by_text(key):
        count = counts.get(key, 0)
        label = CRIME_LABELS[key]
        return count >= 2 and count * 2 >= len(focal_events), "기사 {}건 중 {}건이 '{}'{} 설명".format(
            len(focal_events), count, label, _ro(label))

    for rules, key, leaf in ((HACKTIVIST_RULES, "hacktivist", "groups/hacktivist"),
                             (SPYWARE_RULES, "spyware_vendor", "groups/spyware")):
        for regex, basis in rules:
            if any(re.search(regex, name) for name in names):
                return leaf, basis
        matched, basis = by_text(key)
        if matched:
            return leaf, basis
    if malware_type == "ransomware":
        return "groups/crime/ransomware", ""
    if country:
        return STATE_LEAVES.get(country, "groups/state/other"), ""
    for regex, basis in CRIME_RULES:
        if any(re.search(regex, name) for name in names):
            return "groups/crime/other", basis
    if not any(TRACKING_RE.match(name) for name in [display, entity.canonical]):
        matched, basis = by_text("extortion")
        if matched:
            return "groups/crime/extortion", basis
    # MISP 별칭에 보안 업체의 범죄 조직 이름이 있으면 범죄 조직이다(TeamPCP = ALTERED SPIDER).
    for regex, basis in CRIME_RULES:
        alias = next((name for name in synonyms if re.search(regex, name, re.I)), "")
        if alias:
            return "groups/crime/other", "MISP 별칭 {} — {}".format(alias, basis)
    matched, basis = by_text("crime")
    if matched:
        return "groups/crime/other", basis
    return "groups/unknown", ""


def _sentences(text):
    text = common_utils.clean_text(text or "")
    return [part for part in re.split(r"(?<=[.!?。])\s+", text) if part.strip()]


def _clip(sentence, at=0):
    """SUMMARY_CHARS 안으로 줄인다. 이름이 문장 뒤쪽(at)에 있으면 이름이 보이게 앞을 잘라낸다."""
    if len(sentence) <= SUMMARY_CHARS:
        return sentence
    if at < SUMMARY_CHARS // 2:
        return sentence[:SUMMARY_CHARS - 1].rstrip() + "…"
    start = at - SUMMARY_CHARS // 3
    piece = sentence[start:start + SUMMARY_CHARS - 2].strip()
    return "…" + piece + ("…" if start + SUMMARY_CHARS - 2 < len(sentence) else "")


def _first_sentence(text):
    sentences = _sentences(text)
    return _clip(sentences[0]) if sentences else ""


def _row_summary(event, pattern):
    """타임라인 한 줄 요약. 제목에 대상 이름이 없으면 요약에서 이름이 나오는 문장을 보인다 —
    첫 문장만 보이면 왜 이 기사가 이 문서에 있는지 알 수 없었다(문서 231개 중 60개)."""
    sentences = _sentences(event.get("ai_summary"))
    if not sentences:
        return ""
    if pattern and not pattern.search(event.get("title") or ""):
        for sentence in sentences:
            match = pattern.search(sentence)
            if match:
                return _clip(sentence, match.start())
    return _clip(sentences[0])


def _jaccard(a, b):
    return len(a & b) / max(1, len(a | b))


def _timeline_item(event):
    return {"title": common_utils.clean_text(event.get("title")), "url": event.get("url"),
            "source": common_utils.source_label(event.get("source")),
            "domestic": event.get("source") in common_utils.DOMESTIC_SOURCES}


def build_timeline(story, pattern=None):
    """날짜별 한 줄. 큰 사건은 매체 열 곳이 같은 날 같은 내용을 쓴다 — Akira 단속 보도 9건이
    연대기를 다 채웠다. 대표 기사 하나를 보이고 나머지는 같은 날 다른 보도로 접는다.
    대표 기사는 제목에 대상 이름이 나오는 기사 → 국내 매체 → 먼저 온 기사 순서로 고른다."""
    days, order = {}, []
    for event in story:
        day = _date(event)
        if day not in days:
            days[day] = []
            order.append(day)
        days[day].append(event)
    rows = []
    for day in order[:TIMELINE_LIMIT]:
        events = days[day]
        lead = max(events, key=lambda event: (bool(pattern and pattern.search(event.get("title") or "")),
                                               event.get("source") in common_utils.DOMESTIC_SOURCES))
        others = [event for event in events if event is not lead]
        row = {"date": day, **_timeline_item(lead), "summary": _row_summary(lead, pattern)}
        if others:
            row["others"] = [_timeline_item(event) for event in others[:TIMELINE_OTHERS]]
            row["more"] = max(0, len(others) - TIMELINE_OTHERS)
        rows.append(row)
    return rows


def lead_articles(entity, focal_events):
    """대상이 기사의 주인공인 기사: 이름이 제목이나 요약 첫 문장에 나온다.

    요약 뒷부분에만 이름이 나오는 기사는 행사·업계 동향 기사가 많았다 — Lazarus 문서의 맨 위에
    금융보안 행사 기사가 올라왔다.
    """
    pattern = _name_pattern(entity.names)
    if not pattern:
        return []
    return [event for event in focal_events
            if pattern.search(event.get("title") or "")
            or pattern.search((_sentences(event.get("ai_summary")) or [""])[0])]


def _actionability(event):
    """기사 분석 점수. 0점은 실행할 조치가 없는 기사(체포·단속 보도 등)로 권고도 "백신 갱신" 같은
    일반론이었다. 점수가 없는 기사(분석을 거치지 않은 연구 블로그 등)는 1점으로 친다."""
    score = (event.get("analyst_review") or {}).get("actionability")
    if score is None:
        return 1
    return score if isinstance(score, int) else 0


def pick_actions(focal_events, lead_urls=frozenset(), pattern=None):
    """권고 조치. 대상이 주인공인 기사, 구체성(분석 점수), 최신 순으로 고르고 기사 하나가
    목록을 채우지 않게 기사당 개수를 제한한다.

    pattern(대상 이름)을 주면 대상이 주인공인 기사의 권고와 권고문에 이름이 나오는 권고만 받는다.
    지나가며 이름이 나온 기사의 권고는 그 기사의 주제에 대한 것이었다 — LAPSUS 문서에 다른
    랜섬웨어 그룹을 모니터링하라는 권고가 실렸다.
    """
    candidates = []
    for event in focal_events:
        score = _actionability(event)
        if score < ACTIONABLE_MIN:
            continue
        lead = event.get("url") in lead_urls
        for text in event.get("recommended_actions") or []:
            text = common_utils.clean_text(text)
            if text and (pattern is None or lead or pattern.search(text)):
                candidates.append((lead, score, _date(event), text, event))
    candidates.sort(key=lambda row: row[:3], reverse=True)
    picked, seen, per_article = [], [], Counter()
    for _lead, score, date, text, event in candidates:
        tokens = set(TOKEN_RE.findall(text.casefold()))
        if per_article[event.get("url")] >= ACTIONS_PER_ARTICLE or any(_jaccard(tokens, other) >= 0.5 for other in seen):
            continue
        seen.append(tokens)
        per_article[event.get("url")] += 1
        picked.append({"text": text, "url": event.get("url"), "source": common_utils.source_label(event.get("source")),
                       "date": date})
        if len(picked) >= ACTION_LIMIT:
            break
    return picked


def pick_techniques(focal_events):
    counts = Counter()
    for event in focal_events:
        counts.update({str(tid).upper().strip() for tid in event.get("attack_techniques") or []})
    minimum = 2 if len(focal_events) > 3 else 1
    rows = []
    for tid, count in counts.most_common():
        name = common_utils.attack_technique_name(tid)
        if count < minimum or not name:
            continue
        tactics = common_utils.attack_tactics(tid)
        tactic = tactics[0] if tactics else ""
        rows.append({"id": tid, "name": name, "articles": count, "tactic": tactic})
        if len(rows) >= TECHNIQUE_LIMIT:
            break
    order = {stage: index for index, stage in enumerate(common_utils.TACTIC_ORDER)}
    grouped = []
    for tactic in sorted({row["tactic"] for row in rows}, key=lambda stage: order.get(stage, len(order))):
        grouped.append({"tactic": tactic, "label": common_utils.TACTIC_LABELS.get(tactic, "기타"),
                        "items": [{k: row[k] for k in ("id", "name", "articles")}
                                  for row in rows if row["tactic"] == tactic]})
    return grouped


def pick_cves(events, kev_ids):
    counts = Counter()
    for event in events:
        cves = {str(cve).upper() for cve in event.get("cves") or []}
        if 0 < len(cves) <= CVE_PER_ARTICLE_MAX:
            counts.update(cves)
    rows = [{"id": cve, "articles": count, "kev": cve in kev_ids} for cve, count in counts.items()]
    rows.sort(key=lambda row: (row["articles"], row["kev"], row["id"]), reverse=True)
    return rows[:CVE_LIMIT]


def pick_iocs(events, iocs_by_url):
    seen, rows, types = set(), [], Counter()
    for event in sorted(events, key=_date, reverse=True):
        for item in iocs_by_url.get(event.get("url")) or []:
            key = (item.get("type"), item.get("value"))
            if not all(key) or key in seen:
                continue
            seen.add(key)
            types[key[0]] += 1
            if len(rows) < IOC_LIMIT:
                rows.append({"type": key[0], "value": key[1], "url": event.get("url")})
    return {"total": len(seen), "types": dict(types.most_common()), "items": rows}


def _aliases(entity, display, profile, resolver):
    """문서에 실을 다른 이름. MISP 별칭 중 따로 있는 공식 그룹 이름(Andariel 등)은 뺀다."""
    synonyms = [name for name in profile.get("synonyms") or []
                if not resolver.is_official(name) and not re.fullmatch(r"G\d{4}", name)]
    seen, out = {name_key(display)}, []
    for name in list(entity.variants) + [entity.canonical] + sorted(entity.aliases) + synonyms:
        key = name_key(name)
        if key and key not in seen and not DESCRIPTIVE_RE.search(name):
            seen.add(key)
            out.append(name)
    return out[:ALIAS_LIMIT]


def classify(entity, display, profile, curation, known, focal):
    """트리 위치(앞이 주 위치)와 판단 근거."""
    is_group, is_malware = entity.kinds["group"] > 0, entity.kinds["malware"] > 0
    malware_type, type_basis = "", ""
    if is_malware or any(known.get(name.casefold()) == "ransomware" for name in entity.variants):
        malware_type, type_basis = infer_type(entity, display, curation, known, focal)
    country, country_basis, group_basis = "", "", ""
    leaves = []
    # 악성코드 이름으로 훨씬 많이 쓰인 대상(ARTEX 같은 공격 도구)은 그룹 트리에 두지 않는다.
    as_group = is_group and malware_type != "tool" and (
        entity.kinds["group"] * 2 >= entity.kinds["malware"] or malware_type == "ransomware")
    if as_group:
        country, country_basis = infer_country(entity, profile, display, focal, curation)
        leaf, group_basis = group_leaf(entity, country, malware_type, focal, display, curation,
                                       synonyms=profile.get("synonyms") or ())
        leaves.append(leaf)
    if malware_type:
        malware_leaf = TYPE_LEAVES[malware_type]
        if entity.kinds["malware"] >= entity.kinds["group"] or not leaves:
            leaves.insert(0, malware_leaf)
        else:
            leaves.append(malware_leaf)
    return {
        "paths": list(dict.fromkeys(leaves)),
        "country": ({"code": country, "label": COUNTRY_LABELS.get(country, country), "basis": country_basis}
                    if country else None),
        "group_basis": group_basis,
        "type": ({"id": malware_type, "label": TYPE_LABELS[malware_type], "basis": type_basis}
                 if malware_type else None),
        "as_group": as_group,
    }


def build(events, aliases, profiles, known, curation, iocs_by_url=None, kev_ids=None, now=None):
    now = _now(now)
    iocs_by_url = iocs_by_url or {}
    kev_ids = kev_ids or set()
    resolver = Resolver(aliases, profiles, curation)
    entities = collect(events, resolver, curation)
    korean = mine_korean_names(events, resolver)
    for entity in entities.values():
        found = []
        # 한국어 이름은 문서 제목과 같은 이름의 것만 쓴다. 별칭(Famous Chollima)의 한국어 이름을
        # 제목(WageMole) 옆에 붙이면 다른 대상의 이름처럼 읽힌다.
        title_key = name_key(entity.display(curation))
        for name in [entity.canonical] + list(entity.variants):
            key = name_key(name)
            if not (key.startswith(title_key) or title_key.startswith(key)):
                continue
            found.extend(korean.get(key) or [])
            found.extend(korean.get(name_key(resolver.canonical(name))) or [])
        found = (curated(curation["korean"], entity) or []) + found
        entity.korean = list(dict.fromkeys(found))
    focal_by_key = {key: focal_articles(entity) for key, entity in entities.items()}
    chosen = {key: entity for key, entity in entities.items()
              if eligible(entity, focal_by_key[key], bool(curated({k: True for k in curation["pin"]}, entity)))}

    recent_cut = (now - timedelta(days=RECENT_DAYS)).strftime("%Y-%m-%d")
    slugs, pages, index = {}, {}, {}
    url_entities = defaultdict(set)
    for key in chosen:
        for event in focal_by_key[key]:
            url_entities[event["url"]].add(key)

    for key, entity in sorted(chosen.items(), key=lambda kv: -len(focal_by_key[kv[0]])):
        focal = focal_by_key[key]
        lead = lead_articles(entity, focal)
        story = lead if len(lead) >= MIN_ARTICLES else focal
        display = entity.display(curation)
        slug = slugify(display)
        while slug in pages:
            slug += "-2"
        slugs[key] = slug
        profile = (profiles or {}).get(entity.canonical) or {}
        placed = classify(entity, display, profile, curation, known, focal)
        pattern = _name_pattern(entity.names)
        sources = {event.get("source") for event in focal}
        kinds = [kind for kind in ("group", "malware") if entity.kinds[kind]]
        if (placed["type"] or {}).get("id") == "ransomware" and "malware" not in kinds:
            kinds.append("malware")
        if not placed["as_group"] and "group" in kinds and placed["type"]:
            kinds.remove("group")
        if "malware" in kinds and not placed["type"]:
            kinds.remove("malware")
        page = {
            "schema_version": SCHEMA_VERSION,
            "id": slug,
            "title": display,
            "korean": entity.korean[0] if entity.korean else "",
            "kinds": kinds,
            "paths": placed["paths"],
            "facts": {
                "total": len(focal),
                "recent": sum(1 for event in focal if _date(event) >= recent_cut),
                "domestic": sum(1 for event in focal if event.get("source") in common_utils.DOMESTIC_SOURCES),
                "sources": len(sources),
                "first": _date(focal[-1]),
                "last": _date(focal[0]),
            },
            "profile": {
                "aliases": _aliases(entity, display, profile, resolver),
                "korean": entity.korean[:3],
                "country": placed["country"],
                "group_basis": placed["group_basis"],
                "targets": [TARGET_LABELS.get(t.casefold(), t) for t in profile.get("targets") or []],
                "type": placed["type"],
                "refs": [url for url in profile.get("refs") or [] if url.startswith("https://")][:3],
            },
            "timeline": build_timeline(story, pattern),
            "techniques": pick_techniques(focal),
            "cves": pick_cves(focal, kev_ids),
            "iocs": pick_iocs(focal, iocs_by_url),
            "actions": pick_actions(focal, frozenset(event.get("url") for event in lead), pattern),
        }
        page["summary"] = summarize(page)
        pages[slug] = page

    titles = {name_key(page["title"]) for page in pages.values()}
    for page in pages.values():
        own = name_key(page["title"])
        page["profile"]["aliases"] = [name for name in page["profile"]["aliases"]
                                      if name_key(name) == own or name_key(name) not in titles]

    for key, entity in chosen.items():
        slug = slugs[key]
        shared = Counter()
        for event in focal_by_key[key]:
            shared.update(other for other in url_entities[event["url"]] if other != key)
        pages[slug]["related"] = [{"id": slugs[other], "title": pages[slugs[other]]["title"], "shared": count}
                                  for other, count in shared.most_common(RELATED_LIMIT) if count >= 2]
        page = pages[slug]
        index[slug] = {
            "title": page["title"], "korean": page["korean"], "kinds": page["kinds"], "paths": page["paths"],
            "aliases": page["profile"]["aliases"][:ALIAS_LIMIT],
            "total": page["facts"]["total"], "recent": page["facts"]["recent"],
            "domestic": page["facts"]["domestic"], "last": page["facts"]["last"],
            "label": (page["profile"]["type"] or {}).get("label") or (page["profile"]["country"] or {}).get("label") or "",
        }
    return {"tree": _tree(index), "pages": index}, pages


def summarize(page):
    """속성에서 바로 나오는 사실만 문장으로 옮긴다."""
    profile, facts = page["profile"], page["facts"]
    parts = []
    malware_type = (profile.get("type") or {}).get("id")
    if "group" in page["kinds"] and malware_type == "ransomware":
        parts.append("랜섬웨어이자 같은 이름으로 활동하는 운영 조직입니다.")
    elif profile.get("country"):
        parts.append("{} 배후로 알려진 공격 그룹입니다.".format(profile["country"]["label"]))
    elif "group" in page["kinds"]:
        leaf = page["paths"][0] if page["paths"] else ""
        parts.append({
            "groups/crime/extortion": "데이터를 빼돌려 협박하는 범죄 조직으로 분류했습니다.",
            "groups/crime/other": "금전을 노리는 범죄 조직으로 분류했습니다.",
            "groups/hacktivist": "핵티비스트 그룹으로 분류했습니다.",
            "groups/spyware": "상용 스파이웨어를 만드는 업체로 분류했습니다.",
        }.get(leaf, "기사에서 배후가 밝혀지지 않은 공격 그룹입니다."))
    elif malware_type and malware_type != "other":
        parts.append("악성코드 유형은 {}입니다.".format(profile["type"]["label"]))
    else:
        parts.append("유형이 아직 분류되지 않은 악성코드입니다.")
    parts.append("최근 {}일 동안 기사 {}건(출처 {}곳)의 제목·요약에 나왔고, 최근 {}일에는 {}건입니다.".format(
        WINDOW_DAYS, facts["total"], facts["sources"], RECENT_DAYS, facts["recent"]))
    if facts["domestic"]:
        parts.append("국내 매체 기사는 {}건입니다.".format(facts["domestic"]))
    return " ".join(parts)


def _tree(index):
    def node(node_id, label, children):
        built = [node(*child) if len(child) == 3 else node(child[0], child[1], []) for child in children]
        built = [child for child in built if child]
        pages = sorted((slug for slug, page in index.items() if node_id in page["paths"]),
                       key=lambda slug: (-index[slug]["recent"], -index[slug]["total"], index[slug]["title"].casefold()))
        if not built and not pages:
            return None
        count = len({slug for slug, page in index.items()
                     if any(path == node_id or path.startswith(node_id + "/") for path in page["paths"])})
        out = {"id": node_id, "label": label, "count": count}
        if built:
            out["children"] = built
        if pages:
            out["pages"] = pages
        return out
    return [tree for tree in (node(*top) for top in TREE) if tree]


def _kev_ids(events):
    ids = set()
    for event in events:
        cves = event.get("cves") or []
        if event.get("kev") is True and len(cves) == 1:
            ids.add(str(cves[0]).upper())
    return ids


def _ioc_map(events_path, oldest):
    out = {}
    for row in ioc_feed.records(events_path, oldest):
        items = row.get("ioc_article") or row.get("iocs") or []
        out[row.get("url")] = [item for item in items if isinstance(item, dict)
                               and item.get("role") not in source_evidence.CONTEXT_ROLES]
    return out


def publish(data_dir, events_path=None, now=None):
    now = _now(now)
    events_path = Path(events_path or common_utils.DATA_DIR / "events.jsonl")
    if not events_path.is_file():
        return 0
    oldest = now - timedelta(days=WINDOW_DAYS)
    all_events = list(ioc_feed.records(events_path, oldest, include_all=True))
    articles = [event for event in all_events if event.get("ai_summary") or event.get("body_chars")]
    if not articles:
        # 읽은 기사가 없으면 지난 문서를 그대로 둔다 — 아래의 오래된 문서 정리가 전부 지우지 않게.
        return 0
    intel = common_utils._load_intel
    aliases = (intel("threat_actor_aliases") or {}).get("aliases") or {}
    profiles = (intel("threat_actor_profiles") or {}).get("profiles") or {}
    known = dict((intel("known_names") or {}).get("names") or {})
    index, pages = build(articles, aliases, profiles, known, load_curation(),
                         iocs_by_url=_ioc_map(events_path, oldest), kev_ids=_kev_ids(all_events), now=now)
    index.update({"schema_version": SCHEMA_VERSION, "generated_at": now.replace(microsecond=0).isoformat(),
                  "window_days": WINDOW_DAYS, "recent_days": RECENT_DAYS, "articles": len(articles)})
    folder = Path(data_dir) / "docs"
    page_dir = folder / "pages"
    page_dir.mkdir(parents=True, exist_ok=True)
    written = set()
    # 문서마다 생성 시각을 넣지 않는다. 내용이 그대로인 문서까지 매번 커밋되면 저장소가 날마다
    # 수 MB씩 늘어난다. 생성 시각은 index.json 하나에만 둔다.
    for slug, page in pages.items():
        (page_dir / (slug + ".json")).write_text(
            json.dumps(page, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        written.add(slug + ".json")
    for stale in page_dir.glob("*.json"):
        if stale.name not in written:
            stale.unlink()
    target = folder / "index.json"
    temp = target.with_suffix(".tmp")
    temp.write_text(json.dumps(index, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    temp.replace(target)
    return len(pages)
