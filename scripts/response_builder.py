"""조사 결과를 대응 재료로 바꾼다 — 차단 목록과 MDE 고급 헌팅 쿼리.

조사와 대응은 쓰는 사람이 다르고 쓰는 시점이 다르다. 조사 결과(어느 인프라를 쓰는지,
샌드박스에서 무엇을 했는지)는 읽고 판단하는 것이고, 대응은 그걸 차단 목록과 탐지
쿼리로 바꿔 손에 쥐는 것이다. 그래서 화면에서도 나눠 놓는다.

무엇을 만드는가:
    · 차단 후보 — 기사가 IOC로 제시한 도메인·IP·해시. 이건 바로 넣어도 되는 값이다.
    · 확인 후 판단 — 샌드박스가 관측한 통신처럼 정상 서비스가 섞여 있는 값(실측:
      Atomic Stealer 샘플의 관측 통신에 api.snapcraft.io가 있었다). 분리해서 표시한다.
    · MDE 고급 헌팅 쿼리 — 값 기반(IOC가 바뀌면 죽는다)과 행위 기반(기법이 남는 동안
      유효하다)을 구분해 만든다. 값이 없으면 그 쿼리는 아예 만들지 않는다.

왜 KQL인가:
    자산 인벤토리에 EDR 항목이 없어 어떤 제품을 쓰는지 확정할 수 없지만, 이 캠페인
    보고서가 Microsoft 것이고 권고도 Defender 기준이라 MDE 고급 헌팅을 기본으로 둔다.
    다른 SIEM을 쓰면 테이블·필드 이름만 바꾸면 된다(주석에 대응 관계를 적어 둔다).
"""

import ipaddress
import re
import analysis_trace

import artifact_extractor
import common_utils
import pattern_synth
import extension_hunter
import github_hunter
import lure_hunter
import supply_chain_hunter
import vt_hunter
import vuln_hunter
import source_evidence

# 샌드박스 관측 통신에 섞이는 공용 리졸버·정상 서비스. 차단 후보로 올리면 안 된다.
NOISE_IPS = {
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "162.159.36.2", "162.159.46.2",
    "168.63.129.16", "169.254.169.254",
}
NOISE_DOMAIN_RE = re.compile(
    r"(?:^|\.)(?:microsoft\.com|windows\.com|windowsupdate\.com|msftconnecttest\.com|"
    r"msftncsi\.com|snapcraft\.io|ubuntu\.com|canonical\.com|debian\.org|"
    r"digicert\.com|verisign\.com|globalsign\.com|sectigo\.com|letsencrypt\.org|"
    r"google\.com|gstatic\.com|googleapis\.com|apple\.com|icloud\.com|"
    r"cloudflare\.com|akamai\.net|amazonaws\.com|azure\.com|office\.com)$",
    re.I,
)

MAX_VALUES_PER_LIST = 40
MAX_KQL_QUERIES = 10
# 이보다 오래 운영된 도메인은 공격자가 등록한 유포지가 아니라 원래 있던
# 서비스로 본다. 침해돼 유포에 쓰이는 경우가 있지만, 그때도 막을 대상은
# 개별 URL이지 도메인 전체가 아니다.
ESTABLISHED_DOMAIN_DAYS = 365       # 이보다 많으면 아무도 다 안 본다
LOOKBACK = "30d"

# ClickFix 계열 초기 침투 탐지에 쓰는 고정 목록 — 관측값이 아니라 기법 자체다.
UI_PARENTS = ["chrome.exe", "msedge.exe", "firefox.exe", "whale.exe", "iexplore.exe",
              "explorer.exe", "WindowsTerminal.exe", "wt.exe"]
SHELLS = ["powershell.exe", "pwsh.exe", "cmd.exe", "wt.exe", "WindowsTerminal.exe", "mshta.exe"]
DOWNLOAD_MARKERS = ["Invoke-WebRequest", "Invoke-RestMethod", "DownloadString", "DownloadFile",
                    "FromBase64String", "-w hidden", "-WindowStyle Hidden", "-enc ",
                    "EncodedCommand", "curl ", "certutil", "Expand-Archive", "ProgramData"]


def _kql_list(values):
    """KQL dynamic() 리터럴. 큰따옴표만 이스케이프하면 충분하다(값이 경로·해시·도메인)."""
    escaped = ['"{}"'.format(str(value).replace('\\', '\\\\').replace('"', '\\"'))
               for value in values]
    return "dynamic([{}])".format(", ".join(escaped))


def _is_ip(value):
    try:
        ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return False
    return True


def _is_noise_ip(value):
    if value in NOISE_IPS:
        return True
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return True
    return address.is_private or address.is_loopback or address.is_multicast or address.is_reserved


def _collect(block, iocs, text=""):
    """대응에 쓸 값을 모은다. 출처를 구분해 담는다 — 신뢰도가 다르기 때문."""
    references = block.get("source_urls") or []
    reference_hosts = source_evidence.reference_hosts(references)
    iocs, _ = source_evidence.filter_iocs(iocs, references)
    assessments = {i["value"].lower(): i for i in block.get("indicator_assessments") or []}
    def actionable(item):
        assessed = assessments.get(str(item.get("value") or "").lower(), item)
        return assessed.get("role") is None or assessed.get("actionable") is True
    # 원문이 공격자 출발지(중계·익명화망)로 밝힌 주소. 차단 후보는 아니지만 버리지 않고
    # 과거 접속 헌팅 목록으로 넘긴다(실측: 표에 18개가 있었는데 대응 화면에 0건이었다).
    attacker_sources = []
    for item in block.get("indicator_assessments") or []:
        value = str(item.get("value") or "").strip()
        if item.get("role") == "attacker_source" and value and value not in attacker_sources \
                and not (_is_ip(value) and _is_noise_ip(value)):
            attacker_sources.append(value)
    iocs = [i for i in iocs if actionable(i)]
    seeds = [seed for seed in block.get("seeds") or []
             if (seed.get("domain") or seed.get("host") or "").lower() not in reference_hosts
             and actionable({"value": seed.get("domain") or seed.get("host")})]
    malware = block.get("malware") or {}

    # 도메인은 역할별로 나눠 받는다 — 공용 서비스·Tor·유출 사이트를 차단 후보에 섞으면
    # 정상 서비스를 막거나(공용 RPC), 막을 수도 없는 것(.onion)을 목록에 넣게 된다.
    host_roles = lure_hunter.classify_ioc_hosts(iocs, text=text)

    # 목록에 없는 호스트도 나이로 걸러낸다. 조사에서 이미 도메인 나이를 확보하는데
    # 그것을 차단 판정에 쓰지 않아, 10년 된 도메인이 차단 후보로 올라갔다(실측:
    # github.com, 나이 3,572일). 오래 운영된 도메인은 공격자가 만든 것이 아니라
    # 원래 있던 서비스이므로, 아펙스를 막으면 정상 트래픽을 막는다.
    established = set()
    for seed in block.get("seeds") or []:
        age = (seed.get("facts") or {}).get("domain_age_days")
        host = (seed.get("domain") or seed.get("host") or "").lower()
        if host and isinstance(age, int) and age >= ESTABLISHED_DOMAIN_DAYS:
            established.add(host)
    if established:
        moved = [h for h in host_roles["lure"] if h in established]
        for host in moved:
            host_roles["lure"].remove(host)
            if host not in host_roles["public_service"]:
                host_roles["public_service"].append(host)

    # 교차 조회에서 역방향 호스트명이 확인된 IP는 확인 없이 막으면 안 된다. "정상이다"로
    # 단정하지는 않는다 — 공격자도 역방향 DNS를 붙일 수 있다. 다만 실측에서 기사가
    # C2로 지목한 99.84.67.186이 sellingpartnerapi-eu.amazon.com이었고, 그걸 막으면
    # Amazon Selling Partner API가 끊긴다. 차단 후보에서 빼고 별도 목록으로 올린다.
    named_ips = {}
    for entry in ((block.get("intel") or {}).get("named_ips") or []):
        ip = str(entry.get("ip") or "").strip()
        if ip:
            named_ips[ip] = entry

    ioc_domains, ioc_ips, ioc_hashes = [], [], []
    for ioc in iocs or []:
        kind = (ioc.get("type") or "").lower()
        value = (ioc.get("value") or "").strip()
        if not value:
            continue
        if kind in ("sha256", "sha1", "md5"):
            if value.lower() not in ioc_hashes:
                ioc_hashes.append(value.lower())
        elif kind in ("domain", "url"):
            host = common_utils.host_from_indicator(value)
            if host and host not in reference_hosts and not NOISE_DOMAIN_RE.search(host) and not common_utils.is_benign_ioc("domain", host):
                if host in host_roles["lure"] and host not in ioc_domains:
                    ioc_domains.append(host)
        elif kind in ("ip", "ipv4", "ip-dst", "ip-src"):
            if not _is_noise_ip(value) and value not in ioc_ips and value not in named_ips:
                ioc_ips.append(value)

    # 페이지를 호스팅한 IP는 공유 인프라일 수 있으므로 기사 IOC와 같은 급으로 차단하지 않는다.
    shared_hosting = []
    for seed in seeds:
        # 공용 서비스로 판정된 도메인의 호스팅 IP는 그 서비스의 IP다 — 막으면 도메인을
        # 막는 것과 같다(실측: github.com은 차단 금지로 옮겼는데 140.82.113.6은 차단
        # 후보에 남아 있었다).
        seed_host = (seed.get("domain") or seed.get("host") or "").lower()
        if seed_host and seed_host in host_roles["public_service"]:
            if seed.get("ip") and not _is_noise_ip(seed["ip"]):
                shared_hosting.append("{} ({} — {} 호스팅)".format(
                    seed["ip"], seed.get("asnname") or "?", seed_host))
            continue
        if seed.get("ip") and not _is_noise_ip(seed["ip"]) and seed["ip"] not in ioc_ips:
            shared_hosting.append("{} ({} 호스팅, 차단 전 전용 여부 확인)".format(
                seed["ip"], seed.get("asnname") or seed_host or "?"))

    # 샌드박스 관측값 — 정상 서비스가 섞이므로 따로 담는다.
    observed_hosts, observed_ips, artifacts = [], [], []
    for file_entry in malware.get("files") or []:
        behaviour = file_entry.get("behaviour") or {}
        # 해석 단계에서 샌드박스 환경 통신을 걷어낸 목록을 쓴다 — 원본 dns 목록을 그대로
        # 쓰면 OS 업데이트·인증서 검사 도메인이 차단 후보로 올라간다.
        view = file_entry.get("interpreted") or {}
        hosts = view.get("hosts") if view else behaviour.get("dns")
        for host in hosts or []:
            host = str(host).strip().lower()
            if host and host not in observed_hosts and host not in ioc_domains:
                observed_hosts.append(host)
        for entry in behaviour.get("ip_traffic") or []:
            ip, _, port = str(entry).partition(":")
            if port == "53" or _is_noise_ip(ip):
                continue
            if ip not in observed_ips and ip not in ioc_ips:
                observed_ips.append(ip)
        for path in (behaviour.get("files_dropped") or []) + (behaviour.get("files_written") or []):
            name = str(path).replace("/", "\\").rsplit("\\", 1)[-1].strip()
            if 4 < len(name) < 60 and name not in artifacts:
                artifacts.append(name)
        for key in behaviour.get("registry") or []:
            name = str(key).replace("/", "\\").rsplit("\\", 1)[-1].strip()
            if 4 < len(name) < 60 and name not in artifacts:
                artifacts.append(name)

    # 값 하나하나가 왜 이 버킷에 있는지 — 역할 분류는 지금까지 버킷 정렬에만 쓰이고
    # 버려졌다. 부가 딕셔너리로 남겨 두면(기존 리스트 모양은 안 바꾸고) 대응 문구가
    # "이 URL은 이런 근거로 이 역할이다"까지 좁힐 수 있고, 화면에서 값 단위로 왜
    # 여기 있는지 되짚을 수 있다.
    provenance = {}
    for value in ioc_domains:
        provenance[value] = {"role": "lure", "bucket": "domains"}
    for value in ioc_ips:
        provenance[value] = {"role": "lure", "bucket": "ips"}
    for value in ioc_hashes:
        provenance[value] = {"role": "hash", "bucket": "hashes"}
    for value in host_roles["public_service"]:
        provenance[value] = {"role": "public_service", "bucket": "public_service"}
    for value in host_roles["leak_site"]:
        provenance[value] = {"role": "leak_site", "bucket": "leak_site"}
    for value in host_roles["tor"]:
        provenance[value] = {"role": "tor", "bucket": "tor"}
    for ip in named_ips:
        provenance[ip] = {"role": "named_ip", "bucket": "named_ips"}
    for value in observed_hosts:
        provenance[value] = {"role": "observed", "bucket": "observed_hosts"}
    for value in observed_ips:
        provenance[value] = {"role": "observed", "bucket": "observed_ips"}
    for value in attacker_sources:
        provenance[value] = {"role": "attacker_source", "bucket": "attacker_sources"}

    return {
        "named_ips": ["{} ({})".format(
            ip, ", ".join((entry.get("hostnames") or [])[:3]) or entry.get("asn") or "?")
            for ip, entry in list(named_ips.items())[:MAX_VALUES_PER_LIST]],
        "public_service": host_roles["public_service"][:MAX_VALUES_PER_LIST],
        "leak_site": host_roles["leak_site"][:MAX_VALUES_PER_LIST],
        "tor": host_roles["tor"][:MAX_VALUES_PER_LIST],
        "shared_hosting": shared_hosting[:10],
        "domains": ioc_domains[:MAX_VALUES_PER_LIST],
        "ips": ioc_ips[:MAX_VALUES_PER_LIST],
        "hashes": ioc_hashes[:MAX_VALUES_PER_LIST],
        "observed_hosts": observed_hosts[:MAX_VALUES_PER_LIST],
        "observed_ips": observed_ips[:MAX_VALUES_PER_LIST],
        "attacker_sources": attacker_sources[:MAX_VALUES_PER_LIST],
        "artifacts": artifacts[:20],
        # 요청 경로(/api/v1/agent/)와 원문이 지목한 웹 요청 파일(admin777111777.php)을
        # 같은 헌팅 쿼리로 본다 — 둘 다 "이 주소로의 요청"을 찾는 것이다.
        "url_paths": list(dict.fromkeys(
            [str(path).strip().strip("/") or str(path).strip()
             for path in ((block.get("targets") or {}).get("url_paths") or []) if str(path).strip()]
            + lure_hunter.web_files_from(block.get("targets"))))[:MAX_VALUES_PER_LIST],
        "provenance": provenance,
    }


def _kql_queries(values, primary):
    """값이 있는 것만 만든다. 값 기반/행위 기반을 구분해 표시한다."""
    queries = []

    if values["domains"] or values["ips"]:
        conditions = []
        header = []
        if values["domains"]:
            header.append("let campaignDomains = {};".format(_kql_list(values["domains"])))
            conditions.append("RemoteUrl has_any (campaignDomains)")
        if values["ips"]:
            header.append("let campaignIPs = {};".format(_kql_list(values["ips"])))
            conditions.append("RemoteIP in (campaignIPs)")
        queries.append({
            "name": "캠페인 인프라와의 통신",
            "durable": False,
            "note": "IOC 기반 통신 후보입니다. 접속만으로 악성코드 실행·감염을 확정하지 "
                    "말고 프로세스 실행·다운로드·인증 로그를 대조한 뒤 격리 여부를 판단합니다.",
            "query": "\n".join(header + [
                "DeviceNetworkEvents",
                "| where Timestamp > ago({})".format(LOOKBACK),
                "| where {}".format(" or ".join(conditions)),
                "| project Timestamp, DeviceName, InitiatingProcessFileName,",
                "          InitiatingProcessCommandLine, RemoteUrl, RemoteIP, RemotePort",
                "| order by Timestamp desc",
            ]),
        })

    source_ips = [value for value in values.get("attacker_sources") or [] if _is_ip(value)]
    if source_ips:
        queries.append({
            "name": "공격자 출발지 IP의 과거 접속",
            "durable": False,
            "note": "원문이 공격자 출발지(중계·익명화망)로 밝힌 주소에서 들어온 연결·로그온을 "
                    "찾습니다. 인터넷에 노출된 서버·장비(VPN·웹 서버)는 MDE 밖일 수 있어 0건이어도 "
                    "부재의 증거가 아닙니다 — 방화벽·VPN·WAF 접속 기록과 함께 대조합니다.",
            "query": "\n".join([
                "let sourceIPs = {};".format(_kql_list(source_ips)),
                "union",
                "  (DeviceNetworkEvents | where Timestamp > ago({})".format(LOOKBACK),
                "   | where RemoteIP in (sourceIPs)",
                '   | project Timestamp, DeviceName, Kind = "연결", RemoteIP, ActionType,',
                "             InitiatingProcessFileName),",
                "  (DeviceLogonEvents | where Timestamp > ago({})".format(LOOKBACK),
                "   | where RemoteIP in (sourceIPs)",
                '   | project Timestamp, DeviceName, Kind = "로그온", RemoteIP, ActionType,',
                "             InitiatingProcessFileName = AccountName)",
                "| order by Timestamp desc",
            ]),
        })

    if values.get("url_paths"):
        # 원문이 "이 경로로의 요청을 보라"고 짚은 값(예: /api/v1/agent/). 호스트가 아니라
        # 차단 목록에는 못 넣지만 헌팅에는 그대로 쓴다.
        queries.append({
            "name": "원문이 지목한 요청 경로·파일",
            "durable": False,
            "note": "원문에 나온 URL 경로를 찾습니다. HTTPS 통신은 MDE RemoteUrl에 경로가 남지 "
                    "않을 수 있어 0건이어도 부재의 증거가 아닙니다 — 프록시·WAF 로그의 요청 "
                    "경로와 함께 대조합니다.",
            "query": "\n".join([
                "let campaignPaths = {};".format(_kql_list(values["url_paths"])),
                "DeviceNetworkEvents",
                "| where Timestamp > ago({})".format(LOOKBACK),
                "| where RemoteUrl has_any (campaignPaths)",
                "| project Timestamp, DeviceName, InitiatingProcessFileName,",
                "          InitiatingProcessCommandLine, RemoteUrl, RemoteIP, RemotePort",
                "| order by Timestamp desc",
            ]),
        })

    if values["hashes"]:
        hash_condition = " or ".join("{} in~ (campaignHashes)".format(column) for length, column in
                                    ((32, "MD5"), (40, "SHA1"), (64, "SHA256"))
                                    if any(len(value) == length for value in values["hashes"]))
        queries.append({
            "name": "캠페인 파일이 단말에 있었는지",
            "durable": False,
            "note": "해시 알고리즘별로 조회합니다. 패키지 아카이브 해시는 압축 해제된 JS 파일의 "
                    "해시와 다릅니다. 배포 객체·캐시를 대조하고, 파일 존재만으로 실행을 확정하지 않습니다.",
            "query": "\n".join([
                "let campaignHashes = {};".format(_kql_list(values["hashes"])),
                "union",
                "  (DeviceFileEvents",
                "   | where Timestamp > ago({}) | where {}".format(LOOKBACK, hash_condition),
                "   | project Timestamp, DeviceName, Action = ActionType, FileName, FolderPath,",
                "             SHA1, SHA256, InitiatingProcessFileName),",
                "  (DeviceProcessEvents",
                "   | where Timestamp > ago({}) | where {}".format(LOOKBACK, hash_condition),
                '   | project Timestamp, DeviceName, Action = "ProcessCreated", FileName, FolderPath,',
                "             SHA1, SHA256, InitiatingProcessFileName)",
                "| order by Timestamp desc",
            ]),
        })

    if values["observed_hosts"] or values["observed_ips"]:
        conditions, header = [], []
        if values["observed_hosts"]:
            header.append("let observedHosts = {};".format(_kql_list(values["observed_hosts"])))
            conditions.append("RemoteUrl has_any (observedHosts)")
        if values["observed_ips"]:
            header.append("let observedIPs = {};".format(_kql_list(values["observed_ips"])))
            conditions.append("RemoteIP in (observedIPs)")
        queries.append({
            "name": "샌드박스가 관측한 통신처 (확인 후 사용)",
            "durable": False,
            "note": "샌드박스 실행 중 관측된 목적지라 정상 서비스가 섞여 있을 수 있다. 차단 "
                    "목록에 바로 넣지 말고 이 쿼리로 사내 통신 실태를 먼저 확인한다.",
            "query": "\n".join(header + [
                "DeviceNetworkEvents",
                "| where Timestamp > ago({})".format(LOOKBACK),
                "| where {}".format(" or ".join(conditions)),
                "| summarize Devices = dcount(DeviceName), Hits = count(),",
                "            SampleProcess = any(InitiatingProcessFileName)",
                "          by RemoteUrl, RemoteIP",
                "| order by Hits desc",
            ]),
        })

    if values["artifacts"]:
        queries.append({
            "name": "관측된 파일·레지스트리 흔적",
            "durable": False,
            "note": "샌드박스가 만든 파일 이름과 레지스트리 값 이름이다. 이름을 그대로 쓰는 "
                    "변종에 걸린다.",
            "query": "\n".join([
                "let artifacts = {};".format(_kql_list(values["artifacts"])),
                "union",
                "  (DeviceFileEvents",
                "   | where Timestamp > ago({}) | where FileName has_any (artifacts)".format(LOOKBACK),
                "   | project Timestamp, DeviceName, Table = \"File\", Name = FileName, FolderPath,",
                "             InitiatingProcessFileName),",
                "  (DeviceRegistryEvents",
                "   | where Timestamp > ago({})".format(LOOKBACK),
                "   | where RegistryKey has_any (artifacts) or RegistryValueName has_any (artifacts)",
                "   | project Timestamp, DeviceName, Table = \"Registry\", Name = RegistryValueName,",
                "             FolderPath = RegistryKey, InitiatingProcessFileName)",
                "| order by Timestamp desc",
            ]),
        })

    # 행위 기반 — 값이 바뀌어도 남는다. 사용자 행위 기반 사건에서 특히 중요하다.
    if primary == "user_action":
        queries.append({
            "name": "브라우저에서 터미널로 이어지는 명령 실행 (행위 기반)",
            "durable": True,
            "note": "ClickFix 계열의 초기 침투 형태 자체를 본다 — 도메인·해시가 바뀌어도 "
                    "유효하다. 개발자가 설치 스니펫을 붙여넣는 정상 작업도 걸리니, 먼저 "
                    "1~2주 돌려 사내 정상 패턴을 예외 처리한 뒤 알림으로 올린다.",
            "query": "\n".join([
                "let uiParents = {};".format(_kql_list(UI_PARENTS)),
                "let shells = {};".format(_kql_list(SHELLS)),
                "let markers = {};".format(_kql_list(DOWNLOAD_MARKERS)),
                "DeviceProcessEvents",
                "| where Timestamp > ago({})".format(LOOKBACK),
                "| where InitiatingProcessFileName in~ (uiParents)",
                "| where FileName in~ (shells)",
                "| where ProcessCommandLine has_any (markers)",
                "| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,",
                "          FileName, ProcessCommandLine",
                "| order by Timestamp desc",
            ]),
        })

    return queries


@analysis_trace.step("확인된 지표로 대응 쿼리·목록 구성", "actions", inputs=("iocs", "primary", "text"))
def build(block, iocs, primary="", text=""):
    """대응 섹션. 만들 게 없으면 None.

    IOC 목록만 쓰면 대부분의 기사에서 아무것도 못 만든다(실측 31건 중 25건이 IOC 0건).
    분석 본문에 남아 있는 구체값(파일명·확장자·경로·레지스트리)과 문장으로 서술된
    행위(섀도 복사본 삭제, Defender 제외 추가 등)까지 재료로 쓴다.
    """
    values = _collect(block or {}, iocs, text=text)
    found = artifact_extractor.extract(text)
    if not artifact_extractor.has_enough_material(found):
        found = {key: ([] if isinstance(value, list) else value) for key, value in found.items()}
    queries = _kql_queries(values, primary) + artifact_extractor.kql_from_artifacts(found)

    # 이름이 같은 쿼리는 하나만 남기고, 개수는 사람이 훑을 수 있는 선에서 자른다.
    seen, deduped = set(), []
    for query in queries:
        if query["name"] in seen:
            continue
        seen.add(query["name"])
        deduped.append(query)
    queries = deduped[:MAX_KQL_QUERIES]

    blocklists = []
    if values["domains"]:
        blocklists.append({
            "label": "차단 후보 — 도메인",
            "note": "기사가 IOC로 제시한 것과 조사에서 응답을 감춘 것으로 확인된 호스트다. "
                    "출처와 악성 근거·공유 서비스 영향을 확인한 뒤 차단 여부를 결정한다.",
            "values": values["domains"],
        })
    if values["ips"]:
        blocklists.append({
            "label": "차단 후보 — IP",
            "note": "유포지가 실제로 올라가 있던 IP다. 공유 호스팅이면 정상 사이트가 같은 IP에 "
                    "있을 수 있으니, 도메인 차단을 우선하고 IP는 함께 쓸 때만 막는다.",
            "values": values["ips"],
        })
    if values.get("attacker_sources"):
        blocklists.append({
            "label": "헌팅 대상 — 공격자 출발지(중계·익명화망)",
            "note": "원문이 공격자가 접속해 온 출발지로 밝힌 주소다. 주거용 프록시·중계망은 "
                    "다른 사용자와 공유되고 자주 바뀌어 상시 차단 효과가 짧다 — 지난 VPN·웹·"
                    "인증 로그에서 이 주소의 접속을 먼저 찾고, 차단은 단기·임시로만 건다.",
            "values": values["attacker_sources"],
        })
    if values["named_ips"]:
        blocklists.append({
            "label": "차단 전 확인 — 운영 중인 서비스로 보이는 IP",
            "note": "역방향 호스트명이 붙어 있어 공격자가 급히 띄운 서버가 아니라 운영 중인 "
                    "서비스로 보인다. 기사가 C2로 지목했더라도 그 호스트명이 무엇인지 먼저 "
                    "확인한다 — 확인 없이 막으면 정상 API가 끊긴다.",
            "values": values["named_ips"],
        })
    if values["hashes"]:
        blocklists.append({
            "label": "차단 후보 — 파일 해시(SHA-256)",
            "note": "게이트웨이 AV·EDR 차단 목록과 헌팅에 쓴다.",
            "values": values["hashes"],
        })
    if values["public_service"]:
        blocklists.append({
            "label": "차단 금지 — 공용 서비스(악성코드가 경유)",
            "note": "블록체인 RPC·메신저처럼 악성코드가 설정 조회나 협상 채널로 쓴 정상 "
                    "서비스다. 공격자 소유가 아니므로 차단하면 정상 기능만 막힌다. 대신 "
                    "사내에서 이 서비스로 나가는 통신이 업무상 필요한지 점검한다.",
            "values": values["public_service"],
        })
    if values["leak_site"]:
        blocklists.append({
            "label": "모니터링 — 유출 사이트",
            "note": "피해자를 공개하는 블로그다. 차단보다 우리 조직·거래처가 게시됐는지 "
                    "주기적으로 확인하는 것이 목적이다.",
            "values": values["leak_site"],
        })
    if values["tor"]:
        blocklists.append({
            "label": "차단 불가 — Tor 주소",
            "note": "DNS·프록시로 막을 수 없다. 사내 단말에서 Tor 브라우저·클라이언트가 "
                    "실행되는지로 탐지한다.",
            "values": values["tor"],
        })
    if values["shared_hosting"]:
        blocklists.append({
            "label": "차단 금지 — CDN·공용 호스팅 IP",
            "note": "유포지가 이 IP 뒤에 숨어 있지만 IP 자체는 CDN·클라우드 것이다. 막으면 "
                    "정상 사이트가 같이 막힌다 — 도메인으로 차단한다.",
            "values": values["shared_hosting"],
        })
    if values["observed_hosts"] or values["observed_ips"]:
        blocklists.append({
            "label": "확인 후 판단 — 샌드박스 관측 통신처",
            "note": "정상 서비스가 섞여 있을 수 있다(실측: 스틸러 샘플의 관측 통신에 정상 "
                    "업데이트 서버가 포함됐다). 차단하기 전에 아래 KQL로 사내 통신 실태를 본다.",
            "values": values["observed_hosts"] + values["observed_ips"],
        })

    # 본문에서 얻은 값도 목록으로 낸다 — 해시가 없어 VT로 확인할 수 없는 기사에서
    # 유일한 대응 재료가 되는 경우가 많다.
    if found["attacker_files"] or found["extensions"]:
        blocklists.append({
            "label": "차단·헌팅 후보 — 본문에 나온 파일명·확장자",
            "note": "기사가 이름만 알려준 것이다(해시가 없어 VT 대조는 불가). 이름은 쉽게 "
                    "바뀌니 지금 감염된 단말을 찾는 용도로 쓰고, 상시 탐지는 아래 행위 기반 "
                    "쿼리에 맡긴다.",
            "values": found["attacker_files"] + found["extensions"],
        })
    if found["system_files"]:
        blocklists.append({
            "label": "차단 금지 — 악용된 정상 바이너리",
            "note": "OS 구성요소·서버 프로세스·업무 프로그램이다. 차단하면 시스템이나 서비스가 "
                    "멈춘다 — 이상한 경로에서 실행되는지로 봐야 한다(아래 LOLBin 쿼리).",
            "values": found["system_files"],
        })
    if found["paths"] or found["registry"]:
        blocklists.append({
            "label": "점검 위치 — 본문에 나온 경로·레지스트리",
            "note": "감염 단말에서 이 자리를 직접 확인한다. 제거할 때도 이 목록을 쓴다.",
            "values": (found["paths"] + found["registry"])[:MAX_VALUES_PER_LIST],
        })
    if found["repos"]:
        blocklists.append({
            "label": "모니터링 — 배포 채널",
            "note": "공격자가 페이로드를 올린 곳이다. 사내에서 이 저장소·패키지를 내려받은 "
                    "이력이 있는지 확인한다.",
            "values": found["repos"],
        })

    github_material = github_hunter.response_material(block.get("github"))
    supply_material = supply_chain_hunter.response_material(block.get("supply_chain"))
    article_cves = list((block.get("targets") or {}).get("cves") or []) + vuln_hunter.cves_from_text(text, iocs)
    vuln_material = vuln_hunter.response_material(block.get("vulnerability"), article_cves)
    extension_material = extension_hunter.response_material(block.get("extension"))
    if not (blocklists or queries or vuln_material or supply_material or github_material
            or extension_material):
        return None

    actions = []
    if values["domains"]:
        actions.append("도메인 {}건의 악성 근거와 업무 영향을 확인한 뒤 차단 여부를 결정하고, "
                       "접속 단말의 실행 로그를 대조한다.".format(len(values["domains"])))
    if values["hashes"]:
        actions.append("해시 {}건을 EDR·게이트웨이 차단 목록에 넣고, 아래 파일 헌팅 쿼리로 "
                       "이미 내려온 단말이 있는지 확인한다.".format(len(values["hashes"])))
    # 유형 설명만 담은 조치는 붙이지 않는다. "파일이 실행되면 스스로 동작한다",
    # "접속만으로는 감염이 아니다" 같은 문장은 맞는 말이지만 이 사건 고유의 정보가
    # 없어서, 매 카드에 같은 문장이 반복된다(실측 2026-09-18: 대응 24건 중 18건에
    # 정형 문장이 들어 있었다). 읽는 사람이 매번 건너뛰게 되면 나머지 조치의 신뢰도도
    # 같이 떨어진다.
    #
    # 다만 이 사건의 값이 함께 붙는 경우는 남긴다 — 아래 도메인·해시·행위 조치처럼
    # 무엇을 몇 건 다루는지가 문장 안에 들어가면 그건 이 건에만 해당하는 안내다.
    if primary == "user_action" and values["domains"]:
        actions.append("접속 기록이 있는 단말은 실행 여부까지 프로세스 로그로 확인한다 — "
                       "이 유형은 사용자가 직접 명령을 실행해야 감염이라, 접속만으로는 "
                       "감염으로 볼 수 없다.")
    if primary == "malware" and values["hashes"]:
        actions.append("해시가 관측된 단말은 파일 존재와 실제 실행을 구분하고, 프로세스·통신·"
                       "지속성 증거를 보존한다. 침해가 확인되면 관측된 지속성 방식과 영향 범위에 맞춰 제거·복구한다.")
    if found["behaviours"]:
        actions.append("기사가 서술한 행위 {}가지를 탐지 쿼리로 만들어 뒀다 — IOC가 바뀌어도 "
                       "남는 신호이니 예외 처리 후 상시 탐지로 올리는 것을 권한다: {}."
                       .format(len(found["behaviours"]),
                               ", ".join(b["name"] for b in found["behaviours"][:4])))
    # 이 문장은 기사와 무관한 일반론이라 모든 카드에 똑같이 붙었다. 매번 읽히면
    # 정작 이 사건에만 해당하는 조치가 묻힌다 — 쿼리마다 붙는 "값 기반 / 행위 기반"
    # 표시가 같은 말을 이미 하고 있다.

    # 공급망 재료를 맨 앞에 둔다 — 이 축이 주력인 기사에서 가장 먼저 볼 것이 "무엇이
    # 우리 쪽에 들어왔나"이기 때문이다.
    commands = []
    # GitHub 재료를 맨 앞에 — 공급망 기사에서 가장 먼저 볼 것이 "그 저장소가 아직
    # 살아 있나, 우리가 클론했나"다.
    if github_material:
        blocklists = github_material["blocklists"] + blocklists
        queries = (github_material["kql"] + queries)[:MAX_KQL_QUERIES]
        actions = github_material["actions"] + actions

    if extension_material:
        blocklists = extension_material["blocklists"] + blocklists
        queries = (extension_material["kql"] + queries)[:MAX_KQL_QUERIES]
        actions = extension_material["actions"] + actions

    if supply_material:
        blocklists = supply_material["blocklists"] + blocklists
        queries = (supply_material["kql"] + queries)[:MAX_KQL_QUERIES]
        actions = supply_material["actions"] + actions
        # 단말에서 직접 도는 명령이라 KQL과 섞지 않는다 — 붙여넣는 곳이 다르다.
        commands = supply_material.get("commands") or []

    # 명령은 공급망 경로에만 있었다 — 대응 24건 중 1건(실측 2026-09-18). "이미 설치된
    # 단말을 찾는다"고 안내해 놓고 찾는 방법을 안 주면 그 조치는 절반이다. 확장·해시
    # 경로에도 눈앞의 PC 한 대를 지금 확인할 명령을 붙인다.
    if extension_material and extension_material.get("commands"):
        commands = extension_material["commands"] + commands
    hash_values = values["hashes"]
    if hash_values:
        commands = commands + vt_hunter.local_commands(hash_values)

    # 취약점 재료는 맨 앞에 둔다 — 취약점 기사에서 가장 먼저 봐야 하는 것이 패치
    # 우선순위와 노출 자산이다.
    if vuln_material:
        blocklists = vuln_material["blocklists"] + blocklists
        queries = (vuln_material["kql"] + queries)[:MAX_KQL_QUERIES]
        actions = vuln_material["actions"] + actions

    # 손으로 쓴 쿼리는 이미 줄이 나뉘어 있지만, 트랙별 재료에서 온 것 중에 한 줄짜리가
    # 섞인다. 화면에 나가기 전 한 곳에서 형식을 맞춘다.
    for query in queries:
        query["query"] = pattern_synth.format_kql(query.get("query") or "")
    return finalize({"blocklists": blocklists, "kql": queries, "actions": actions,
                     "commands": commands, "generated_at": common_utils.utc_now_iso(),
                     "provenance": values.get("provenance") or {}})


HASH_TYPES = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}
HASH_RE = re.compile(r"[0-9a-fA-F]+")
HASH_LABEL = "파일 해시(SHA-256)"


def _kind(label):
    """사건이 여러 개인 기사는 라벨 앞에 "[사건명] "이 붙는다 — 종류는 그 뒤로 판단한다."""
    return re.sub(r"^\[[^\]]*\]\s*", "", str(label or ""))


def _value_key(value):
    return str(value).split(" ", 1)[0].strip().lower()


def finalize(response):
    """화면에 나가기 직전의 일관성 정리. 같은 response를 여러 번 넣어도 결과가 같다.

    - "차단 금지"에 있는 값은 다른 "차단·헌팅 후보" 목록에서 뺀다. 한쪽에서 막으라고 하고
      다른 쪽에서 막지 말라고 하면 담당자가 판단할 수 없다 — 금지 쪽이 이긴다.
    - 해시 목록은 길이로 종류를 나눈다(MD5가 "SHA-256" 목록에 섞여 있었다).
    - 같은 조치 문장·쿼리·명령은 한 번만 남긴다.
    """
    if not response:
        return response
    groups = response.get("blocklists") or []
    spared = {_value_key(value) for group in groups if _kind(group.get("label")).startswith("차단 금지")
              for value in group.get("values") or []}
    cleaned = []
    for group in groups:
        label = str(group.get("label") or "")
        values = list(dict.fromkeys(group.get("values") or []))
        if spared and _kind(label).startswith(("차단 후보", "차단·헌팅 후보")):
            values = [value for value in values if _value_key(value) not in spared]
        if label.endswith(HASH_LABEL) and values:
            prefix = label[:-len(HASH_LABEL)]
            by_type = {}
            for value in values:
                text = str(value).strip()
                kind = HASH_TYPES.get(len(text)) if HASH_RE.fullmatch(text) else None
                by_type.setdefault(kind or "형식 확인 필요", []).append(text)
            for kind in ["SHA-256", "SHA-1", "MD5", "형식 확인 필요"]:
                if by_type.get(kind):
                    cleaned.append(dict(group, label=prefix + "파일 해시({})".format(kind), values=by_type[kind]))
            continue
        if values:
            cleaned.append(dict(group, values=values))
    response["blocklists"] = cleaned
    response["actions"] = list(dict.fromkeys(response.get("actions") or []))
    seen = set()
    kql = []
    for query in response.get("kql") or []:
        if query.get("query") not in seen:
            seen.add(query.get("query"))
            kql.append(query)
    response["kql"] = kql
    seen = set()
    commands = []
    for command in response.get("commands") or []:
        key = repr(sorted(command.items())) if isinstance(command, dict) else repr(command)
        if key not in seen:
            seen.add(key)
            commands.append(command)
    response["commands"] = commands
    return response
