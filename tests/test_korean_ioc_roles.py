"""국문 보고서의 지표 역할 판정.

실측(2026-12-17, 안랩 ASEC NemesIIS 보고서): IoC 표와 본문이 C2·유포지·공격 출발지를
분명히 적었는데 네트워크 지표 35건이 모두 "악성 여부 미확인"으로 남아 대응 화면에 한 건도
나오지 않았다. 아래 문장은 그 보고서의 문형을 본떠 값만 바꾼 것이다.
"""

import common_utils
import source_evidence


def roles(text, *values):
    iocs = [{"type": "url" if "://" in v else "ipv4" if v[0].isdigit() else "domain", "value": v}
            for v in values]
    assessed = source_evidence.assess_iocs(iocs, [{"url": "https://vendor.example/report", "text": text}])
    return {item["value"]: (item["role"], item["actionable"]) for item in assessed}


def test_host_a_script_is_downloaded_from_is_distribution():
    text = "PowerShell은 “45.10.20.30″에서 악성 스크립트를 받아 메모리에서 실행했다."
    assert roles(text, "45.10.20.30") == {"45.10.20.30": ("distribution", True)}
    text = "“x.ps1″은 권한 상승을 시도한 뒤 “45.10.20.34″에서 추가 스크립트(i.ps1)를 내려받는다."
    assert roles(text, "45.10.20.34")["45.10.20.34"] == ("distribution", True)


def test_url_that_is_downloaded_and_run_is_distribution_with_its_host():
    text = "실행 중인 악성 프로세스를 종료하고 “hxxp://45.10.20.31/bins/win.exe”를 새로 받아 실행했다."
    result = roles(text, "http://45.10.20.31/bins/win.exe", "45.10.20.31")
    assert set(result.values()) == {("distribution", True)}


def test_beacon_endpoint_is_c2():
    text = ("AdaptixC2는 공개된 오픈소스 C2 프레임워크로, 비콘은 "
            "“hxxps://cdn.update-check[.]work:443/api/v0/Settings”와 통신한다.")
    result = roles(text, "https://cdn.update-check.work:443/api/v0/Settings", "cdn.update-check.work")
    assert set(result.values()) == {("c2", True)}


def test_type_cell_before_the_value_names_the_role():
    text = ("유형 지표 관련 사례 URL hxxp://45.10.20.32/run.ps1 RCE #1 "
            "URL (C2) hxxp://45.10.20.33:6488/v1/bootstrap RCE #3 파일·폴더 agent.exe")
    result = roles(text, "http://45.10.20.32/run.ps1", "http://45.10.20.33:6488/v1/bootstrap", "45.10.20.33")
    assert result["http://45.10.20.32/run.ps1"] == ("unknown", False)  # 유형 칸이 "URL"뿐이다
    assert result["http://45.10.20.33:6488/v1/bootstrap"] == ("c2", True)
    assert result["45.10.20.33"] == ("c2", True)


def test_c2_that_also_serves_a_script_stays_c2_instead_of_a_conflict():
    text = ("PowerShell이 “hxxp://45.10.20.33:6488/v1/bootstrap”에서 인증 토큰을 붙여 부트스트랩 "
            "스크립트를 받아 메모리에서 실행한다. URL (C2) hxxp://45.10.20.33:6488/v1/bootstrap RCE #3")
    assert roles(text, "http://45.10.20.33:6488/v1/bootstrap") == {
        "http://45.10.20.33:6488/v1/bootstrap": ("c2", True)}


def test_attack_sources_are_a_hunt_list_not_block_candidates():
    text = ("구분 내용 공격 성공 IP 45.10.20.40, 45.10.20.41, 45.10.20.42 웹셸 웹 폴더의 k72.aspx. "
            "특히 “45.10.20.43″은 12월 14일 58회 공격에 성공했다. "
            "IP 45.10.20.44, 45.10.20.45 외 명령 실행 출발지 User-Agent nemesiis-go")
    values = ["45.10.20.4{}".format(n) for n in range(6)]
    result = roles(text, *values)
    assert set(result.values()) == {("attacker_source", False)}
    iocs = [{"type": "ipv4", "value": v} for v in values]
    assessed = source_evidence.assess_iocs(iocs, [{"text": text}])
    assert len(source_evidence.display_iocs(assessed)) == 6


def test_research_downloads_and_ordinary_sites_are_not_given_a_role():
    cases = {
        # 연구자가 샘플을 받아 온 곳
        "연구원은 VirusTotal(virustotal.com)에서 샘플을 받아 분석했다.": "virustotal.com",
        # 공격 흐름이 아닌 설치 안내
        "공식 사이트 get.example-tools.com에서 설치 스크립트를 받아 설치한다.": "get.example-tools.com",
        # C2·비콘이라는 말 없이 정상 서비스로 연결만 확인
        "악성코드는 정상 서비스 example.org에 접속해 인터넷 연결을 확인한다.": "example.org",
        # 공격을 받은 쪽
        "45.10.20.51은 공격을 받은 피해 서버다.": "45.10.20.51",
    }
    for text, value in cases.items():
        assert roles(text, value)[value] == ("unknown", False), text


def test_attack_target_ip_is_not_an_attack_source():
    role, actionable = roles("공격 대상 IP 45.10.20.50 목록을 정리했다.", "45.10.20.50")["45.10.20.50"]
    assert role != "attacker_source" and not actionable


def test_english_c2_label_before_a_quoted_url():
    text = "The C2 server is “hxxp://45.10.20.70/gate”."
    assert roles(text, "http://45.10.20.70/gate") == {"http://45.10.20.70/gate": ("c2", True)}


def test_extraction_stops_at_quotes_and_korean_particles():
    text = ("“hxxp://45.10.20.31/bins/win.exe”를 받아 실행했다. "
            "hxxps://cdn.update-check[.]work/api”와 통신한다. hxxp://45.10.20.60/trace[.]axd")
    values = [i["value"] for i in common_utils.extract_iocs(text) if i["type"] in {"url", "domain"}]
    assert values == ["http://45.10.20.31/bins/win.exe", "https://cdn.update-check.work/api",
                      "http://45.10.20.60/trace.axd"]


def test_feed_keeps_one_url_but_a_host_listed_on_its_own_stays():
    import ioc_feed

    url = "https://vendor.example/report"
    rows = ioc_feed.article_iocs("C2 서버는 hxxps[:]//node-a[.]net/gate 입니다.", url)
    assert [(r["type"], r["value"]) for r in rows] == [("url", "https://node-a.net/gate")]
    rows = ioc_feed.article_iocs("C2 서버는 hxxps[:]//node-a[.]net/gate 입니다.\n침해 지표\nnode-a[.]net", url)
    assert {r["value"] for r in rows} == {"https://node-a.net/gate", "node-a.net"}
