import response_builder
import lure_hunter


def test_collect_returns_provenance_for_lure_domain_and_hash(monkeypatch):
    monkeypatch.setattr(lure_hunter, "classify_ioc_hosts", lambda iocs, text="": {
        "lure": ["evil.example"], "public_service": [], "leak_site": [], "tor": [],
    })
    iocs = [{"type": "domain", "value": "evil.example"},
            {"type": "sha256", "value": "a" * 64}]
    values = response_builder._collect({}, iocs, text="")
    assert values["provenance"]["evil.example"] == {"role": "lure", "bucket": "domains"}
    assert values["provenance"]["a" * 64] == {"role": "hash", "bucket": "hashes"}


def test_collect_provenance_marks_public_service_and_tor(monkeypatch):
    monkeypatch.setattr(lure_hunter, "classify_ioc_hosts", lambda iocs, text="": {
        "lure": [], "public_service": ["cdn.example"], "leak_site": [], "tor": ["abc.onion"],
    })
    values = response_builder._collect({}, [], text="")
    assert values["provenance"]["cdn.example"]["role"] == "public_service"
    assert values["provenance"]["abc.onion"]["role"] == "tor"


def test_collect_provenance_marks_named_ip():
    block = {"intel": {"named_ips": [{"ip": "3.3.3.3", "hostnames": ["svc.amazon.com"]}]}}
    values = response_builder._collect(block, [], text="")
    assert values["provenance"]["3.3.3.3"]["role"] == "named_ip"


def test_build_carries_provenance_through_to_response(monkeypatch):
    monkeypatch.setattr(lure_hunter, "classify_ioc_hosts", lambda iocs, text="": {
        "lure": ["evil.example"], "public_service": [], "leak_site": [], "tor": [],
    })
    iocs = [{"type": "domain", "value": "evil.example"}]
    result = response_builder.build({}, iocs, primary="user_action", text="")
    assert result is not None
    assert result["provenance"]["evil.example"] == {"role": "lure", "bucket": "domains"}


def test_table_described_relay_ips_become_a_hunt_list_not_block_candidates():
    import source_evidence

    text = ("Network Indicators | Indicator | Description | 104.175.8[.]179 | Suspected Obfuscation "
            "Network IP | 104.190.218[.]248 | Suspected Obfuscation Network IP |")
    iocs = [{"type": "ipv4", "value": "104.175.8.179"}, {"type": "ipv4", "value": "104.190.218.248"}]
    assessed = source_evidence.assess_iocs(iocs, [{"text": text, "url": "https://vendor.example/report"}])
    assert {item["role"] for item in assessed} == {"attacker_source"}
    assert not any(item["actionable"] for item in assessed)

    result = response_builder.build({"indicator_assessments": assessed}, iocs, primary="", text=text)
    labels = {entry["label"]: entry["values"] for entry in result["blocklists"]}
    assert labels["헌팅 대상 — 공격자 출발지(중계·익명화망)"] == ["104.175.8.179", "104.190.218.248"]
    assert "차단 후보 — IP" not in labels
    hunt = next(q for q in result["kql"] if q["name"] == "공격자 출발지 IP의 과거 접속")
    assert "104.175.8.179" in hunt["query"] and "DeviceLogonEvents" in hunt["query"]


def test_flattened_ioc_table_rows_are_read_like_table_cells():
    import source_evidence

    # 수집기 본문은 표를 칸 구분자 없이 펼친다. 마지막 행 뒤에는 다음 제목이 바로 붙는다.
    text = ("Network Indicators Indicator Description 104.175.8[.]179 Suspected Obfuscation Network IP "
            "104.190.218[.]248 Suspected Obfuscation Network IP 76.132.44[.]17 Suspected Obfuscation "
            "Network IP Table 3: Network Indicators Detections YARA Rules")
    iocs = [{"type": "ipv4", "value": v} for v in ("104.175.8.179", "104.190.218.248", "76.132.44.17")]
    assessed = source_evidence.assess_iocs(iocs, [{"text": text}])
    assert [item["role"] for item in assessed] == ["attacker_source"] * 3
    assert len(source_evidence.display_iocs(assessed)) == 3


def test_prose_between_two_indicators_is_not_read_as_a_table_cell():
    import source_evidence

    text = "Traffic went to 1.2.3.4 and the C2 at 5.6.7.8 later."
    iocs = [{"type": "ipv4", "value": "1.2.3.4"}, {"type": "ipv4", "value": "5.6.7.8"}]
    roles = {item["value"]: item["role"] for item in source_evidence.assess_iocs(iocs, [{"text": text}])}
    assert roles["1.2.3.4"] == "unknown"
