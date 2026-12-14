import analysis_worker
import common_utils


def _analysis(lines):
    return "[핵심 요약] 요약\n[MITRE ATT&CK]\n" + "\n".join(lines) + "\n[영향 범위 및 위험도]\n- 없음\n"


def test_label_consistent_with_official_name_is_kept():
    assert common_utils.attack_label_matches("T1542.003", "Bootkit")
    assert common_utils.attack_label_matches("T1574.001", "Hijack Execution Flow: DLL Side-Loading")
    # 하위 기법에 상위 기법 이름만 쓴 경우
    assert common_utils.attack_label_matches("T1218.010", "Signed Binary Proxy Execution")
    # 우리말 이름은 대조할 수 없으니 그대로 둔다
    assert common_utils.attack_label_matches("T1059.003", "Windows 명령 셸")


def test_label_naming_a_different_technique_is_detected():
    assert not common_utils.attack_label_matches("T1021.004", "Lateral Movement: Pass the Hash")
    assert not common_utils.attack_label_matches("T1584.004", "Compromise Infrastructure: Network Devices")
    assert not common_utils.attack_label_matches("T1556.006", "Credential Access: Forge Web Credentials")


def test_resolve_prefers_current_enterprise_ids_over_deprecated_duplicates():
    # 카탈로그에는 옛 T1075·T1165도 같은 이름으로 있다
    assert common_utils.resolve_attack_label("Lateral Movement: Pass the Hash") == "T1550.002"
    assert common_utils.resolve_attack_label("Boot or Logon Autostart Execution: Startup Items") == "T1037.005"
    assert common_utils.resolve_attack_label("Active Scanning: Vulnerability Scanning") == "T1595.002"
    # 하위 이름이 카탈로그에 없으면 상위 기법으로 올린다
    assert common_utils.resolve_attack_label("Process Injection: Memory Module") == "T1055"
    assert common_utils.resolve_attack_label("Exfiltration via Web Services") == ""


def test_mismatched_ids_are_remapped_or_dropped_with_their_evidence():
    analysis = _analysis([
        "T1542.003 (Bootkit) - FLASHHILL이 부트로더를 교체",
        "T1021.004 (Lateral Movement: Pass the Hash) - 탈취한 해시로 내부 이동",
        "T1584.004 (Compromise Infrastructure: Network Devices) - 손상된 라우터를 경유",
        "T1575 (Exfiltration via Web Services) - 웹 서비스로 유출",
    ])

    assert analysis_worker.extract_mitre(analysis) == ["T1542.003", "T1550.002", "T1584.008"]

    items = {item["id"]: item for group in analysis_worker.build_attack_groups(analysis)
             for item in group["items"]}
    assert set(items) == {"T1542.003", "T1550.002", "T1584.008"}
    assert items["T1550.002"]["label"] == "Use Alternate Authentication Material: Pass the Hash"
    assert items["T1550.002"]["evidence"] == "탈취한 해시로 내부 이동"
    assert items["T1584.008"]["label"] == "Compromise Infrastructure: Network Devices"


def test_remap_does_not_duplicate_a_technique_already_listed():
    analysis = _analysis([
        "T1550.002 (Pass the Hash) - 해시 재사용",
        "T1021.004 (Pass the Hash) - 같은 행위를 다른 ID로",
    ])
    assert analysis_worker.extract_mitre(analysis) == ["T1550.002"]


def test_abbreviated_official_names_are_not_flagged():
    import common_utils

    assert common_utils.attack_label_matches("T1546.003", "Event Triggered Execution: WMI")
    assert common_utils.attack_label_matches("T1021.001", "Remote Services: RDP")
    assert not common_utils.attack_label_matches("T1021.004", "Pass the Hash")
