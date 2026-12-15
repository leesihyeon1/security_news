import artifact_extractor


def test_server_and_office_processes_are_never_block_candidates():
    found = artifact_extractor.extract(
        "COLDSTART는 IIS w3wp.exe와 WinRM wsmprovhost.exe 메모리에서 동작했다. "
        "winword.exe가 매크로로 payload_loader.exe를 실행했다.")

    assert found["attacker_files"] == ["payload_loader.exe"]
    assert set(found["system_files"]) == {"w3wp.exe", "wsmprovhost.exe", "winword.exe"}


def _location_query(found):
    return next(q for q in artifact_extractor.kql_from_artifacts(found)
                if q["name"] == "본문에 나온 경로·레지스트리 키 흔적")


def test_unix_paths_are_not_searched_as_registry_keys():
    found = artifact_extractor.extract("공격자는 /etc/httpd.conf를 고치고 /var/python/bin/sh를 남겼다.")
    query = _location_query(found)

    assert "DeviceRegistryEvents" not in query["query"]
    assert "FolderPath has_any (filePaths)" in query["query"]
    assert "네트워크 장비" in query["note"]


def test_registry_keys_and_paths_go_to_their_own_tables():
    found = artifact_extractor.extract(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run 키와 C:\ProgramData\update\a.log를 썼다.")
    query = _location_query(found)["query"]

    assert "let filePaths" in query and "let registryKeys" in query
    assert "FolderPath has_any (filePaths)" in query
    assert "RegistryKey has_any (registryKeys)" in query
    assert "RegistryKey has_any (filePaths)" not in query


def test_signed_temporary_urls_are_recognised():
    import common_utils

    assert common_utils.is_signed_url(
        "https://bucket.s3.amazonaws.com/a.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&amp;X-Amz-Credential=ASIA%2F")
    assert common_utils.is_signed_url("https://storage.googleapis.com/b/o?X-Goog-Signature=ab12")
    assert common_utils.is_signed_url("https://acct.blob.core.windows.net/c/f?sv=2024&sig=abc")
    assert not common_utils.is_signed_url("https://cloud.google.com/blog/topics/threat-intelligence/x")
    assert not common_utils.is_signed_url("https://example.com/search?q=signature")


def test_windows_component_dlls_named_in_bypass_descriptions_are_not_block_candidates():
    found = artifact_extractor.extract("The implant patches amsi.dll and loads secur32.dll before dropping evil_sspi.dll.")
    assert found["attacker_files"] == ["evil_sspi.dll"]
    assert {"amsi.dll", "secur32.dll"} <= set(found["system_files"])
