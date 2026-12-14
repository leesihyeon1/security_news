import pattern_synth


def _check(query, **fields):
    return pattern_synth.validate_kql(dict(fields, query=query))


def test_appliance_paths_are_rejected_for_mde():
    ok, reason, _ = _check(
        'DeviceFileEvents\n| where FolderPath has "/flash/boot/" and FileName == "loader"\n'
        '| project Timestamp, DeviceName, FolderPath')
    assert not ok and "MDE 센서" in reason


def test_inbound_request_paths_are_rejected_for_network_events():
    ok, reason, _ = _check(
        'DeviceNetworkEvents\n| where RemoteUrl has "/_layouts/15/addgallery.aspx"\n'
        '| where InitiatingProcessFileName in ("w3wp.exe", "wsmprovhost.exe")\n'
        '| project Timestamp, DeviceName, RemoteUrl')
    assert not ok and "IIS" in reason


def test_url_path_or_condition_alongside_ports_is_kept():
    ok, _, _ = _check(
        'DeviceNetworkEvents\n| where RemotePort in (22, 443) or RemoteUrl has_any ("/api/")\n'
        '| where InitiatingProcessFileName in~ ("nginx")\n| project Timestamp, DeviceName')
    assert ok


def test_memory_only_assemblies_are_not_searched_as_image_loads():
    query = ('DeviceImageLoadEvents\n| where FileName startswith "System.Xml.Xsl.CompiledQuery"\n'
             '| project Timestamp, DeviceName, FileName')
    ok, reason, _ = _check(query, what="w3wp.exe 메모리에 동적 어셈블리가 로드된 이벤트")
    assert not ok and "이미지 로드" in reason
    # 디스크에 있는 DLL 사이드로딩은 이미지 로드 이벤트가 맞다
    assert _check(query, what="정상 실행 파일 옆에 놓인 악성 DLL 로드")[0]
