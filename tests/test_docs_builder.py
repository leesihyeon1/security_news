# -*- coding: utf-8 -*-
"""Docs 탭 문서 생성기. 검증에서 실제로 나왔던 오류를 사례로 고정한다."""

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import docs_builder as db

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
EMPTY = db.load_curation(Path("missing-curation.json"))


def article(n, title, summary="", source="bleepingcomputer", actor="", malware="", date="2026-12-10", **extra):
    event = {"url": "https://example.com/{}".format(n), "title": title, "ai_summary": summary, "source": source,
             "threat_actor": actor, "malware_family": malware, "published_at": date + "T00:00:00Z",
             "fetched_at": date + "T01:00:00Z"}
    event.update(extra)
    return event


def curation(**overrides):
    data = {key: (set(value) if isinstance(value, set) else dict(value)) for key, value in EMPTY.items()}
    data.update(overrides)
    return data


def entities_of(events, aliases=None, profiles=None, cur=EMPTY):
    return db.collect(events, db.Resolver(aliases or {}, profiles or {}, cur), cur)


def test_name_key_ignores_article_case_and_punctuation():
    assert db.name_key("The Gentlemen") == db.name_key("Gentlemen")
    assert db.name_key("APT-43") == db.name_key("APT43")
    assert db.name_key("Shai Hulud") == db.name_key("shai-hulud")


def test_split_names_reads_aliases_lists_and_drops_descriptions():
    assert db.split_names("Royal (BlackSuit)") == [("Royal", ["BlackSuit"])]
    assert db.split_names("BlackCat/ALPHV") == [("BlackCat", ["ALPHV"])]
    assert [name for name, _ in db.split_names("Qilin, Akira")] == ["Qilin", "Akira"]
    # 국가명·설명은 그룹 이름이 아니다 (검증에서 "Russia" 9건, "North Korean group"이 별칭으로 실렸다)
    assert db.split_names("Russia, North Korean group, Chinese hackers") == []


def test_spellings_and_actor_malware_uses_become_one_document():
    events = [article(1, "Lazarus hits exchange", actor="Lazarus"),
              article(2, "Lazarus Group phishing", actor="Lazarus Group"),
              article(3, "Akira encrypts", malware="Akira"),
              article(4, "Akira operators", actor="Akira")]
    found = entities_of(events, profiles={"Lazarus Group": {"country": "KP"}})
    assert set(found) == {"lazarusgroup", "akira"}
    assert found["lazarusgroup"].canonical == "Lazarus Group"
    assert found["akira"].kinds == Counter({"group": 1, "malware": 1})


def test_curated_alias_merges_inc_variants():
    cur = curation(aliases={db.name_key("INC"): "INC Ransom", db.name_key("INC Ransomware"): "INC Ransom"})
    found = entities_of([article(1, "INC attack", actor="INC"), article(2, "INC Ransom leak", actor="INC Ransom"),
                         article(3, "INC Ransomware", malware="INC Ransomware")], cur=cur)
    assert list(found) == ["incransom"]


def test_roundups_product_news_and_crowded_articles_are_not_counted():
    events = [article(1, "월간 보안 동향 리포트 11월", actor="Kimsuky"),
              article(2, "Weekly Recap: Kimsuky and more", actor="Kimsuky"),
              article(3, "신제품 출시 행사", actor="Kimsuky", category="제품행사"),
              article(4, "Five groups", actor="Kimsuky, Qilin, Akira, Lynx, Medusa"),
              article(5, "Kimsuky phishing", actor="Kimsuky")]
    found = entities_of(events)
    assert list(found["kimsuky"].articles) == ["https://example.com/5"]
    assert "qilin" not in found


def test_parenthesized_official_group_is_a_separate_document():
    """"Lazarus Group (TraderTraitor)"를 별칭으로 붙이면 Lazarus 문서에 TraderTraitor의 이름이 붙었다."""
    profiles = {"Lazarus Group": {"country": "KP"}, "TraderTraitor": {"country": "KP"}}
    found = entities_of([article(1, "Crypto theft", actor="Lazarus Group (TraderTraitor)")], profiles=profiles)
    assert set(found) == {"lazarusgroup", "tradertraitor"}
    assert "TraderTraitor" not in found["lazarusgroup"].aliases


def test_type_word_variant_joins_the_base_name():
    found = entities_of([article(1, "Zorvex spreads", malware="Zorvex"),
                         article(2, "Zorvex Stealer returns", malware="Zorvex Stealer")])
    assert list(found) == ["zorvex"]
    assert len(found["zorvex"].articles) == 2


def test_documents_need_named_articles_from_two_sources_unless_pinned():
    events = [article(1, "Kimsuky phishing", actor="Kimsuky", source="boannews"),
              article(2, "Kimsuky LNK files", actor="Kimsuky", source="boannews"),
              article(3, "North Korea spear-phishing", "김수키 관련 없음", actor="Kimsuky", source="asec")]
    entity = entities_of(events)["kimsuky"]
    focal = db.focal_articles(entity)
    # 3번 기사는 필드에만 이름이 있다 — 지나가는 언급
    assert [event["url"] for event in focal] == ["https://example.com/1", "https://example.com/2"]
    assert not db.eligible(entity, focal)
    assert db.eligible(entity, focal[:1], pinned=True)
    focal.append(article(4, "Kimsuky again", actor="Kimsuky", source="asec"))
    assert db.eligible(entity, focal)


def _typed(events, known=None, cur=EMPTY):
    entity = next(iter(entities_of(events, cur=cur).values()))
    return db.infer_type(entity, entity.display(cur), cur, known or {}, db.focal_articles(entity))


def test_malware_type_comes_from_name_neighbours_suffix_or_tool_list():
    ransom = [article(n, "Zorvex attack {}".format(n), "Zorvex 랜섬웨어가 서버를 암호화했다.", malware="Zorvex")
              for n in range(3)]
    assert _typed(ransom)[0] == "ransomware"
    assert "랜섬웨어" in _typed(ransom)[1]
    assert _typed([article(1, "TZRat campaign", malware="TZRat")])[0] == "rat"
    assert _typed([article(1, "Cobalt Strike beacons", malware="Cobalt Strike")]) == ("tool", "공개·상용 도구")


def test_group_named_entity_is_not_typed_from_reference_list_alone():
    """MISP 랜섬웨어 목록만 보고 ShinyHunters(데이터 탈취·협박 조직)를 랜섬웨어로 분류했었다."""
    events = [article(n, "Hexhunters leak {}".format(n), "Hexhunters가 데이터를 탈취했다고 주장했다.",
                      actor="Hexhunters") for n in range(4)]
    events.append(article(9, "Hexhunters tool", malware="Hexhunters"))
    assert _typed(events, known={"hexhunters": "ransomware"}) == ("", "")


def test_single_neighbouring_word_is_too_weak_for_a_type():
    """n0n은 기사 28건 중 1건의 표현으로 랜섬웨어가 됐었다."""
    events = [article(n, "Nullgang breach {}".format(n), "Nullgang이 고객 정보를 공개했다.", malware="Nullgang")
              for n in range(5)]
    events.append(article(7, "Nullgang", "Nullgang 랜섬웨어라는 보도도 있다.", malware="Nullgang"))
    assert _typed(events)[0] in ("", "other")


def _placed(events, profiles=None, cur=EMPTY):
    entity = next(iter(entities_of(events, profiles=profiles, cur=cur).values()))
    display = entity.display(cur)
    profile = (profiles or {}).get(entity.canonical) or {}
    return db.classify(entity, display, profile, cur, {}, db.focal_articles(entity))


def test_country_from_reference_naming_rule_or_repeated_attribution():
    assert _placed([article(1, "Kimsuky", actor="Kimsuky")], {"Kimsuky": {"country": "KP"}})["paths"] == \
        ["groups/state/kp"]
    placed = _placed([article(1, "Volt Typhoon returns", actor="Volt Typhoon")])
    assert placed["country"]["code"] == "CN" and "Microsoft" in placed["country"]["basis"]
    linked = [article(n, "Zetaspark {}".format(n), "China-linked Zetaspark targeted telecoms.", actor="Zetaspark")
              for n in range(2)] + [article(5, "Zetaspark", "Zetaspark used new loader.", actor="Zetaspark")]
    assert _placed(linked)["country"]["code"] == "CN"


def test_curated_country_can_clear_a_name_collision():
    """MISP의 DragonForce 국가는 동명 핵티비스트의 것이었다."""
    cur = curation(country={"dragonforce": ""})
    placed = _placed([article(1, "DragonForce", actor="DragonForce")], {"DragonForce": {"country": "MY"}}, cur)
    assert placed["country"] is None


def test_hacktivists_are_filed_before_their_home_country():
    events = [article(n, "Partisanx {}".format(n), "Hacktivist group Partisanx defaced sites.", actor="Partisanx")
              for n in range(3)]
    assert _placed(events, {"Partisanx": {"country": "BY"}})["paths"] == ["groups/hacktivist"]


def test_extortion_wording_does_not_file_tracking_ids_as_criminals():
    claims = "{} claimed the theft and threatened to leak data."
    named = [article(n, "Fulcrumx {}".format(n), claims.format("Fulcrumx"), actor="Fulcrumx") for n in range(3)]
    tracked = [article(n, "UNC9999 {}".format(n), claims.format("UNC9999"), actor="UNC9999") for n in range(3)]
    assert _placed(named)["paths"] == ["groups/crime/extortion"]
    assert _placed(tracked)["paths"] == ["groups/unknown"]


def test_korean_hacktivist_wording_and_crime_wording_file_groups():
    activists = [article(n, "Peacex leak {}".format(n), "해킹 활동가 그룹 Peacex가 직원 정보를 공개했다.", actor="Peacex")
                 for n in range(3)]
    assert _placed(activists)["paths"] == ["groups/hacktivist"]
    gang = [article(n, "Axex {}".format(n), "나이지리아 기반 사이버 범죄 조직 Axex 조직원이 송환됐다.", actor="Axex")
            for n in range(3)]
    placed = _placed(gang)
    assert placed["paths"] == ["groups/crime/other"]
    assert placed["group_basis"] == "기사 3건 중 3건이 '사이버범죄 조직'으로 설명"
    assert [db._ro(word) for word in ("봇넷", "웹셸", "랜섬웨어", "RAT·백도어", "원격 제어(RAT)")] == \
        ["으로", "로", "로", "로", "로"]


def test_crime_vendor_name_in_misp_aliases_files_the_group():
    """TeamPCP 기사에는 범죄 조직이라는 표현이 드물지만 MISP 별칭이 ALTERED SPIDER다."""
    events = [article(n, "Pcpx supply chain {}".format(n), "Pcpx poisoned packages.", actor="Pcpx") for n in range(3)]
    placed = _placed(events, {"Pcpx": {"synonyms": ["ALTERED SPIDER"]}})
    assert placed["paths"] == ["groups/crime/other"] and "ALTERED SPIDER" in placed["group_basis"]
    # 국가가 있는 그룹은 별칭에 범죄 이름이 섞여 있어도 국가 배후에 둔다(MISP 병합 오류 대비).
    state = _placed(events, {"Pcpx": {"country": "CN", "synonyms": ["ALTERED SPIDER"]}})
    assert state["paths"] == ["groups/state/cn"]


def test_cves_skip_patch_roundups_and_mark_kev():
    events = [article(1, "Patch Tuesday", cves=["CVE-2026-{:04d}".format(n) for n in range(10, 18)]),
              article(2, "Exploit", cves=["CVE-2026-0001"]), article(3, "Exploit 2", cves=["cve-2026-0001"])]
    assert db.pick_cves(events, {"CVE-2026-0001"}) == [{"id": "CVE-2026-0001", "articles": 2, "kev": True}]


def test_actions_are_specific_deduplicated_and_spread_across_articles():
    specific = ["SonicWall SSL VPN 계정에 MFA 적용", "SonicWall SSL VPN 계정에 MFA 적용 확인",
                "이벤트 ID 4624 원격 로그온 점검", "ESXi 관리망 분리", "Veeam CVE-2023-27532 패치"]
    events = [article(1, "Akira VPN", analyst_review={"actionability": 3}, recommended_actions=specific),
              article(2, "Akira vague", analyst_review={"actionability": 0}, recommended_actions=["보안 점검 강화"]),
              article(3, "Akira lead", date="2026-12-01", analyst_review={"actionability": 2},
                      recommended_actions=["AnyDesk 무단 설치 탐지"])]
    picked = db.pick_actions(events, frozenset({"https://example.com/3"}))
    texts = [row["text"] for row in picked]
    assert texts[0] == "AnyDesk 무단 설치 탐지"
    assert "보안 점검 강화" not in texts
    assert len([row for row in picked if row["url"] == "https://example.com/1"]) == db.ACTIONS_PER_ARTICLE
    assert not ({"SonicWall SSL VPN 계정에 MFA 적용", "SonicWall SSL VPN 계정에 MFA 적용 확인"} <= set(texts))


def test_actions_take_reviewed_and_unreviewed_articles_but_not_zero_scores():
    events = [article(1, "Turla Exchange", analyst_review={"actionability": 1},
                      recommended_actions=["Exchange OWA·Autodiscover 경로의 비정상 요청 모니터링"]),
              article(2, "Turla arrest", analyst_review={"actionability": 0}, recommended_actions=["백신 패턴 갱신"]),
              article(3, "Turla research", recommended_actions=["EdgeTransport.exe 비정상 모듈 로드 탐지"])]
    texts = [row["text"] for row in db.pick_actions(events)]
    assert texts == ["Exchange OWA·Autodiscover 경로의 비정상 요청 모니터링", "EdgeTransport.exe 비정상 모듈 로드 탐지"]


def test_actions_from_passing_mentions_need_the_name_in_the_action():
    pattern = db._name_pattern(["LAPSUS"])
    events = [article(1, "Ransomware trends in November", analyst_review={"actionability": 2},
                      recommended_actions=["AUDIT TEAM 등 랜섬웨어 그룹 활동 모니터링 강화",
                                           "LAPSUS 협박 메일 수신 시 신고 절차 점검"]),
              article(2, "LAPSUS member sentenced", analyst_review={"actionability": 1},
                      recommended_actions=["헬프데스크 본인 확인 절차에 영상 통화 추가"])]
    texts = [row["text"] for row in db.pick_actions(events, frozenset({"https://example.com/2"}), pattern)]
    assert texts == ["헬프데스크 본인 확인 절차에 영상 통화 추가", "LAPSUS 협박 메일 수신 시 신고 절차 점검"]


def test_korean_names_need_repeats_and_skip_generic_words():
    events = [article(n, "북한 김수키(Kimsuky) 공격 {}".format(n), "") for n in range(2)]
    events += [article(10 + n, "신종 백도어(XCPE) 발견", "") for n in range(2)]
    events += [article(20 + n, "페이머스 촐리마(Famous Chollima) 위장 취업", "") for n in range(2)]
    resolver = db.Resolver({"famous chollima": "WageMole"}, {"WageMole": {}}, EMPTY)
    names = db.mine_korean_names(events, resolver)
    assert names["kimsuky"] == ["김수키"]
    assert not names.get("xcpe")
    # 별칭(Famous Chollima)의 한국어 이름이 WageMole 문서 이름이 되지 않는다
    assert not names.get("wagemole")


def _sample_events():
    shared = "Qilin과 Akira가 같은 침투 경로를 썼다."
    events = []
    for n in range(4):
        events.append(article(n, "Akira 랜섬웨어 공격 {}".format(n), "Akira 랜섬웨어가 VPN을 노렸다.",
                              source=["boannews", "bleepingcomputer"][n % 2], malware="Akira",
                              pirs=["INTERNAL-PIR-MARKER"], matched_assets=["ASSET-MARKER"],
                              analyst_review={"actionability": 2}, recommended_actions=["SonicWall VPN MFA 적용"]))
    for n in range(4, 8):
        events.append(article(n, "Qilin 랜섬웨어 {}".format(n), "Qilin 랜섬웨어가 병원을 공격했다.",
                              source=["dailysecu", "therecord"][n % 2], malware="Qilin"))
    for n in range(8, 10):
        events.append(article(n, "Qilin and Akira", shared, malware="Qilin, Akira", source="securityweek"))
    return events


def test_build_keeps_internal_fields_out_and_links_related_documents():
    index, pages = db.build(_sample_events(), {}, {}, {}, EMPTY, now=NOW)
    text = json.dumps([index, pages], ensure_ascii=False)
    assert "INTERNAL-PIR-MARKER" not in text and "ASSET-MARKER" not in text
    assert set(pages) == {"akira", "qilin"}
    akira = pages["akira"]
    assert akira["paths"] == ["malware/ransomware"]
    assert akira["facts"]["total"] == 6 and akira["facts"]["domestic"] == 2
    assert akira["related"] == [{"id": "qilin", "title": "Qilin", "shared": 2}]
    assert akira["actions"][0]["text"] == "SonicWall VPN MFA 적용"
    assert "generated_at" not in akira
    assert index["pages"]["akira"]["label"] == "랜섬웨어"
    assert index["tree"][0]["id"] == "malware"


def test_aliases_that_have_their_own_document_are_dropped():
    events = _sample_events()
    for event in events[:4]:
        event["malware_family"] = "Akira (Qilin)"
    _, pages = db.build(events, {}, {}, {}, EMPTY, now=NOW)
    assert "Qilin" not in pages["akira"]["profile"]["aliases"]


def test_slug_is_readable_and_stable_for_non_latin_titles():
    assert db.slugify("Lazarus Group") == "lazarus-group"
    assert db.slugify("김수키").startswith("doc-")
    assert db.slugify("김수키") == db.slugify("김수키")


def test_slug_uses_the_title_even_when_the_reference_name_differs():
    """MISP는 Akira를 Storm-1567의 별칭으로 둔다. 주소가 #docs/storm-1567이면 Akira를 찾는 사람이 못 알아본다."""
    events = [article(n, "Akira 랜섬웨어 {}".format(n), "Akira 랜섬웨어가 VPN을 노렸다.", malware="Akira",
                      source=["boannews", "bleepingcomputer"][n % 2]) for n in range(3)]
    _, pages = db.build(events, {"akira": "Storm-1567"}, {"Storm-1567": {"synonyms": ["Akira"]}}, {}, EMPTY, now=NOW)
    assert list(pages) == ["akira"]
    assert "Storm-1567" in pages["akira"]["profile"]["aliases"]


def test_timeline_keeps_one_row_per_day_and_folds_same_day_coverage():
    events = [article(n, "Akira takedown {}".format(n), "Akira 인프라 압수.", source=source, date="2026-12-14")
              for n, source in enumerate(["bleepingcomputer", "therecord", "boannews"])]
    events.append(article(9, "Akira EDR evasion", "Akira가 EDR을 우회했다.", date="2026-08-17"))
    rows = db.build_timeline(events)
    assert [row["date"] for row in rows] == ["2026-12-14", "2026-08-17"]
    assert rows[0]["source"] == db.common_utils.source_label("boannews")
    assert [other["url"] for other in rows[0]["others"]] == ["https://example.com/0", "https://example.com/1"]
    assert "others" not in rows[1]


def test_timeline_row_shows_why_the_article_belongs_to_the_document():
    pattern = db._name_pattern(["Candiru"])
    events = [article(1, "Zero-click spyware spreads through online ads",
                      "광고 플랫폼으로 제로클릭 스파이웨어가 퍼졌다. 연구진은 Candiru 인프라와 겹친다고 밝혔다.",
                      date="2026-10-15"),
              article(2, "Citizen Lab traces Candiru infections", "Citizen Lab이 감염을 추적했다.",
                      source="therecord", date="2026-10-15")]
    rows = db.build_timeline(events, pattern)
    assert rows[0]["url"] == "https://example.com/2"          # 제목에 이름이 있는 기사가 대표
    assert db.build_timeline(events[:1], pattern)[0]["summary"] == "연구진은 Candiru 인프라와 겹친다고 밝혔다."
    long = "가" * 200 + " Candiru 연계 정황이 확인됐다."
    clipped = db._row_summary(article(3, "Spyware ads", long), pattern)
    assert "Candiru" in clipped and clipped.startswith("…") and len(clipped) <= db.SUMMARY_CHARS


def test_roundup_columns_are_not_counted_as_coverage():
    assert db.skip_article(article(1, "What We Missed: Did ShinyHunters 'Breach' ReliaQuest?"))
    assert db.skip_article(article(2, "September 23 | 24h Recap: Ubuntu container escape"))
    assert not db.skip_article(article(3, "ShinyHunters claims ReliaQuest breach"))


def _write_events(path, events):
    path.write_text("\n".join(json.dumps(event, ensure_ascii=False) for event in events) + "\n", encoding="utf-8")


def test_publish_writes_index_and_pages_and_removes_stale_pages(tmp_path, monkeypatch):
    monkeypatch.setattr(db.common_utils, "_load_intel", lambda name: {})
    monkeypatch.setattr(db, "CURATION_FILE", tmp_path / "none.json")
    events_path = tmp_path / "events.jsonl"
    _write_events(events_path, _sample_events())
    pages_dir = tmp_path / "data" / "docs" / "pages"
    pages_dir.mkdir(parents=True)
    (pages_dir / "gone.json").write_text("{}", encoding="utf-8")

    assert db.publish(tmp_path / "data", events_path=events_path, now=NOW) == 2
    index = json.loads((tmp_path / "data" / "docs" / "index.json").read_text(encoding="utf-8"))
    assert index["generated_at"].startswith("2026-12-17") and set(index["pages"]) == {"akira", "qilin"}
    assert sorted(path.name for path in pages_dir.iterdir()) == ["akira.json", "qilin.json"]
    assert "generated_at" not in json.loads((pages_dir / "akira.json").read_text(encoding="utf-8"))


def test_publish_keeps_existing_pages_when_nothing_was_read(tmp_path, monkeypatch):
    monkeypatch.setattr(db.common_utils, "_load_intel", lambda name: {})
    pages_dir = tmp_path / "data" / "docs" / "pages"
    pages_dir.mkdir(parents=True)
    (pages_dir / "akira.json").write_text("{}", encoding="utf-8")
    empty = tmp_path / "events.jsonl"
    empty.write_text("", encoding="utf-8")
    assert db.publish(tmp_path / "data", events_path=empty, now=NOW) == 0
    assert db.publish(tmp_path / "data", events_path=tmp_path / "missing.jsonl", now=NOW) == 0
    assert (pages_dir / "akira.json").exists()
