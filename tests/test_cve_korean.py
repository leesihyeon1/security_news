"""CVE 탭 상위 항목의 한국어 제목·요약과 별칭."""
import json

import cve_korean

NVD = ("A flaw was found in external-secrets-operator. This issue allows privilege escalation when an authenticated "
       "user configures provider settings that send the controller token to an attacker.")


def ev(source, cves, title="", summary="", url=""):
    return {"source": source, "cves": cves, "title": title, "summary": summary, "url": url or source + "/" + title}


def test_nickname_comes_from_the_articles_own_wording():
    events = [
        ev("talos", ["CVE-2026-142748", "CVE-2026-145705"], "CVE-2026-142748 (NemesIIS) and CVE-2026-145705 (IIS2Bleed)"),
        ev("darkreading", ["CVE-2026-142748"], "Critical Microsoft 'NemesIIS' Flaw Under Active Exploitation"),
        ev("boannews", ["CVE-2026-142748"], "마이크로소프트 ASP.NET 결함 ‘NemesIIS’ 노려"),
        ev("blog", ["CVE-2026-1"], "Patch 'Microsoft' now"),                         # 별칭 모양이 아님
        ev("blog", ["CVE-2026-2"], "the 'Log4Shell' style bug"),                        # 한 곳뿐
    ]
    _, names = cve_korean._texts(events)
    assert cve_korean.nickname("CVE-2026-142748", names["CVE-2026-142748"]) == "NemesIIS"
    assert cve_korean.nickname("CVE-2026-145705", names["CVE-2026-145705"]) == "IIS2Bleed"
    assert cve_korean.nickname("CVE-2026-1", names.get("CVE-2026-1")) == ""
    assert cve_korean.nickname("CVE-2026-2", names.get("CVE-2026-2")) == ""


def test_top_items_get_korean_title_and_summary_and_cache(tmp_path):
    items = [{"cve": "CVE-2026-130877", "summary": "This issue allows privilege escalation.", "cvss": 9.9},
             {"cve": "CVE-2026-0002", "title": "기존 한국어 제목", "summary": "이미 한국어 요약입니다."}]
    events = [ev("nvd", ["CVE-2026-130877"], "CVE-2026-130877", NVD)]
    calls = []

    def llm(prompt):
        calls.append(prompt)
        return json.dumps({"items": [{"cve": "CVE-2026-130877", "title": "external-secrets-operator 권한 상승 취약점",
                                      "summary": "시크릿 관리 권한을 가진 사용자가 컨트롤러 토큰을 빼돌려 클러스터 관리자 권한을 얻을 수 있습니다."}]})
    cache = tmp_path / "cache.json"
    cve_korean.enrich(items, events, llm=llm, cache_path=cache)
    assert items[0]["title"] == "external-secrets-operator 권한 상승 취약점"
    assert "클러스터 관리자" in items[0]["summary"]
    assert items[1]["title"] == "기존 한국어 제목" and len(calls) == 1
    assert "CVE-2026-0002" not in calls[0]                         # 이미 한국어인 항목은 부르지 않는다
    again = [{"cve": "CVE-2026-130877", "summary": "This issue allows privilege escalation.", "cvss": 9.9}]
    cve_korean.enrich(again, events, llm=lambda prompt: calls.append(prompt) or "{}", cache_path=cache)
    assert again[0]["title"].startswith("external-secrets-operator") and len(calls) == 1


def test_invented_numbers_cves_or_english_answers_are_rejected(tmp_path):
    source = NVD
    assert cve_korean.problem({"title": "권한 상승 취약점", "summary": "버전 2.3.1 이전에서 권한을 얻을 수 있습니다."}, source) == "수치"
    assert cve_korean.problem({"title": "권한 상승 취약점", "summary": "CVE-2026-9999와 같이 권한을 얻습니다."}, source) == "CVE"
    assert cve_korean.problem({"title": "Privilege escalation", "summary": "권한을 얻습니다."}, source) == "제목"
    items = [{"cve": "CVE-2026-130877", "summary": "This issue allows privilege escalation."}]
    cve_korean.enrich(items, [ev("nvd", ["CVE-2026-130877"], "", NVD)], cache_path=tmp_path / "c.json",
                      llm=lambda prompt: json.dumps({"items": [{"cve": "CVE-2026-130877", "title": "Privilege bug",
                                                                  "summary": "english"}]}))
    assert items[0]["summary"] == "This issue allows privilege escalation." and "title" not in items[0]


def test_model_failure_keeps_the_original_rows(tmp_path):
    def broken(prompt):
        raise TimeoutError
    items = [{"cve": "CVE-2026-130877", "summary": "This issue allows privilege escalation."}]
    cve_korean.enrich(items, [ev("nvd", ["CVE-2026-130877"], "", NVD)], llm=broken, cache_path=tmp_path / "c.json")
    assert items == [{"cve": "CVE-2026-130877", "summary": "This issue allows privilege escalation."}]


def test_rows_named_in_the_overview_are_included_beyond_the_top(tmp_path):
    items = [{"cve": "CVE-2026-%04d" % n, "summary": "English text."} for n in range(20)]
    items[18]["level"] = "P2"
    seen = []
    cve_korean.enrich(items, [], limit=3, cache_path=tmp_path / "c.json",
                      llm=lambda prompt: seen.append(prompt) or "{}")
    assert "CVE-2026-0018" in seen[0] and "CVE-2026-0010" not in seen[0]


def test_requests_are_split_so_one_broken_answer_does_not_lose_the_rest(tmp_path):
    items = [{"cve": "CVE-2026-%04d" % n, "summary": "English text."} for n in range(10)]
    calls = []

    def llm(prompt):
        calls.append(prompt)
        if len(calls) == 1:
            return '{"items": [{"cve": "CVE-2026-0000", "title": "잘린'      # 출력 한도에서 잘린 답
        return json.dumps({"items": [{"cve": "CVE-2026-0008", "title": "제품 권한 상승 취약점", "summary": "권한을 얻을 수 있습니다."}]})
    cve_korean.enrich(items, [], limit=10, cache_path=tmp_path / "c.json", llm=llm)
    assert len(calls) == 2 and items[8]["title"] == "제품 권한 상승 취약점" and "title" not in items[0]
