from datetime import datetime, timezone

import requests
from bs4 import BeautifulSoup

import security_guidance


def test_public_guides_keep_post_date_and_canonical_article_link():
    markup = BeautifulSoup("""
        <table><tbody>
        <tr><td>TLP:CLEAR</td><td><a href="/kr/bbs/view.do?nttId=123&amp;pageIndex=2">
        침해사고 대응 가이드 개정판</a></td><td>2026-12-01</td></tr>
        <tr><td>TLP:AMBER</td><td><a href="/kr/bbs/view.do?nttId=124">
        보안 가이드</a></td><td>2026-12-02</td></tr>
        <tr><td>TLP:CLEAR</td><td><a href="https://example.org/kr/bbs/view.do?nttId=125">
        보안 가이드</a></td><td>2026-12-02</td></tr>
        <tr><td>TLP:CLEAR</td><td><a href="/kr/bbs/view.do?nttId=126">
        보안 가이드</a></td><td>2026-12-99</td></tr>
        </tbody></table>
    """, "html.parser")
    row, = security_guidance.parse_guides("krcert", markup, "2026-12-10")
    assert row["published_at"] == "2026-12-01"
    assert row["topic"] == "사고 대응"
    assert row["change"] == "revised"
    assert row["url"] == ("https://www.krcert.or.kr/kr/bbs/view.do?bbsId=B0000127"
                          "&menuNo=205021&nttId=123")


def test_revision_keeps_promulgation_and_effective_dates_separate():
    markup = BeautifulSoup("""
        <div class="subtit1">[시행 2027. 3. 9.] [법률 제21910호, 2026. 9. 8., 일부개정]</div>
        <div class="subtit1">[시행 2026. 9. 11.] [법률 제21445호, 2026. 3. 10., 일부개정]</div>
    """, "html.parser")
    future, active = security_guidance.parse_law("privacy-act", markup, "2026-12-10")
    assert future["published_at"] == "2026-09-08"
    assert future["effective_at"] == "2027-03-09"
    assert future["url"].endswith("/(20270309,21910,20260908)")
    assert active["effective_at"] == "2026-09-11"


def test_publication_reuses_last_snapshot_for_unavailable_source(tmp_path):
    now = datetime(2026, 12, 9, 16, tzinfo=timezone.utc)
    row = {"id": "kisa:15", "source": "kisa", "published_at": "2026-12-09"}

    def collect(source, today):
        assert today == "2026-12-10"
        return [row] if source == "kisa" else []

    first = security_guidance.publish(tmp_path, now=now, collect=collect)

    def unavailable(source, today):
        raise requests.Timeout

    assert security_guidance.publish(tmp_path, now=now, collect=unavailable) == first
    assert not (tmp_path / "security-guidance.tmp").exists()
