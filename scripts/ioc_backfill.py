"""이미 수집된 기사의 IOC를 새 기준으로 다시 뽑아 둔다(한 번씩, 기사 원문을 다시 읽어서).

왜 필요한가: IOC 피드 기준(공격 역할·IOC 표기 여부·이미지 OCR)은 2026-12-10에 생겼다. 그 전에
수집된 기사는 역할·표기 정보가 없고, Unit 42처럼 본문을 못 받아 IOC가 0건인 기사도 있었다.
수집 로그(events.jsonl)는 보고서·통계가 함께 쓰는 원장이라 고쳐 쓰지 않는다 — 보강 결과는
data/ioc_backfill.jsonl에 따로 두고, ioc_feed가 같은 기사(URL)를 읽을 때 이 결과를 우선한다.

이미 보강한 URL은 다시 받지 않는다. 기사 원문만 읽고 모델은 부르지 않는다.
"""

import argparse
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import common_utils
import ioc_feed

STORE = common_utils.DATA_DIR / "ioc_backfill.jsonl"
# 연구·위협 분석 글을 내는 소스. 여기 기사와 예전에 IOC가 나온 기사만 다시 읽는다(전부 읽지 않는다).
RESEARCH_SOURCES = {
    "unit42", "talos", "securelist", "checkpoint_research", "elastic_security", "microsoft_security",
    "sans_isc", "asec", "estsecurity_alyac", "mandiant", "crowdstrike", "sentinelone", "welivesecurity",
    "malwarebytes", "jpcert", "rapid7", "watchtowr", "horizon3", "zdi_blog", "thedfirreport", "volexity",
    "proofpoint", "s2w", "plainbit", "google_security",
}
# 피드 설정이 없는 소스(별도 수집기)의 본문 위치.
EXTRA_SELECTORS = {
    "asec": ".entry-content, article",
    "boannews": "#news_content",
    "estsecurity_alyac": ".entry-content, article",
}
PAUSE_SECONDS = 1.0
# 원문을 다시 읽는 기간. 해시 보존 기간(90일)까지 넓히면 수백 건을 더 받게 되므로 30일로 둔다.
BACKFILL_DAYS = 30


def prune(oldest, path=None):
    """보존 기간보다 오래된 기사의 보강 결과를 지운다. 남길 줄만 다시 쓴다."""
    path = Path(path or STORE)
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return 0
    keep = []
    for line in lines:
        try:
            stamp = ioc_feed.timestamp(json.loads(line).get("fetched_at"))
        except ValueError:
            continue
        if stamp is None or stamp >= oldest:
            keep.append(line)
    if len(keep) != len(lines):
        tmp = path.with_suffix(".tmp")
        tmp.write_text("".join(line + "\n" for line in keep), encoding="utf-8")
        tmp.replace(path)
    return len(lines) - len(keep)


def load_store(path=STORE):
    done = {}
    try:
        with Path(path).open(encoding="utf-8") as file:
            for line in file:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if row.get("url"):
                    done[row["url"]] = row
    except OSError:
        pass
    return done


def candidates(events, done):
    seen = set()
    for event in events:
        url = event.get("url") or ""
        if not url or url in done or url in seen or "ioc_article" in event:
            continue
        if event.get("source") in RESEARCH_SOURCES or event.get("iocs"):
            seen.add(url)
            yield event


def extract(event, feeds):
    import rss_collector

    feed = dict(feeds.get(event.get("source")) or {})
    if not feed.get("body_selector") and event.get("source") in EXTRA_SELECTORS:
        feed["body_selector"] = EXTRA_SELECTORS[event["source"]]
    article = {"link": event["url"]}
    body = rss_collector.fetch_article_body(feed, event["url"], article)
    return {
        "url": event["url"], "title": event.get("title") or "", "source": event.get("source") or "",
        "fetched_at": event.get("fetched_at"), "malware_family": event.get("malware_family") or "",
        "threat_actor": event.get("threat_actor") or "", "body_chars": len(body),
        "ioc_article": ioc_feed.article_iocs(body, event["url"]) if body else [],
        "ioc_images": article.get("ioc_images") or [],
        "backfilled_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def run(days=BACKFILL_DAYS, limit=None, path=STORE, events_path=None, pause=PAUSE_SECONDS):
    import rss_collector

    oldest = datetime.now(timezone.utc) - timedelta(days=days)
    events = list(ioc_feed.records(events_path or common_utils.DATA_DIR / "events.jsonl", oldest,
                                   include_all=True))
    feeds = {feed["name"]: feed for feed in rss_collector.load_feeds()}
    done = load_store(path)
    todo = list(candidates(events, done))[:limit]
    print("[*] IOC 보강 대상 {}건 (이미 보강 {}건)".format(len(todo), len(done)))
    counts = {"rows": 0, "iocs": 0, "empty": 0}
    with Path(path).open("a", encoding="utf-8") as file:
        for index, event in enumerate(todo, 1):
            try:
                row = extract(event, feeds)
            except Exception as error:  # 한 기사 실패로 전체를 멈추지 않는다
                print("[-] 보강 실패 {}: {}".format(event.get("url"), type(error).__name__))
                continue
            file.write(json.dumps(row, ensure_ascii=False) + "\n")
            file.flush()
            counts["rows"] += 1
            counts["iocs"] += len(row["ioc_article"])
            counts["empty"] += not row["body_chars"]
            if index % 25 == 0:
                print("    {}/{} — IOC {}건".format(index, len(todo), counts["iocs"]))
            time.sleep(pause)
    print("[+] IOC 보강 완료: 기사 {rows}건, IOC {iocs}건, 본문 없음 {empty}건".format(**counts))
    return counts


def main():
    for stream in (sys.stdout, sys.stderr):
        if stream and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, default=BACKFILL_DAYS)
    parser.add_argument("--limit", type=int)
    args = parser.parse_args()
    run(days=args.days, limit=args.limit)


if __name__ == "__main__":
    main()
