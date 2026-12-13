"""Identify BleepingComputer editorial entries and reject indexed site pages."""

import re
from urllib.parse import urlsplit


SOURCE = "bleepingcomputer"
PUBLISHER_HOSTS = {"bleepingcomputer.com", "www.bleepingcomputer.com"}
EDITORIAL_PATH = re.compile(r"^/news/[^/]+/(?!page/?$)[^/]+/?$")
AGGREGATOR_PATH = re.compile(r"^/(?:rss/)?articles/[^/]+/?$")
NON_ARTICLE_TITLE = re.compile(
    r"^(?:[-–—\s]*bleeping\s?computer|[-–—\s]*|latest .+ news)$"
    r"|\s[-–—]\s(?:introductions|forum games|networking|windows (?:10|11)(?: support)?"
    r"|ransomware help & tech support|virus, trojan, spyware, and malware removal help"
    r"|am i infected\? what do i do\?|web browsing/email and other internet applications"
    r"|internal hardware|external hardware|all other applications|general security"
    r"|encryption methods and programs|bleeping computer)\s*$",
    re.IGNORECASE,
)


# BleepingComputer의 할인 광고(/offer/deals/)도 구글 뉴스에는 같은 사이트 기사로 올라온다(출처 URL이
# 사이트 첫 화면이라 경로로는 못 거른다). 제목의 판매가·할인 표현으로 거른다. 금액 뒤에 million·billion·k가
# 붙으면 피해액·몸값 같은 기사 수치라 광고로 보지 않는다(실측 735개 제목 중 54건이 걸렸고 모두 광고였다).
DEAL_TITLE = re.compile(
    r"\$\d{1,3}(?:\.\d{2})?(?![\d,.])(?!\s*(?:[mbk]\b|million|billion|thousand|trillion|bn\b))"
    r"|\b\d{1,2}% off\b|\blifetime (?:license|subscription|access|plan|deal)\b|\bstacksocial\b"
    r"|\b(?:black friday|cyber monday|prime day|holiday) (?:deal|price|sale)s?\b",
    re.IGNORECASE,
)


def _parts(url):
    try:
        parts = urlsplit(url or "")
    except ValueError:
        return None
    return parts if parts.scheme == "https" and not parts.username and not parts.password else None


def is_article(title, url, publisher_url=None):
    """Use the news-only query for opaque Google links, with a title/host guard."""
    title = " ".join((title or "").split())
    if NON_ARTICLE_TITLE.search(title) or DEAL_TITLE.search(title):
        return False
    link = _parts(url)
    if not link:
        return False
    if link.hostname in PUBLISHER_HOSTS:
        return bool(EDITORIAL_PATH.fullmatch(link.path))
    if link.hostname != "news.google.com" or not AGGREGATOR_PATH.fullmatch(link.path):
        return False
    if publisher_url is None:
        return True  # Saved records predate publisher metadata.
    publisher = _parts(publisher_url)
    return bool(publisher and publisher.hostname in PUBLISHER_HOSTS
                and (publisher.path in {"", "/"} or publisher.path.startswith("/news/")))
