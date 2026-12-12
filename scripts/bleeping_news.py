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


def _parts(url):
    try:
        parts = urlsplit(url or "")
    except ValueError:
        return None
    return parts if parts.scheme == "https" and not parts.username and not parts.password else None


def is_article(title, url, publisher_url=None):
    """Use the news-only query for opaque Google links, with a title/host guard."""
    if NON_ARTICLE_TITLE.search(" ".join((title or "").split())):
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
