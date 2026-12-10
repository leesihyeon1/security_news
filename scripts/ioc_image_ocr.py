"""Bounded OCR for screenshots linked inside article bodies."""

import http.client
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

import common_utils
from ioc_feed import threat_types
from live_news import public_url


MAX_IMAGES_PER_ARTICLE = 3
MAX_NEW_IMAGES = 6
MAX_BYTES = 1_500_000
IMAGE_TYPES = {"image/png", "image/jpeg", "image/webp"}
SCREENSHOT = re.compile(r"ioc|indicator|sha-?256|sha-?1|md5|screenshot|fig(?:ure)?\b|침해\s*지표|해시|그림", re.I)


def article_images(containers, base):
    images = {}
    fallback = {}
    for container in containers:
        for node in container.find_all("img"):
            alt = str(node.get("alt") or "")
            figure = node.find_parent("figure")
            caption = figure.find("figcaption") if figure else None
            label = " ".join([alt, caption.get_text(" ", strip=True) if caption else ""])[:500]
            url = public_url(node.get("data-src") or node.get("src"), base)
            if not url or urlsplit(url).scheme != "https":
                continue
            # Fetch only same-origin screenshots. Text in cross-origin captions remains
            # usable evidence without loading an unrelated host.
            candidate = url if urlsplit(url).netloc.lower() == urlsplit(base).netloc.lower() else ""
            if SCREENSHOT.search(label) or common_utils.extract_iocs(label, limit=2):
                images[url] = {"url": candidate, "label": label}
            elif candidate and figure is not None and len(fallback) < MAX_IMAGES_PER_ARTICLE:
                fallback[url] = {"url": candidate, "label": label}
            if len(images) >= MAX_IMAGES_PER_ARTICLE:
                return list(images.values())
    return list({**images, **{k: v for k, v in fallback.items() if k not in images}}.values())[:MAX_IMAGES_PER_ARTICLE]


def download_image(url):
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.port not in (443, None)
            or parts.username or parts.password or not public_url(url)):
        return b""
    addresses = socket.getaddrinfo(parts.hostname, 443, type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
        return b""
    connection = http.client.HTTPSConnection(parts.hostname, timeout=3)
    # Pin the resolved public IP while keeping hostname verification and SNI.
    address = addresses[0][4][0]
    connection._create_connection = lambda _addr, timeout, source: socket.create_connection(
        (address, 443), timeout, source)
    try:
        connection.request("GET", (parts.path or "/") + (("?" + parts.query) if parts.query else ""),
                           headers={"Accept": "image/png,image/jpeg,image/webp"})
        with connection.getresponse() as response:
            if response.status != 200 or response.getheader("Content-Type", "").split(";")[0].lower() not in IMAGE_TYPES:
                return b""
            data = response.read(MAX_BYTES + 1)
            return data if len(data) <= MAX_BYTES else b""
    finally:
        connection.close()


def recognize(data, engine):
    options = dict(capture_output=True, timeout=6, check=False,
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if engine == "windows":
        result = subprocess.run([sys.executable, str(Path(__file__).with_name("windows_ioc_ocr.py"))],
                                input=data, **options)
    else:
        result = subprocess.run([engine, "stdin", "stdout", "--psm", "11"], input=data, **options)
    return result.stdout.decode("utf-8", "replace")[:12000] if result.returncode == 0 else None


def extract_image(url, engine):
    try:
        data = download_image(url)
        if not data:
            return []
        text = recognize(data, engine)
        if text is not None:
            return [{**item, "threat_types": threat_types(item, text)}
                    for item in common_utils.extract_iocs(text, limit=30)]
    except (OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException):
        pass
    return None


def image_indicators(events, now, cache_path=None):
    """Use a small daily OCR budget and reuse earlier results from a single cache."""
    configured = os.environ.get("IOC_TESSERACT_PATH", "")
    engine = shutil.which(configured or "tesseract")
    if not engine and os.name == "nt":
        default = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Tesseract-OCR" / "tesseract.exe"
        engine = str(default) if default.is_file() else None
        if not engine and importlib.util.find_spec("winrt") is not None:
            engine = "windows"
    cache_path = cache_path or common_utils.STATE_DIR / "ioc-image-ocr.json"
    try:
        cache = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cache = {}
    if not isinstance(cache, dict):
        cache = {}
    pending = []
    attempted = set()
    for event in reversed(events):
        items = []
        for image in (event.get("ioc_images") or [])[:MAX_IMAGES_PER_ARTICLE]:
            url = str(image.get("url") or "")
            items.extend(common_utils.extract_iocs(image.get("label"), limit=20))
            if url and url in cache:
                items.extend(cache[url].get("items", []))
            elif url and engine and len(attempted) < MAX_NEW_IMAGES and url not in attempted:
                attempted.add(url)
                found = extract_image(url, engine)
                # 실패한 이미지도 기록한다 — 수집 회차마다(5분) 같은 이미지를 다시 내려받지 않게.
                cache[url] = {"at": now.isoformat(), "items": found or []}
                if found:
                    items.extend(found)
        if items:
            pending.append((event, items))
    if attempted:
        cache = dict(sorted(cache.items(), key=lambda row: row[1].get("at", ""), reverse=True)[:500])
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
        tmp.replace(cache_path)
    return pending
