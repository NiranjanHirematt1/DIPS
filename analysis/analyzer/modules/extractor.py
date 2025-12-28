# dips/analysis/analyzer/modules/extractor.py
import re
from urllib.parse import urlparse

RE_IP = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
RE_URL = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
RE_DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}", re.IGNORECASE)

def extract_indicators(stream: bytes):
    text = ""
    try:
        text = stream.decode("latin1", errors="ignore")
    except Exception:
        text = ""
    ips = list(set(RE_IP.findall(text)))
    urls = list(set(RE_URL.findall(text)))
    domains = list(set(RE_DOMAIN.findall(text)))
    return {"ips": ips, "urls": urls, "domains": domains, "emails": []}
