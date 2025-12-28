# dips/analysis/analyzer/modules/regex_module.py
import re
import json
import os
from ..config import SETTINGS

_sigfile = SETTINGS.REGEX_SIG_FILE

def _load_signatures():
    if not os.path.exists(_sigfile):
        return []
    with open(_sigfile, "r") as f:
        data = json.load(f)
    # each entry: {"id":"S1","name":"shell_exec","pattern":"eval\\(|base64_decode"}
    out = []
    for e in data.get("sigs", []):
        try:
            out.append({"id": e["id"], "name": e.get("name"), "cre": re.compile(e["pattern"], flags=re.IGNORECASE|re.DOTALL)})
        except Exception:
            continue
    return out

_SIG_CACHE = None
_SIG_MTIME = 0

def _ensure():
    global _SIG_CACHE, _SIG_MTIME
    try:
        m = os.path.getmtime(_sigfile)
        if _SIG_CACHE is None or m != _SIG_MTIME:
            _SIG_CACHE = _load_signatures()
            _SIG_MTIME = m
    except Exception:
        _SIG_CACHE = []

def find_signatures(stream: bytes):
    _ensure()
    results = []
    if not _SIG_CACHE:
        return results
    text = None
    for s in _SIG_CACHE:
        if s.get("cre"):
            if text is None:
                try:
                    text = stream.decode("latin1", errors="ignore")
                except Exception:
                    text = ""
            if s["cre"].search(text):
                results.append({"id": s["id"], "name": s.get("name")})
    return results
