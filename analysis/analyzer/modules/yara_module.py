# dips/analysis/analyzer/modules/yara_module.py
import importlib
import os
from ..config import SETTINGS

try:
    import yara
    HAS_YARA = True
except Exception:
    HAS_YARA = False

_YARA_PATH = SETTINGS.YARA_RULE_PATH

def match_stream(stream: bytes):
    if not HAS_YARA or not os.path.exists(_YARA_PATH):
        return []
    try:
        rules = yara.compile(filepath=_YARA_PATH)
        matches = rules.match(data=stream)
        return [str(m) for m in matches]
    except Exception as e:
        return []
