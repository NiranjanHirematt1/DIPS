# dips/analysis/analyzer/storage.py
import json
import os
from typing import Optional

class AnalysisStore:
    def __init__(self, path: str = "analysis_events.jsonl"):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def save(self, record: dict):
        with open(self.path, "a") as f:
            f.write(json.dumps(record) + "\n")

    def get(self, session_id: str) -> Optional[dict]:
        if not os.path.exists(self.path):
            return None
        with open(self.path, "r") as f:
            for line in f:
                try:
                    r = json.loads(line)
                    if r.get("session_id") == session_id:
                        return r
                except Exception:
                    continue
        return None
