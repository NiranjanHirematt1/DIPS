# dips/analysis/analyzer/config.py
from pydantic import BaseSettings

class Settings(BaseSettings):
    WORKER_COUNT: int = 4
    STORAGE_PATH: str = "analysis_events.jsonl"
    REGEX_SIG_FILE: str = "analysis/rules/regex_signatures.json"
    YARA_RULE_PATH: str = "analysis/rules/yara_rules.yar"
    SANDBOX_ENABLED: bool = False
    SIEM_ENDPOINT: str = "https://sftxogaxtzdjgpjmzngz.supabase.co/functions/v1/ingest"
    SIEM_API_KEY: str = "ajf83hf92hf92hf92hff28fh28fh2fh2f"
    AUTO_RULE_SUGGEST: bool = False
    DETECTION_RULE_PUSH: str = ""  # endpoint on Detection Engine to suggest rules

    class Config:
        env_prefix = "DIPS_ANAL_"

SETTINGS = Settings()
