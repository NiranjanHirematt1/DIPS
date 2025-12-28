import threading
import queue
import time
import json
import traceback
import logging
import sys
import os
import requests  # FIXED: Added at top level

from typing import Dict

# FIXED: Handle both package and standalone imports
try:
    from .modules import regex_module, entropy_module, extractor, yara_module, sandbox_stub
    from .storage import AnalysisStore
    from .config import SETTINGS
except ImportError:
    sys.path.insert(0, os.path.dirname(__file__))
    from modules import regex_module, entropy_module, extractor, yara_module, sandbox_stub
    from storage import AnalysisStore
    from config import SETTINGS

logger = logging.getLogger("dips.analysis.workers")


class AnalyzerWorkerPool:
    def __init__(self, store: AnalysisStore, worker_count: int = 4, qsize: int = 1000):
        self.q = queue.Queue(maxsize=qsize)
        self.threads = []
        self.running = threading.Event()
        self.worker_count = worker_count
        self.store = store
        logger.info("Initialized worker pool with %d workers", worker_count)

    def start(self):
        """Start all worker threads"""
        self.running.set()
        for i in range(self.worker_count):
            t = threading.Thread(
                target=self._worker, 
                name=f"analyzer-worker-{i}", 
                daemon=True
            )
            t.start()
            self.threads.append(t)
        logger.info("Started %d analyzer workers", self.worker_count)

    def stop(self):
        """Stop all workers and drain queue"""
        logger.info("Stopping workers...")
        self.running.clear()
        
        # Drain queue
        drained = 0
        while not self.q.empty():
            try:
                self.q.get_nowait()
                self.q.task_done()
                drained += 1
            except Exception:
                break
        
        if drained > 0:
            logger.warning("Drained %d unprocessed jobs", drained)
        
        logger.info("Workers stopped")

    def enqueue(self, job: Dict):
        """Add job to analysis queue"""
        try:
            self.q.put_nowait(job)
        except queue.Full:
            logger.error(
                "Analyzer queue full (%d), dropping job %s", 
                self.q.maxsize, 
                job.get("session_id", "unknown")
            )

    def _worker(self):
        """Worker thread main loop"""
        worker_name = threading.current_thread().name
        logger.debug("%s started", worker_name)
        
        while self.running.is_set():
            try:
                job = self.q.get(timeout=1)
            except queue.Empty:
                continue
            
            try:
                self._process(job)
            except Exception as e:
                logger.exception(
                    "%s failed processing session %s: %s", 
                    worker_name,
                    job.get("session_id", "unknown"),
                    e
                )
            finally:
                self.q.task_done()
        
        logger.debug("%s stopped", worker_name)

    def _process(self, job):
        """Process a single analysis job"""
        sid = job["session_id"]
        pkt_meta = job["pkt_meta"]
        stream = job["stream"]
        detection_meta = job.get("detection_meta", {})
        
        logger.info("Processing session %s (%d bytes)", sid[:8], len(stream))

        result = {
            "session_id": sid,
            "ingest_ts": time.time(),
            "pkt_meta": pkt_meta,
            "detection_meta": detection_meta,
            "findings": [],
            "indicators": {"ips": [], "domains": [], "urls": [], "emails": []},
            "metadata": {}
        }

        # 1) YARA scanning
        try:
            yara_matches = yara_module.match_stream(stream)
            if yara_matches:
                result["findings"].append({
                    "module": "yara", 
                    "matches": yara_matches,
                    "severity": "high"
                })
                logger.warning("YARA matches in %s: %s", sid[:8], yara_matches)
        except Exception as e:
            logger.error("YARA scan failed for %s: %s", sid[:8], e)
            result["findings"].append({"module": "yara", "error": str(e)})

        # 2) Regex signature matching
        try:
            sigs = regex_module.find_signatures(stream)
            if sigs:
                result["findings"].append({
                    "module": "regex", 
                    "matches": sigs,
                    "severity": "medium"
                })
                logger.info("Regex matches in %s: %s", sid[:8], sigs)
        except Exception as e:
            logger.error("Regex scan failed for %s: %s", sid[:8], e)
            result["findings"].append({"module": "regex", "error": str(e)})

        # 3) Entropy / encoding analysis
        try:
            ent = entropy_module.check_entropy(stream)
            result["metadata"]["entropy"] = ent
            if ent.get("suspicious"):
                result["findings"].append({
                    "module": "entropy", 
                    "score": ent,
                    "severity": "low"
                })
                logger.info("Suspicious entropy in %s: %.2f", sid[:8], ent.get("score", 0))
        except Exception as e:
            logger.error("Entropy check failed for %s: %s", sid[:8], e)
            result["findings"].append({"module": "entropy", "error": str(e)})

        # 4) Extract indicators (IPs, domains, URLs, emails)
        try:
            inds = extractor.extract_indicators(stream)
            for k, v in inds.items():
                result["indicators"].setdefault(k, []).extend(v)
            
            if any(result["indicators"].values()):
                logger.info(
                    "Extracted indicators from %s: %s", 
                    sid[:8], 
                    {k: len(v) for k, v in result["indicators"].items() if v}
                )
        except Exception as e:
            logger.error("Indicator extraction failed for %s: %s", sid[:8], e)
            result["findings"].append({"module": "extractor", "error": str(e)})

        # 5) Sandbox submission (async, non-blocking)
        try:
            if SETTINGS.SANDBOX_ENABLED:
                sandbox_result = sandbox_stub.submit_to_sandbox(sid, stream, pkt_meta)
                result["findings"].append({
                    "module": "sandbox", 
                    "status": sandbox_result
                })
                logger.info("Submitted %s to sandbox", sid[:8])
        except Exception as e:
            logger.error("Sandbox submission failed for %s: %s", sid[:8], e)
            result["findings"].append({"module": "sandbox", "error": str(e)})

        # 6) Store result locally
        try:
            self.store.save(result)
            logger.info("Saved analysis for %s", sid[:8])
        except Exception as e:
            logger.exception("Failed to save analysis for %s: %s", sid, e)

        # 7) Export to SIEM (non-blocking, best effort)
        if SETTINGS.SIEM_ENDPOINT:
            try:
                headers = {
                    "Content-Type": "application/json",
                    "x-api-key": SETTINGS.SIEM_API_KEY
                }
                resp = requests.post(
                    SETTINGS.SIEM_ENDPOINT, 
                    json=result, 
                    headers=headers, 
                    timeout=2
                )
                
                if resp.status_code >= 300:
                    logger.warning(
                        "SIEM export failed for %s: HTTP %d", 
                        sid[:8], 
                        resp.status_code
                    )
                else:
                    logger.debug("Exported %s to SIEM", sid[:8])
                    
            except requests.exceptions.Timeout:
                logger.warning("SIEM export timeout for %s", sid[:8])
            except requests.exceptions.ConnectionError:
                logger.error("Cannot connect to SIEM endpoint")
            except Exception as e:
                logger.error("SIEM export error for %s: %s", sid[:8], e)

        # 8) Rule suggestion feedback (optional)
        if SETTINGS.AUTO_RULE_SUGGEST and result["findings"]:
            try:
                suggest = {
                    "session_id": sid,
                    "indicators": result["indicators"],
                    "findings": [f.get("module") for f in result["findings"] if "module" in f],
                    "confidence": "medium"
                }
                
                if SETTINGS.DETECTION_RULE_PUSH:
                    requests.post(
                        SETTINGS.DETECTION_RULE_PUSH, 
                        json=suggest, 
                        timeout=2
                    )
                    logger.debug("Sent rule suggestion for %s", sid[:8])
                    
            except Exception as e:
                logger.debug("Rule suggestion failed for %s: %s", sid[:8], e)