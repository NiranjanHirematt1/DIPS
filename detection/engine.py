#!/usr/bin/env python3
"""
DIPS Detection Engine - FIXED VERSION with Analyzer connection
"""

import threading
import queue
import time
import logging
import json
import os
import ipaddress
import re
import socket
import requests
import subprocess
import base64  # ADDED for encoding payload
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any, Tuple, Set
from collections import defaultdict, deque
from router import divert_ssh, divert_http
from router import divert_ssh, divert_http, initialize_router

# Get Cowrie config from router
from router import COWRIE_IP, COWRIE_PORT

ANALYZER_ENDPOINT = os.environ.get("DIPS_ANALYZER", "http://localhost:8000/ingest")

try:
    import ahocorasick as _ahoc
    USE_PYAHO = True
except Exception:
    _ahoc = None
    USE_PYAHO = False

from scapy.all import sniff, Raw, IP, TCP, UDP, conf

INTERFACE = os.environ.get("DIPS_IFACE", "eth0")
RULE_FILE = os.environ.get("DIPS_RULE_FILE", "rules.json")
SIEM_ENDPOINT = os.environ.get("DIPS_SIEM", "https://sftxogaxtzdjgpjmzngz.supabase.co/functions/v1/ingest")
LOG_FILE = os.environ.get("DIPS_LOG", "dips_events.jsonl")
CAPTURE_FILTER = os.environ.get("DIPS_PCAP_FILTER", "ip")
WORKER_COUNT = int(os.environ.get("DIPS_WORKERS", "4"))
TCP_REASSEMBLY_TIMEOUT = float(os.environ.get("DIPS_REASM_TIMEOUT", "120"))
RULE_RELOAD_INTERVAL = float(os.environ.get("DIPS_RULE_RELOAD", "5"))
DEFAULT_ACTION = os.environ.get("DIPS_DEFAULT_ACTION", "ALLOW")
SIEM_API_KEY = "ajf83hf92hf92hf92hff28fh28fh2fh2f"

logger = logging.getLogger("dips")
logger.setLevel(logging.INFO)
fh = logging.FileHandler("dips_engine.log")
fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
fh.setFormatter(fmt)
logger.addHandler(fh)
ch = logging.StreamHandler()
ch.setFormatter(fmt)
logger.addHandler(ch)

@dataclass
class Rule:
    id: str
    name: str
    priority: int = 100
    src_cidr: Optional[str] = None
    dst_cidr: Optional[str] = None
    src_ports: Optional[List[int]] = None
    dst_ports: Optional[List[int]] = None
    protocol: Optional[str] = None
    ac_patterns: List[bytes] = field(default_factory=list)
    regexes: List[str] = field(default_factory=list)
    action: str = "DIVERT"
    tags: List[str] = field(default_factory=list)

    _compiled_regexes: List[Any] = field(default_factory=list, init=False, repr=False)
    _src_net: Optional[ipaddress._BaseNetwork] = field(default=None, init=False, repr=False)
    _dst_net: Optional[ipaddress._BaseNetwork] = field(default=None, init=False, repr=False)

    def compile(self):
        if self.src_cidr:
            self._src_net = ipaddress.ip_network(self.src_cidr, strict=False)
        if self.dst_cidr:
            self._dst_net = ipaddress.ip_network(self.dst_cidr, strict=False)
        self._compiled_regexes = [re.compile(r, flags=re.IGNORECASE | re.DOTALL) for r in self.regexes]

    def header_matches(self, pkt_meta: Dict[str, Any]) -> bool:
        if self.protocol and self.protocol.upper() != "ANY":
            if pkt_meta.get("proto","").upper() != self.protocol.upper():
                return False
        if self._src_net:
            try:
                if ipaddress.ip_address(pkt_meta.get("src_ip")) not in self._src_net:
                    return False
            except Exception:
                return False
        if self._dst_net:
            try:
                if ipaddress.ip_address(pkt_meta.get("dst_ip")) not in self._dst_net:
                    return False
            except Exception:
                return False
        if self.src_ports and pkt_meta.get("src_port") not in self.src_ports:
            return False
        if self.dst_ports and pkt_meta.get("dst_port") not in self.dst_ports:
            return False
        return True

class AhoWrapper:
    def __init__(self):
        self.automaton = None
        self.pattern_id_to_rule_idxs = defaultdict(list)
        self.patterns = []

    def build(self, rules: List[Rule]):
        self.pattern_id_to_rule_idxs.clear()
        self.patterns = []
        pat_counter = 0
        if USE_PYAHO:
            A = _ahoc.Automaton()
        else:
            class Node:
                __slots__ = ("children","fail","outputs")
                def __init__(self):
                    self.children = {}
                    self.fail = None
                    self.outputs = set()
            self._root = Node()

        for ridx, r in enumerate(rules):
            for pat in r.ac_patterns:
                if not isinstance(pat, (bytes,bytearray)):
                    pat = pat.encode("latin1", errors="ignore")
                if USE_PYAHO:
                    A.add_word(pat, pat_counter)
                else:
                    node = self._root
                    for b in pat:
                        if b not in node.children:
                            node.children[b] = Node()
                        node = node.children[b]
                    node.outputs.add(pat_counter)
                self.patterns.append(pat)
                self.pattern_id_to_rule_idxs[pat_counter].append(ridx)
                pat_counter += 1

        if USE_PYAHO:
            A.make_automaton()
            self.automaton = A
        else:
            from collections import deque
            q = deque()
            self._root.fail = self._root
            for child in list(self._root.children.values()):
                child.fail = self._root
                q.append(child)
            while q:
                n = q.popleft()
                for b, child in list(n.children.items()):
                    q.append(child)
                    f = n.fail
                    while f is not self._root and b not in f.children:
                        f = f.fail
                    child.fail = f.children[b] if b in f.children else self._root
                    child.outputs |= child.fail.outputs
            self.automaton = self._root

    def search(self, data: bytes) -> Set[int]:
        found = set()
        if not data:
            return found
        if USE_PYAHO:
            for end_index, pat_id in self.automaton.iter(data):
                found.add(pat_id)
            return found
        node = self.automaton
        for b in data:
            while node is not self.automaton and b not in node.children:
                node = node.fail
            if b in node.children:
                node = node.children[b]
            if node.outputs:
                found |= node.outputs
        return found

class StreamBuffer:
    def __init__(self):
        self.lock = threading.Lock()
        self.streams = {}

    def _key(self, src, dst, sport, dport):
        return (src, dst, sport, dport)

    def add_segment(self, src, dst, sport, dport, payload):
        if not payload:
            return None
        k = self._key(src,dst,sport,dport)
        with self.lock:
            s = self.streams.get(k)
            if s is None:
                s = {"buf": bytearray(), "last_seen": time.time()}
                self.streams[k] = s
            s["buf"].extend(payload)
            s["last_seen"] = time.time()
            return bytes(s["buf"])

    def get_stream(self, src, dst, sport, dport):
        k = self._key(src,dst,sport,dport)
        with self.lock:
            s = self.streams.get(k)
            return bytes(s["buf"]) if s else b""

    def gc(self, timeout=TCP_REASSEMBLY_TIMEOUT):
        now = time.time()
        with self.lock:
            stale = [k for k,v in self.streams.items() if now - v["last_seen"] > timeout]
            for k in stale:
                del self.streams[k]

class DetectionEngine:
    def __init__(self):
        self.rules: List[Rule] = []
        self.rule_lock = threading.Lock()
        self.ac = AhoWrapper()
        self.rule_id_index = {}
        self.streambuf = StreamBuffer()

    def load_rules_from_file(self, path: str):
        if not os.path.exists(path):
            logger.warning("Rule file %s not found", path)
            return
        with open(path,"r") as f:
            raw = json.load(f)
        new_rules = []
        for r in raw.get("rules", []):
            rule = Rule(
                id=r.get("id"),
                name=r.get("name","unnamed"),
                priority=r.get("priority",100),
                src_cidr=r.get("src_cidr"),
                dst_cidr=r.get("dst_cidr"),
                src_ports=r.get("src_ports"),
                dst_ports=r.get("dst_ports"),
                protocol=r.get("protocol","ANY"),
                ac_patterns=[p.encode("latin1") if isinstance(p,str) else p for p in r.get("ac_patterns",[])],
                regexes=r.get("regexes",[]),
                action=r.get("action","DIVERT"),
                tags=r.get("tags",[])
            )
            rule.compile()
            new_rules.append(rule)
        with self.rule_lock:
            self.rules = sorted(new_rules, key=lambda x: x.priority)
            self.rule_id_index = {r.id:i for i,r in enumerate(self.rules)}
            self.ac.build(self.rules)
        logger.info("Loaded %d rules", len(self.rules))

    def detect(self, pkt_meta: Dict[str,Any], payload: bytes) -> Dict[str,Any]:
        start = time.time()
        with self.rule_lock:
            rules_snapshot = list(self.rules)
            ac_wrapper = self.ac
        if not rules_snapshot:
            return {"verdict": DEFAULT_ACTION, "matched_rule_id": None, "reason": None, "ac_hits": []}

        ac_hits = ac_wrapper.search(payload) if payload else set()
        candidate_rule_idxs: Set[int] = set()

        if ac_hits:
            for pid in ac_hits:
                for ridx in ac_wrapper.pattern_id_to_rule_idxs.get(pid, []):
                    candidate_rule_idxs.add(ridx)
        else:
            candidate_rule_idxs = {i for i,r in enumerate(rules_snapshot) if not r.ac_patterns}

        ordered = sorted(candidate_rule_idxs, key=lambda i: rules_snapshot[i].priority)
        matched = None
        match_reason = None
        matched_ac_patterns = []
        payload_text = None
        for ridx in ordered:
            rule = rules_snapshot[ridx]
            if not rule.header_matches(pkt_meta):
                continue
            if rule.ac_patterns:
                rule_pattern_ids = [pid for pid, rlist in ac_wrapper.pattern_id_to_rule_idxs.items() if ridx in rlist]
                if not any(pid in ac_hits for pid in rule_pattern_ids):
                    continue
                matched_ac_patterns = [ac_wrapper.patterns[pid] for pid in rule_pattern_ids if pid in ac_hits]
            if rule._compiled_regexes:
                if payload_text is None:
                    payload_text = payload.decode("latin1", errors="ignore")
                regex_ok = False
                for cre in rule._compiled_regexes:
                    if cre.search(payload_text):
                        regex_ok = True
                        match_reason = f"regex:{cre.pattern}"
                        break
                if not regex_ok:
                    continue
            matched = rule
            if not match_reason:
                match_reason = "ac" if matched_ac_patterns else "header"
            break

        verdict = matched.action if matched else DEFAULT_ACTION
        elapsed = (time.time()-start)*1000
        return {
            "verdict": verdict,
            "matched_rule_id": matched.id if matched else None,
            "matched_rule_name": matched.name if matched else None,
            "reason": match_reason,
            "ac_hits": [p.decode("latin1",errors="ignore") for p in matched_ac_patterns],
            "processing_ms": int(elapsed),
            "pkt_meta": pkt_meta
        }

class EngineService:
    def __init__(self, interface=INTERFACE):
        self.interface = interface
        self.capture_q = queue.Queue(maxsize=10000)
        self.engine = DetectionEngine()
        self.running = threading.Event()
        self.workers = []
        self.rule_mtime = 0.0

    def start(self):
        self.running.set()
        self.engine.load_rules_from_file(RULE_FILE)
        self.rule_mtime = os.path.getmtime(RULE_FILE) if os.path.exists(RULE_FILE) else 0.0
        threading.Thread(target=self._rule_reloader, daemon=True).start()
        threading.Thread(target=self._gc_reassembly_loop, daemon=True).start()
        for i in range(WORKER_COUNT):
            t = threading.Thread(target=self._worker_loop, name=f"worker-{i}", daemon=True)
            t.start()
            self.workers.append(t)
        tcap = threading.Thread(target=self._capture_loop, name="capture", daemon=True)
        tcap.start()
        logger.info("EngineService started. Interface=%s workers=%d", self.interface, WORKER_COUNT)

    def stop(self):
        self.running.clear()

    def _rule_reloader(self):
        while self.running.is_set():
            try:
                if os.path.exists(RULE_FILE):
                    m = os.path.getmtime(RULE_FILE)
                    if m != self.rule_mtime:
                        logger.info("Detected rule file change; reloading")
                        self.engine.load_rules_from_file(RULE_FILE)
                        self.rule_mtime = m
            except Exception as e:
                logger.exception("Rule reload error: %s", e)
            time.sleep(RULE_RELOAD_INTERVAL)

    def _gc_reassembly_loop(self):
        while self.running.is_set():
            try:
                self.engine.streambuf.gc()
            except Exception:
                logger.exception("Reassembly GC error")
            time.sleep(30)

    def _worker_loop(self):
        while self.running.is_set():
            try:
                item = self.capture_q.get(timeout=1)
            except queue.Empty:
                continue
            try:
                self._process_item(item)
            except Exception:
                logger.exception("Worker processing error")
            finally:
                self.capture_q.task_done()

    def _process_item(self, pkt):
        src = pkt["src"]
        dst = pkt["dst"]
        sport = pkt.get("sport")
        dport = pkt.get("dport")
        proto = pkt.get("proto")
        raw = pkt.get("payload", b"")
        if proto == "TCP":
            stream_payload = self.engine.streambuf.add_segment(src,dst,sport,dport, raw) or raw
        else:
            stream_payload = raw
        pkt_meta = {"src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport, "proto": proto}
        res = self.engine.detect(pkt_meta, stream_payload)
        self._handle_verdict(res, pkt_meta, stream_payload)

    def _handle_verdict(self, res: Dict[str,Any], pkt_meta: Dict[str,Any], payload: bytes):
        event = {
            "schema_version": "1.0",
            "component": "detection_engine",
            "component_id": "engine-01",
            "event_class": "network_detection",

            "ts": time.time(),
            "verdict": res["verdict"],

            "rule": {
                "id": res["matched_rule_id"],
                "name": res["matched_rule_name"],
                "reason": res["reason"]
        },

            "packet": pkt_meta,
            "artifacts": {
                "ac_hits": res["ac_hits"]
        }
    }
        with open(LOG_FILE,"a") as lf:
            lf.write(json.dumps(event) + "\n")
        logger.info("Event: %s %s -> %s rule=%s", pkt_meta["src_ip"], pkt_meta["dst_ip"], res["verdict"], res["matched_rule_id"])
        
        # SIEM export (non-blocking thread)
        if SIEM_ENDPOINT:
            threading.Thread(target=send_to_siem, args=(SIEM_ENDPOINT, event), daemon=True).start()
        
        # ====== NEW: Send to Analyzer ======
        if res["verdict"] == "DIVERT":
            threading.Thread(
                target=send_to_analyzer, 
                args=(pkt_meta, payload, res), 
                daemon=True
            ).start()
        # ===================================
        
        # Dispatcher hook
        if res["verdict"] == "DIVERT":
            try:
                integrate_dispatcher(pkt_meta, payload, res)
            except Exception:
                logger.exception("Dispatcher hook failed")

    def _capture_loop(self):
        def _skb(p):
            try:
                if IP in p:
                    ip = p[IP]
                    src = ip.src
                    dst = ip.dst
                    proto = None
                    sport = None
                    dport = None
                    payload = b""
                    if TCP in ip:
                        t = ip[TCP]
                        proto = "TCP"
                        sport = t.sport
                        dport = t.dport
                        if Raw in t:
                            payload = bytes(t[Raw].load)
                    elif UDP in ip:
                        u = ip[UDP]
                        proto = "UDP"
                        sport = u.sport
                        dport = u.dport
                        if Raw in u:
                            payload = bytes(u[Raw].load)
                    else:
                        proto = ip.proto
                    pkt = {"src":src,"dst":dst,"sport":sport,"dport":dport,"proto":proto,"payload":payload}
                    try:
                        self.capture_q.put_nowait(pkt)
                    except queue.Full:
                        logger.warning("Capture queue full; dropping packet")
            except Exception:
                logger.exception("Packet processing error")
        logger.info("Starting sniff on iface=%s filter=%s", self.interface, CAPTURE_FILTER)
        sniff(iface=self.interface, prn=_skb, filter=CAPTURE_FILTER, store=0)

def send_to_siem(endpoint: str, event: Dict[str, Any]):
    try:
        pkt = event["packet"]

        # --- SIEM adapter (required fields) ---
        siem_event = {
            # REQUIRED BY SIEM
            "event_type": event["rule"]["name"] or "generic_detection",
            "src_ip": pkt["src_ip"],
            "dst_ip": pkt["dst_ip"],
            "session_id": f"eng-{pkt['src_ip']}-{int(event['ts'])}",

            # ORIGIN / CONTEXT
            "component": "detection",
            "component_id": event["component_id"],
            "event_class": event["event_class"],
            "schema_version": event["schema_version"],

            # RAW DETAILS (kept for analysis)
            "verdict": event["verdict"],
            "rule": event["rule"],
            "packet": pkt,
            "artifacts": event.get("artifacts", {}),
            "ts": event["ts"]
        }

        headers = {
            "Content-Type": "application/json",
            "x-api-key": SIEM_API_KEY
        }

        resp = requests.post(endpoint, json=siem_event, headers=headers, timeout=2)
        if resp.status_code >= 300:
            logger.warning(
                "SIEM send failed code=%d text=%s",
                resp.status_code,
                resp.text
            )

    except Exception:
        logger.exception("SIEM export error")



# ====== NEW FUNCTION: Send to Analyzer ======
def send_to_analyzer(pkt_meta: Dict[str,Any], payload: bytes, detection_result: Dict[str,Any]):
    """
    Sends traffic data to the Analysis Engine for deep inspection.
    Called when a threat is detected (DIVERT verdict).
    """
    try:
        # Encode payload as base64
        stream_b64 = base64.b64encode(payload).decode('utf-8')
        
        # Prepare analyzer payload
        analyzer_payload = {
            "pkt_meta": pkt_meta,
            "stream_b64": stream_b64,
            "detection_meta": detection_result
        }
        
        # Send to analyzer
        resp = requests.post(
            ANALYZER_ENDPOINT,
            json=analyzer_payload,
            timeout=5
        )
        
        if resp.status_code == 202:
            logger.info("Sent to analyzer: session accepted")
        else:
            logger.warning("Analyzer returned status %d", resp.status_code)
            
    except requests.exceptions.ConnectionError:
        logger.error("Cannot connect to Analyzer at %s - is it running?", ANALYZER_ENDPOINT)
    except Exception as e:
        logger.exception("Failed to send to analyzer: %s", e)
# ============================================

def integrate_dispatcher(pkt_meta, payload, detection_result):
    src = pkt_meta["src_ip"]
    dport = pkt_meta["dst_port"]

    if detection_result["verdict"] == "DIVERT":
        if dport == 22:
            divert_ssh(src)
        elif dport == 80:
            divert_http(src)


if __name__ == "__main__":
    # Initialize router FIRST
    initialize_router()
    
    svc = EngineService(interface=INTERFACE)
    try:
        svc.start()
        logger.info("Detection Engine running. Press Ctrl+C to stop.")
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Shutting down")
        svc.stop()