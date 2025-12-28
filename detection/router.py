import subprocess
import threading
import time
import logging
import requests
import uuid
from typing import Dict, Optional

# Configure logging
logger = logging.getLogger("dips.router")
logger.setLevel(logging.INFO)
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)

# Configuration
COWRIE_IP = "10.204.199.145"
COWRIE_PORT = 2222

REAL_HTTP_IP = "127.0.0.1"
REAL_HTTP_PORT = 8080

ANALYZER_IP = "127.0.0.1"
ANALYZER_PORT = 8000

TTL_SECONDS = 600  # 10 minutes default

# ============================================
# SIEM Configuration
# ============================================
SIEM_ROUTER_ENDPOINT = "https://sftxogaxtzdjgpjmzngz.supabase.co/functions/v1/ingest-router"
SIEM_API_KEY = "ajf83hf92hf92hf92hff28fh28fh2fh2f"
SIEM_ENABLED = True  # Set to False to disable SIEM reporting

# Diversion tracking
_ssh_diversions = {}  # {ip: expiry_timestamp}
_http_diversions = {}  # {ip: expiry_timestamp}
_diversion_lock = threading.Lock()
_cleanup_thread = None
_cleanup_running = threading.Event()


# ============================================
# SIEM Integration Function
# ============================================

def send_router_event_to_siem(event_type: str, src_ip: str, service: str, 
                               action: str, success: bool, details: Optional[Dict] = None):
    """
    Send router management events to SIEM
    
    Args:
        event_type: Type of event (e.g., "diversion_added", "diversion_expired")
        src_ip: Source IP being managed
        service: Service type ("ssh" or "http")
        action: Action taken ("add", "remove", "expire", "flush")
        success: Whether the operation succeeded
        details: Additional context (TTL, error message, etc.)
    """
    if not SIEM_ENABLED or not SIEM_ROUTER_ENDPOINT:
        return
    
    try:
        # Generate session ID for router event
        session_id = f"router-{src_ip}-{int(time.time())}-{uuid.uuid4().hex[:8]}"
        
        # Build packet metadata
        pkt_meta = {
            "src_ip": src_ip,
            "dst_ip": COWRIE_IP if service == "ssh" else ANALYZER_IP,
            "protocol": "TCP"
        }
        
        # Build findings based on event
        findings = [
            {
                "module": "router",
                "event_type": event_type,
                "service": service,
                "action": action,
                "success": success,
                "severity": "info" if success else "error"
            }
        ]
        
        # Add details if provided
        if details:
            findings[0].update(details)
        
        # Build indicators (the IP being managed)
        indicators = {
            "ips": [src_ip],
            "domains": [],
            "urls": []
        }
        
        # Build complete payload matching SIEM format
        payload = {
            "session_id": session_id,
            "pkt_meta": pkt_meta,
            "findings": findings,
            "indicators": indicators,
            "ingest_ts": time.time()
        }
        
        # Send to SIEM (non-blocking)
        headers = {
            "Content-Type": "application/json",
            "x-api-key": SIEM_API_KEY
        }
        
        resp = requests.post(
            SIEM_ROUTER_ENDPOINT,
            json=payload,
            headers=headers,
            timeout=2
        )
        
        if resp.status_code >= 300:
            logger.warning(
                "SIEM router event failed: HTTP %d for %s",
                resp.status_code,
                event_type
            )
        else:
            logger.debug("Sent router event to SIEM: %s for %s", event_type, src_ip)
            
    except requests.exceptions.Timeout:
        logger.warning("SIEM router event timeout for %s", src_ip)
    except requests.exceptions.ConnectionError:
        logger.error("Cannot connect to SIEM router endpoint")
    except Exception as e:
        logger.error("SIEM router event error: %s", e)


# ============================================
# Helper Functions
# ============================================

def run_command(cmd):
    """
    Execute shell command with error handling and logging
    Returns: (success: bool, stdout: str, stderr: str)
    """
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10
        )
        
        success = result.returncode == 0
        stdout = result.stdout.decode('utf-8').strip()
        stderr = result.stderr.decode('utf-8').strip()
        
        if not success:
            logger.error(
                "Command failed (exit %d): %s\nStderr: %s",
                result.returncode,
                ' '.join(cmd),
                stderr
            )
        else:
            logger.debug("Command succeeded: %s", ' '.join(cmd))
        
        return success, stdout, stderr
        
    except subprocess.TimeoutExpired:
        logger.error("Command timeout: %s", ' '.join(cmd))
        return False, "", "Command timeout"
    except Exception as e:
        logger.exception("Command execution error: %s", e)
        return False, "", str(e)


def _add_ssh_rule(src_ip: str) -> bool:
    """Add iptables rule to divert SSH traffic to Cowrie"""
    cmd = [
        "iptables", "-t", "nat", "-A", "PREROUTING",
        "-s", src_ip,
        "-p", "tcp", "--dport", "22",
        "-j", "DNAT", "--to-destination", f"{COWRIE_IP}:{COWRIE_PORT}"
    ]
    success, _, stderr = run_command(cmd)
    
    if success:
        logger.info("SSH diversion added: %s -> %s:%s", src_ip, COWRIE_IP, COWRIE_PORT)
    else:
        # Send failure to SIEM
        send_router_event_to_siem(
            event_type="diversion_add_failed",
            src_ip=src_ip,
            service="ssh",
            action="add",
            success=False,
            details={"error": stderr, "target": f"{COWRIE_IP}:{COWRIE_PORT}"}
        )
    
    return success


def _remove_ssh_rule(src_ip: str) -> bool:
    """Remove iptables SSH diversion rule"""
    cmd = [
        "iptables", "-t", "nat", "-D", "PREROUTING",
        "-s", src_ip,
        "-p", "tcp", "--dport", "22",
        "-j", "DNAT", "--to-destination", f"{COWRIE_IP}:{COWRIE_PORT}"
    ]
    success, _, stderr = run_command(cmd)
    
    if success:
        logger.info("SSH diversion removed: %s", src_ip)
    else:
        logger.warning("Failed to remove SSH rule for %s: %s", src_ip, stderr)
    
    return success


def _add_http_rule(src_ip: str) -> bool:
    """Add iptables rule to divert HTTP traffic to Analyzer"""
    cmd = [
        "iptables", "-t", "nat", "-A", "PREROUTING",
        "-s", src_ip,
        "-p", "tcp", "--dport", "80",
        "-j", "DNAT", "--to-destination", f"{ANALYZER_IP}:{ANALYZER_PORT}"
    ]
    success, _, stderr = run_command(cmd)
    
    if success:
        logger.info("HTTP diversion added: %s -> %s:%s", src_ip, ANALYZER_IP, ANALYZER_PORT)
    else:
        # Send failure to SIEM
        send_router_event_to_siem(
            event_type="diversion_add_failed",
            src_ip=src_ip,
            service="http",
            action="add",
            success=False,
            details={"error": stderr, "target": f"{ANALYZER_IP}:{ANALYZER_PORT}"}
        )
    
    return success


def _remove_http_rule(src_ip: str) -> bool:
    """Remove iptables HTTP diversion rule"""
    cmd = [
        "iptables", "-t", "nat", "-D", "PREROUTING",
        "-s", src_ip,
        "-p", "tcp", "--dport", "80",
        "-j", "DNAT", "--to-destination", f"{ANALYZER_IP}:{ANALYZER_PORT}"
    ]
    success, _, stderr = run_command(cmd)
    
    if success:
        logger.info("HTTP diversion removed: %s", src_ip)
    else:
        logger.warning("Failed to remove HTTP rule for %s: %s", src_ip, stderr)
    
    return success


def _cleanup_loop():
    """
    Background thread that removes expired diversions
    Runs continuously until stopped
    """
    logger.info("Router cleanup thread started")
    
    while _cleanup_running.is_set():
        time.sleep(5)  # Check every 5 seconds
        
        now = time.time()
        expired_ssh = []
        expired_http = []
        
        # Find expired diversions
        with _diversion_lock:
            for ip, expiry in _ssh_diversions.items():
                if now >= expiry:
                    expired_ssh.append(ip)
            
            for ip, expiry in _http_diversions.items():
                if now >= expiry:
                    expired_http.append(ip)
        
        # Remove expired SSH diversions
        for ip in expired_ssh:
            if _remove_ssh_rule(ip):
                with _diversion_lock:
                    _ssh_diversions.pop(ip, None)
                logger.info("Expired SSH diversion for %s", ip)
                
                # Send expiration event to SIEM
                send_router_event_to_siem(
                    event_type="diversion_expired",
                    src_ip=ip,
                    service="ssh",
                    action="expire",
                    success=True,
                    details={"reason": "TTL expired", "target": f"{COWRIE_IP}:{COWRIE_PORT}"}
                )
        
        # Remove expired HTTP diversions
        for ip in expired_http:
            if _remove_http_rule(ip):
                with _diversion_lock:
                    _http_diversions.pop(ip, None)
                logger.info("Expired HTTP diversion for %s", ip)
                
                # Send expiration event to SIEM
                send_router_event_to_siem(
                    event_type="diversion_expired",
                    src_ip=ip,
                    service="http",
                    action="expire",
                    success=True,
                    details={"reason": "TTL expired", "target": f"{ANALYZER_IP}:{ANALYZER_PORT}"}
                )
    
    logger.info("Router cleanup thread stopped")


def start_cleanup_thread():
    """Start the cleanup thread if not already running"""
    global _cleanup_thread
    
    if _cleanup_thread is not None and _cleanup_thread.is_alive():
        return  # Already running
    
    _cleanup_running.set()
    _cleanup_thread = threading.Thread(
        target=_cleanup_loop,
        name="router-cleanup",
        daemon=True
    )
    _cleanup_thread.start()
    logger.info("Router cleanup thread initialized")


def stop_cleanup_thread():
    """Stop the cleanup thread gracefully"""
    _cleanup_running.clear()
    if _cleanup_thread:
        _cleanup_thread.join(timeout=10)


# ============================================
# PUBLIC API - Called by Detection Engine
# ============================================

def divert_ssh(src_ip: str, ttl: Optional[int] = None):
    """Divert SSH traffic from src_ip to Cowrie honeypot"""
    if ttl is None:
        ttl = TTL_SECONDS
    
    expiry = time.time() + ttl
    
    with _diversion_lock:
        if src_ip in _ssh_diversions:
            # Already diverted, just update expiry
            _ssh_diversions[src_ip] = expiry
            logger.debug("Updated SSH diversion expiry for %s", src_ip)
            
            # Send update event to SIEM
            send_router_event_to_siem(
                event_type="diversion_updated",
                src_ip=src_ip,
                service="ssh",
                action="update",
                success=True,
                details={"ttl": ttl, "target": f"{COWRIE_IP}:{COWRIE_PORT}"}
            )
            return True
        
        # Add new diversion
        if _add_ssh_rule(src_ip):
            _ssh_diversions[src_ip] = expiry
            
            # Send success event to SIEM
            send_router_event_to_siem(
                event_type="diversion_added",
                src_ip=src_ip,
                service="ssh",
                action="add",
                success=True,
                details={"ttl": ttl, "target": f"{COWRIE_IP}:{COWRIE_PORT}"}
            )
            
            # Ensure cleanup thread is running
            start_cleanup_thread()
            return True
    
    return False


def divert_http(src_ip: str, ttl: Optional[int] = None):
    """
    Divert HTTP traffic from src_ip to Analyzer
    
    Args:
        src_ip: Source IP address to divert
        ttl: Time-to-live in seconds (default: TTL_SECONDS)
    """
    if ttl is None:
        ttl = TTL_SECONDS
    
    expiry = time.time() + ttl
    
    with _diversion_lock:
        if src_ip in _http_diversions:
            # Already diverted, just update expiry
            _http_diversions[src_ip] = expiry
            logger.debug("Updated HTTP diversion expiry for %s", src_ip)
            
            # Send update event to SIEM
            send_router_event_to_siem(
                event_type="diversion_updated",
                src_ip=src_ip,
                service="http",
                action="update",
                success=True,
                details={"ttl": ttl, "target": f"{ANALYZER_IP}:{ANALYZER_PORT}"}
            )
            return
        
        # Add new diversion
        if _add_http_rule(src_ip):
            _http_diversions[src_ip] = expiry
            
            # Send success event to SIEM
            send_router_event_to_siem(
                event_type="diversion_added",
                src_ip=src_ip,
                service="http",
                action="add",
                success=True,
                details={"ttl": ttl, "target": f"{ANALYZER_IP}:{ANALYZER_PORT}"}
            )
    
    # Ensure cleanup thread is running
    start_cleanup_thread()


def allow_http_default():
    """
    Add default rule: all normal HTTP goes to real server
    Call this once during initialization
    """
    cmd = [
        "iptables", "-t", "nat", "-A", "PREROUTING",
        "-p", "tcp", "--dport", "80",
        "-j", "DNAT", "--to-destination", f"{REAL_HTTP_IP}:{REAL_HTTP_PORT}"
    ]
    success, _, _ = run_command(cmd)
    
    if success:
        logger.info("Default HTTP routing enabled: -> %s:%s", REAL_HTTP_IP, REAL_HTTP_PORT)


# ============================================
# MANAGEMENT API - For manual control
# ============================================

def list_diversions() -> Dict:
    """
    Get all active diversions
    
    Returns:
        {
            "ssh": {"ip": {"expires_at": timestamp, "ttl_remaining": seconds}},
            "http": {"ip": {"expires_at": timestamp, "ttl_remaining": seconds}}
        }
    """
    now = time.time()
    
    with _diversion_lock:
        ssh_list = {
            ip: {
                "expires_at": expiry,
                "ttl_remaining": max(0, expiry - now)
            }
            for ip, expiry in _ssh_diversions.items()
        }
        
        http_list = {
            ip: {
                "expires_at": expiry,
                "ttl_remaining": max(0, expiry - now)
            }
            for ip, expiry in _http_diversions.items()
        }
    
    return {
        "ssh": ssh_list,
        "http": http_list,
        "total": len(ssh_list) + len(http_list)
    }


def remove_ssh_diversion(src_ip: str) -> bool:
    """
    Manually remove SSH diversion for specific IP
    
    Args:
        src_ip: IP address to stop diverting
        
    Returns:
        True if removed, False if not found or failed
    """
    with _diversion_lock:
        if src_ip not in _ssh_diversions:
            logger.warning("SSH diversion not found for %s", src_ip)
            return False
        
        if _remove_ssh_rule(src_ip):
            del _ssh_diversions[src_ip]
            logger.info("Manually removed SSH diversion for %s", src_ip)
            
            # Send manual removal event to SIEM
            send_router_event_to_siem(
                event_type="diversion_removed",
                src_ip=src_ip,
                service="ssh",
                action="remove",
                success=True,
                details={"reason": "manual removal", "target": f"{COWRIE_IP}:{COWRIE_PORT}"}
            )
            return True
    
    return False


def remove_http_diversion(src_ip: str) -> bool:
    """
    Manually remove HTTP diversion for specific IP
    
    Args:
        src_ip: IP address to stop diverting
        
    Returns:
        True if removed, False if not found or failed
    """
    with _diversion_lock:
        if src_ip not in _http_diversions:
            logger.warning("HTTP diversion not found for %s", src_ip)
            return False
        
        if _remove_http_rule(src_ip):
            del _http_diversions[src_ip]
            logger.info("Manually removed HTTP diversion for %s", src_ip)
            
            # Send manual removal event to SIEM
            send_router_event_to_siem(
                event_type="diversion_removed",
                src_ip=src_ip,
                service="http",
                action="remove",
                success=True,
                details={"reason": "manual removal", "target": f"{ANALYZER_IP}:{ANALYZER_PORT}"}
            )
            return True
    
    return False


def remove_all_diversions(src_ip: str) -> Dict[str, bool]:
    """
    Remove both SSH and HTTP diversions for an IP
    
    Args:
        src_ip: IP address to stop diverting
        
    Returns:
        {"ssh": bool, "http": bool}
    """
    return {
        "ssh": remove_ssh_diversion(src_ip),
        "http": remove_http_diversion(src_ip)
    }


def flush_all_diversions() -> Dict[str, int]:
    """
    Emergency: Remove ALL diversions
    
    Returns:
        {"ssh_removed": count, "http_removed": count}
    """
    ssh_count = 0
    http_count = 0
    
    with _diversion_lock:
        ssh_ips = list(_ssh_diversions.keys())
        http_ips = list(_http_diversions.keys())
    
    for ip in ssh_ips:
        if remove_ssh_diversion(ip):
            ssh_count += 1
    
    for ip in http_ips:
        if remove_http_diversion(ip):
            http_count += 1
    
    logger.warning("Flushed all diversions: %d SSH, %d HTTP", ssh_count, http_count)
    
    # Send flush event to SIEM
    send_router_event_to_siem(
        event_type="diversions_flushed",
        src_ip="0.0.0.0",  # Generic IP for bulk action
        service="all",
        action="flush",
        success=True,
        details={
            "ssh_removed": ssh_count,
            "http_removed": http_count,
            "total_removed": ssh_count + http_count,
            "reason": "manual flush"
        }
    )
    
    return {
        "ssh_removed": ssh_count,
        "http_removed": http_count,
        "total_removed": ssh_count + http_count
    }


# ============================================
# INITIALIZATION
# ============================================

def initialize_router():
    """
    Call this once when starting DIPS
    Sets up default routing and starts cleanup thread
    """
    logger.info("Initializing DIPS Router...")
    
    # Set default HTTP routing
    allow_http_default()
    
    # Start cleanup thread
    start_cleanup_thread()
    
    logger.info("Router initialized successfully")
    
    # Send initialization event to SIEM
    send_router_event_to_siem(
        event_type="router_initialized",
        src_ip="0.0.0.0",
        service="system",
        action="initialize",
        success=True,
        details={
            "cowrie_target": f"{COWRIE_IP}:{COWRIE_PORT}",
            "analyzer_target": f"{ANALYZER_IP}:{ANALYZER_PORT}",
            "ttl_default": TTL_SECONDS,
            "siem_enabled": SIEM_ENABLED
        }
    )