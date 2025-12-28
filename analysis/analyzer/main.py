from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import Dict, Any, Optional
import base64
import uuid
import time
import logging
import sys
import os

# ============================================
# STEP 1: Import router from detection directory
# ============================================
ROUTER_AVAILABLE = False

def import_router_module():
    global ROUTER_AVAILABLE
    logger = logging.getLogger("dips.analysis")
    
    # Search for router.py
    possible_paths = [
        "../detection",           # relative from analyzer/
        "../../detection",        # if running from modules/
        "./detection",            # if running from root
        "detection"               # direct import attempt
    ]
    
    for path in possible_paths:
        abs_path = os.path.abspath(path)
        router_file = os.path.join(abs_path, 'router.py')
        
        if os.path.exists(router_file):
            logger.info(f"Found router.py at: {router_file}")
            if abs_path not in sys.path:
                sys.path.insert(0, abs_path)
            try:
                import router
                logger.info("Successfully imported router module")
                ROUTER_AVAILABLE = True
                return router
            except ImportError as e:
                logger.error(f"Failed to import: {e}")
    
    # Dummy module if not found
    logger.error("Router module not found - using dummy")
    # ... rest of DummyRouter code ...
    
    # Dummy module if not found
    logger.error("Router module not found - using dummy")
    class DummyRouter:
        @staticmethod
        def list_diversions():
            return {"ssh": {}, "http": {}, "total": 0}
        @staticmethod
        def divert_ssh(ip, ttl=None):
            pass
        @staticmethod
        def divert_http(ip, ttl=None):
            pass
        @staticmethod
        def remove_ssh_diversion(ip):
            return False
        @staticmethod
        def remove_http_diversion(ip):
            return False
        @staticmethod
        def remove_all_diversions(ip):
            return {"ssh": False, "http": False}
        @staticmethod
        def flush_all_diversions():
            return {"ssh_removed": 0, "http_removed": 0, "total_removed": 0}
    return DummyRouter()

# Import router
router = import_router_module()

# ============================================
# STEP 2: Regular imports
# ============================================

from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import Dict, Any, Optional

# Handle local imports
try:
    from .workers import AnalyzerWorkerPool
    from .storage import AnalysisStore
    from .config import SETTINGS
except ImportError:
    sys.path.insert(0, os.path.dirname(__file__))
    from workers import AnalyzerWorkerPool
    from storage import AnalysisStore
    from config import SETTINGS

# ============================================
# STEP 3: Setup logging and FastAPI
# ============================================

logger = logging.getLogger("dips.analysis")
logging.basicConfig(
    level=logging.INFO, 
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)

app = FastAPI(title="DIPS Analysis Engine", version="1.0")
store = AnalysisStore(SETTINGS.STORAGE_PATH)
workers = AnalyzerWorkerPool(store=store, worker_count=SETTINGS.WORKER_COUNT)

# ============================================
# STEP 4: Request Models
# ============================================

class IngestPayload(BaseModel):
    session_id: Optional[str] = None
    pkt_meta: Dict[str, Any]
    stream_b64: str
    detection_meta: Optional[Dict[str, Any]] = None


class DivertRequest(BaseModel):
    ip: str
    service: str  # "ssh" or "http"
    ttl: Optional[int] = None


# ============================================
# STEP 5: Lifecycle Events
# ============================================

@app.on_event("startup")
async def startup_event():
    workers.start()
    logger.info("Analyzer service started with %d workers", SETTINGS.WORKER_COUNT)


@app.on_event("shutdown")
async def shutdown_event():
    workers.stop()
    logger.info("Analyzer service stopped")


# ============================================
# STEP 6: Analysis Endpoints (Original)
# ============================================

@app.post("/ingest", status_code=202)
async def ingest(payload: IngestPayload, background_tasks: BackgroundTasks):
    """Accept traffic from Detection Engine for deep analysis"""
    sid = payload.session_id or str(uuid.uuid4())
    
    try:
        stream = base64.b64decode(payload.stream_b64)
    except Exception as e:
        logger.error("Invalid base64 in session %s: %s", sid, e)
        raise HTTPException(400, f"stream_b64 must be valid base64: {str(e)}")
    
    job = {
        "session_id": sid,
        "pkt_meta": payload.pkt_meta,
        "stream": stream,
        "detection_meta": payload.detection_meta or {},
        "received_at": time.time()
    }
    
    workers.enqueue(job)
    logger.info(
        "Accepted session %s from %s -> %s (%d bytes)", 
        sid[:8], 
        payload.pkt_meta.get("src_ip"), 
        payload.pkt_meta.get("dst_ip"),
        len(stream)
    )
    
    return {"accepted": True, "session_id": sid}


@app.get("/report/{session_id}")
def get_report(session_id: str):
    """Retrieve analysis report by session ID"""
    rec = store.get(session_id)
    if not rec:
        raise HTTPException(404, f"Session {session_id} not found")
    return rec


@app.get("/health")
def health():
    """Health check endpoint"""
    return {
        "status": "ok",
        "service": "dips-analyzer",
        "workers": SETTINGS.WORKER_COUNT,
        "queue_size": workers.q.qsize()
    }


# ============================================
# STEP 7: Management Endpoints (NEW)
# ============================================

@app.get("/manage/diversions")
def api_list_diversions():
    """
    List all active traffic diversions
    
    Example:
    curl http://localhost:8000/manage/diversions
    """
    if not ROUTER_AVAILABLE:
        raise HTTPException(
            503, 
            "Router module not available - check analyzer logs"
        )
    try:
        diversions = router.list_diversions()
        return diversions
    except Exception as e:
        logger.exception("Failed to list diversions")
        raise HTTPException(500, f"Failed to list diversions: {str(e)}")


@app.post("/manage/diversions")
def api_add_diversion(request: DivertRequest):
    """
    Manually add a diversion
    
    Example:
    curl -X POST http://localhost:8000/manage/diversions \
      -H "Content-Type: application/json" \
      -d '{"ip":"192.168.1.100","service":"ssh","ttl":600}'
    """
    ip = request.ip
    service = request.service.lower()
    ttl = request.ttl
    
    # Validate IP
    try:
        import ipaddress
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(400, f"Invalid IP address: {ip}")
    
    # Validate service
    if service not in ["ssh", "http"]:
        raise HTTPException(400, "service must be 'ssh' or 'http'")
    
    try:
        if service == "ssh":
            router.divert_ssh(ip, ttl=ttl)
        else:
            router.divert_http(ip, ttl=ttl)
        
        logger.info("Manual diversion added: %s (%s)", ip, service)
        
        return {
            "success": True,
            "ip": ip,
            "service": service,
            "message": f"{service.upper()} diversion added for {ip}"
        }
    except Exception as e:
        logger.exception("Failed to add diversion")
        raise HTTPException(500, f"Failed to add diversion: {str(e)}")


@app.delete("/manage/diversions/{ip}")
def api_remove_diversion(ip: str, service: Optional[str] = None):
    """
    Remove diversion for specific IP
    
    Examples:
    curl -X DELETE "http://localhost:8000/manage/diversions/192.168.1.100?service=ssh"
    curl -X DELETE http://localhost:8000/manage/diversions/192.168.1.100
    """
    # Validate IP
    try:
        import ipaddress
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(400, f"Invalid IP address: {ip}")
    
    try:
        if service:
            service = service.lower()
            if service not in ["ssh", "http"]:
                raise HTTPException(400, "service must be 'ssh' or 'http'")
            
            if service == "ssh":
                success = router.remove_ssh_diversion(ip)
            else:
                success = router.remove_http_diversion(ip)
            
            if not success:
                raise HTTPException(404, f"No {service} diversion found for {ip}")
            
            return {
                "success": True,
                "ip": ip,
                "service": service,
                "message": f"{service.upper()} diversion removed"
            }
        else:
            # Remove both
            result = router.remove_all_diversions(ip)
            
            if not any(result.values()):
                raise HTTPException(404, f"No diversions found for {ip}")
            
            return {
                "success": True,
                "ip": ip,
                "removed": result,
                "message": f"Removed diversions for {ip}"
            }
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Failed to remove diversion")
        raise HTTPException(500, f"Failed to remove diversion: {str(e)}")


@app.post("/manage/diversions/flush")
def api_flush_diversions():
    """
    Emergency: Remove ALL diversions
    
    Example:
    curl -X POST http://localhost:8000/manage/diversions/flush
    """
    try:
        result = router.flush_all_diversions()
        logger.warning("Manual flush: removed %d diversions", result["total_removed"])
        
        return {
            "success": True,
            **result,
            "message": "All diversions flushed"
        }
    except Exception as e:
        logger.exception("Failed to flush diversions")
        raise HTTPException(500, f"Failed to flush diversions: {str(e)}")


@app.get("/manage/status")
def api_router_status():
    """
    Get router status and statistics
    
    Example:
    curl http://localhost:8000/manage/status
    """
    try:
        diversions = router.list_diversions()
        
        return {
            "router": "ok",
            "active_diversions": diversions["total"],
            "ssh_diversions": len(diversions["ssh"]),
            "http_diversions": len(diversions["http"])
        }
    except Exception as e:
        logger.exception("Failed to get router status")
        return {
            "router": "error",
            "error": str(e)
        }


# ============================================
# Run with: uvicorn main:app --host 0.0.0.0 --port 8000
# ============================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)