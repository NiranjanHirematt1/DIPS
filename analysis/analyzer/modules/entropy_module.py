# dips/analysis/analyzer/modules/entropy_module.py
import math
def shannon_entropy(data: bytes):
    if not data:
        return 0.0
    counts = {}
    for b in data:
        counts[b] = counts.get(b,0)+1
    length = len(data)
    ent = 0.0
    for v in counts.values():
        p = v/length
        ent -= p * math.log2(p)
    return ent

def check_entropy(stream: bytes):
    ent = shannon_entropy(stream)
    # heuristics:
    suspicious = ent > 6.5 and len(stream) > 50
    return {"entropy": ent, "suspicious": suspicious}
