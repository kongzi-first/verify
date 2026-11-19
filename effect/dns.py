"""Optional per-source, per-CPU DNS token buckets; kept for DNS action modelling."""
import zlib

def replay_dns(rows: list[dict], policy, burst: float, cpus: int) -> list[bool]:
    """Share one per-source, per-CPU bucket among all observed DNS queries."""
    capacity = max(1.0, policy.limit * burst)
    buckets = {}
    dropped = []
    for row in rows:
        if row.get("dstIP") != policy.target or not row.get("dns_query"):
            dropped.append(False)
            continue
        flow = f"{row.get('srcIP')}:{row.get('srcPort')}:{row.get('dstIP')}:{row.get('dstPort')}"
        cpu = zlib.crc32(flow.encode()) % cpus
        key = (row["srcIP"], cpu)
        tokens, previous = buckets.get(key, (capacity, 0.0))
        tokens = min(capacity, tokens + max(0.0, row["ts"] - previous) * policy.limit)
        rejected = tokens < 1.0
        buckets[key] = (tokens if rejected else tokens - 1.0, row["ts"])
        dropped.append(rejected)
    return dropped

