"""Freshness of the last observation, independent of desired-state remediation."""
import os

RUNTIME_STALE_AFTER_SECONDS = int(os.getenv("RUNTIME_STALE_AFTER_SECONDS", "180"))
if RUNTIME_STALE_AFTER_SECONDS <= 0:
    raise ValueError("RUNTIME_STALE_AFTER_SECONDS must be positive")

OBSERVED_STATES = {"present", "missing", "disabled"}

# Use the same database transaction clock as the listing serializer.
FRESH_RUNTIME_SQL = """
    r.peer_id IS NOT NULL
    AND r.actual_state IN ('present', 'missing', 'disabled')
    AND r.collected_at BETWEEN
        now() - (%s * interval '1 second') AND now()
"""


def serialize_runtime(row, now):
    collected_at = row["runtime_collected_at"]
    observed = collected_at is not None and row["actual_state"] in OBSERVED_STATES
    age = (now - collected_at).total_seconds() if collected_at is not None else None
    fresh = observed and 0 <= age <= RUNTIME_STALE_AFTER_SECONDS
    return {
        "available": fresh,
        "actual_state": row["actual_state"],
        "sync_status": row["sync_status"],
        "endpoint_ip": row["endpoint_ip"],
        "endpoint_port": row["endpoint_port"],
        "latest_handshake_at": row["latest_handshake_at"],
        "rx_bytes_total": row["rx_bytes_total"],
        "tx_bytes_total": row["tx_bytes_total"],
        "collected_at": collected_at,
        "freshness": "fresh" if fresh else "stale" if observed else "not_collected",
        "age_seconds": max(0, age) if age is not None else None,
        "stale_after_seconds": RUNTIME_STALE_AFTER_SECONDS,
        # On absence, counters/handshake remain historical, not current telemetry.
        "telemetry_available": fresh and row["actual_state"] == "present",
    }
