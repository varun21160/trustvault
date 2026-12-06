from collections import defaultdict
from collections.abc import Sequence
from datetime import timedelta

from app.models.audit_log import AuditLog


def detect_suspicious_activity(entries: Sequence[AuditLog]) -> list[str]:
    """
    Deterministic, rule-based suspicious activity detection.
    Returns human-readable alert strings. Never makes access decisions.
    """
    alerts: list[str] = []
    denied_by_actor: dict[str, list] = defaultdict(list)
    burst_by_actor: dict[str, list] = defaultdict(list)

    for e in entries:
        actor = str(e.actor_id) if e.actor_id else (e.ip or "unknown")
        if e.action == "access_denied":
            denied_by_actor[actor].append(e.ts)
        if e.action in ("share", "download"):
            burst_by_actor[actor].append(e.ts)

    for actor, timestamps in denied_by_actor.items():
        timestamps.sort()
        for i in range(len(timestamps)):
            window = [t for t in timestamps[i:] if t - timestamps[i] <= timedelta(minutes=15)]
            if len(window) >= 3:
                alerts.append(f"Repeated denied access ({len(window)}x in 15m) by actor {actor}")
                break

    for actor, timestamps in burst_by_actor.items():
        timestamps.sort()
        for i in range(len(timestamps)):
            window = [t for t in timestamps[i:] if t - timestamps[i] <= timedelta(minutes=10)]
            if len(window) >= 5:
                alerts.append(f"Burst of share/download activity ({len(window)}x in 10m) by actor {actor}")
                break

    return alerts
