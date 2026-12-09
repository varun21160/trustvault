"""
Offline, standalone audit-log verifier for TrustVault.
Imports NOTHING from app/ or SQLAlchemy.
"""

import argparse
import hashlib
import json
import sys

GENESIS_HASH = "0" * 64


def compute_entry_hash(row: dict) -> str:
    payload = {
        "ts": row["ts"],
        "actor_id": row["actor_id"],
        "action": row["action"],
        "document_id": row["document_id"],
        "target_user_id": row["target_user_id"],
        "ip": row["ip"],
        "outcome": row["outcome"],
        "details": row["details"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((row["prev_hash"] + canonical).encode("utf-8")).hexdigest()


def verify_file(path: str) -> tuple[bool, int | None]:
    expected_prev = GENESIS_HASH
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if obj.get("summary"):
                continue
            if obj["prev_hash"] != expected_prev:
                return False, obj["id"]
            if obj["entry_hash"] != compute_entry_hash(obj):
                return False, obj["id"]
            expected_prev = obj["entry_hash"]
    return True, None


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify an exported TrustVault audit_export.jsonl file offline.")
    parser.add_argument("path", help="Path to audit_export.jsonl")
    args = parser.parse_args()

    ok, broken_id = verify_file(args.path)
    if ok:
        print("OK")
        return 0
    print(f"BROKEN {broken_id}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
