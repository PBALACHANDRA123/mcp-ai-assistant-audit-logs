"""Construct and verify an allowlisted audit hash chain."""
import hashlib
import hmac
import json
import re

def evaluate(payload):
    if not isinstance(payload, dict):
        raise ValueError("Expected an object")
    events = payload["events"]
    if not isinstance(events, list) or len(events) > 500:
        raise ValueError("Provide up to 500 events")
    claimed = payload.get("head")
    if claimed is not None and (not isinstance(claimed, str) or not re.fullmatch(r"[a-f0-9]{64}", claimed)):
        raise ValueError("Head must be a lowercase hexadecimal SHA-256 digest")
    digest = "0" * 64
    projected = []
    for record in events:
        event = {key: record[key] for key in ("request_id", "tool", "outcome")}
        if any(not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", value) for value in event.values()):
            raise ValueError("Invalid audit field")
        if event["outcome"] not in {"ok", "error", "denied"}:
            raise ValueError("Unknown outcome")
        canonical = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(bytes.fromhex(digest) + canonical).hexdigest()
        projected.append({**event, "sha256": digest})
    return {"events": projected, "head": digest, "verified": None if claimed is None else hmac.compare_digest(claimed, digest)}
