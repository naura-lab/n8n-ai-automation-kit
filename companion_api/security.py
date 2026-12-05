"""HMAC-SHA256 webhook signing and replay-safe verification helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SignedWebhookEnvelope:
    timestamp: int
    signature_header: str
    canonical_body: str


def canonicalize_payload(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_webhook_payload(
    payload: dict[str, Any],
    secret: str,
    *,
    timestamp: int | None = None,
) -> SignedWebhookEnvelope:
    if not secret:
        raise ValueError("Webhook signing secret must not be empty.")
    ts = int(timestamp if timestamp is not None else time.time())
    body = canonicalize_payload(payload)
    signing_input = f"{ts}.{body}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return SignedWebhookEnvelope(
        timestamp=ts,
        signature_header=f"sha256={digest}",
        canonical_body=body,
    )


def verify_webhook_signature(
    *,
    payload: dict[str, Any],
    signature_header: str,
    timestamp: int,
    secret: str,
    tolerance_seconds: int = 300,
    now_epoch: int | None = None,
) -> tuple[bool, str]:
    if not secret:
        return False, "missing_server_secret"
    if not signature_header.startswith("sha256="):
        return False, "invalid_signature_prefix"

    now = int(now_epoch if now_epoch is not None else time.time())
    if abs(now - int(timestamp)) > max(1, tolerance_seconds):
        return False, "timestamp_outside_tolerance"

    expected = sign_webhook_payload(payload, secret, timestamp=timestamp)
    if not hmac.compare_digest(expected.signature_header, signature_header.strip()):
        return False, "signature_mismatch"

    return True, "verified"
