"""Offline deterministic pytest suite for n8n-ai-automation-kit."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from companion_api.app import ServiceConfig, create_app
from companion_api.dedup import DedupStore
from companion_api.security import verify_webhook_signature

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS_DIR = REPO_ROOT / "workflows"


@pytest.mark.parametrize(
    "workflow_filename",
    [
        "lead_qualifier_to_sheets.json",
        "telegram_ai_support_router.json",
        "polygon_watchonly_payment_alert.json",
    ],
)
def test_n8n_workflow_json_graph_integrity(workflow_filename: str) -> None:
    path = WORKFLOWS_DIR / workflow_filename
    assert path.is_file(), f"Missing workflow file: {workflow_filename}"

    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data.get("name"), str) and data["name"].strip()
    assert isinstance(data.get("nodes"), list) and len(data["nodes"]) >= 5
    assert isinstance(data.get("connections"), dict)

    node_names: set[str] = set()
    node_ids: set[str] = set()
    for node in data["nodes"]:
        assert node["name"] not in node_names, f"Duplicate node name {node['name']}"
        assert node["id"] not in node_ids, f"Duplicate node id {node['id']}"
        assert node["type"].startswith("n8n-nodes-base.")
        node_names.add(node["name"])
        node_ids.add(node["id"])

    for source_name, branches in data["connections"].items():
        assert source_name in node_names, f"Unknown source node in connections: {source_name}"
        for output_group in branches.get("main", []):
            for edge in output_group:
                assert edge["node"] in node_names, f"Unknown target node: {edge['node']}"


def test_workflow_domain_constraints() -> None:
    lead_wf = json.loads((WORKFLOWS_DIR / "lead_qualifier_to_sheets.json").read_text(encoding="utf-8"))
    lead_types = {n["type"] for n in lead_wf["nodes"]}
    assert "n8n-nodes-base.webhook" in lead_types
    assert "n8n-nodes-base.googleSheets" in lead_types
    assert "n8n-nodes-base.errorTrigger" in lead_types

    tg_wf = json.loads((WORKFLOWS_DIR / "telegram_ai_support_router.json").read_text(encoding="utf-8"))
    tg_types = {n["type"] for n in tg_wf["nodes"]}
    assert "n8n-nodes-base.telegramTrigger" in tg_types
    assert "n8n-nodes-base.telegram" in tg_types
    assert len(tg_wf["connections"]["Intent Router"]["main"]) == 2

    poly_raw = (WORKFLOWS_DIR / "polygon_watchonly_payment_alert.json").read_text(encoding="utf-8")
    assert "eth_getLogs" in poly_raw
    assert "eth_blockNumber" in poly_raw
    # Watch-only enforcement: zero signing or transaction broadcast RPCs
    for forbidden in ("eth_sendRawTransaction", "eth_sendTransaction", "eth_sign", "privateKey"):
        assert forbidden not in poly_raw


def test_dedup_store_ttl_expiration(tmp_path: Path) -> None:
    store = DedupStore(tmp_path / "dedup.db", ttl_seconds=60)
    first = store.check_and_record(namespace="polygon", key_material="0xabc:0", now_epoch=1000.0)
    assert first.is_duplicate is False
    assert first.seen_count == 1

    second = store.check_and_record(namespace="polygon", key_material="0xabc:0", now_epoch=1020.0)
    assert second.is_duplicate is True
    assert second.seen_count == 2
    assert second.fingerprint == first.fingerprint

    # Expired after TTL window
    third = store.check_and_record(namespace="polygon", key_material="0xabc:0", now_epoch=1090.0)
    assert third.is_duplicate is False
    assert third.seen_count == 1


def test_companion_api_lead_validation_and_deduplication(tmp_path: Path) -> None:
    cfg = ServiceConfig(
        signing_secret="unit-test-hmac-secret-32-bytes-ok",
        tolerance_seconds=300,
        dedup_db_path=tmp_path / "api_dedup.db",
        dedup_ttl_seconds=3600,
    )
    client = TestClient(create_app(cfg))

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    payload = {
        "email": "  OPS.Lead@Example.COM ",
        "full_name": " Dana Ops ",
        "company": "Acme Logistics",
        "message": "Need automated invoice reconciliation in n8n.",
        "source": "landing_page",
        "budget_usd": 650,
    }
    r1 = client.post("/v1/leads/validate", json=payload)
    assert r1.status_code == 200
    body1 = r1.json()
    assert body1["valid"] is True
    assert body1["is_duplicate"] is False
    assert body1["normalized_lead"]["email"] == "ops.lead@example.com"

    # Re-sending identical normalized lead flags duplicate
    r2 = client.post("/v1/leads/validate", json=payload)
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["is_duplicate"] is True
    assert body2["seen_count"] == 2
    assert body2["fingerprint"] == body1["fingerprint"]

    # Invalid email rejected with HTTP 422
    bad = client.post(
        "/v1/leads/validate",
        json={"email": "not-an-email", "message": "hello world"},
    )
    assert bad.status_code == 422


def test_companion_api_webhook_signing_and_replay_protection(tmp_path: Path) -> None:
    secret = "unit-test-hmac-secret-32-bytes-ok"
    cfg = ServiceConfig(
        signing_secret=secret,
        tolerance_seconds=300,
        dedup_db_path=tmp_path / "sign_dedup.db",
    )
    client = TestClient(create_app(cfg))

    now_ts = int(time.time())
    event_payload = {
        "tx_hash": "0x1234abcd",
        "token": "USDC",
        "amount": 250.0,
    }

    signed = client.post(
        "/v1/webhooks/sign",
        json={"payload": event_payload, "timestamp": now_ts},
    )
    assert signed.status_code == 200
    sig_data = signed.json()
    assert sig_data["signature"].startswith("sha256=")
    assert sig_data["headers"]["X-Signature-256"] == sig_data["signature"]

    # Valid verification passes
    verified = client.post(
        "/v1/webhooks/verify",
        json={
            "payload": event_payload,
            "signature": sig_data["signature"],
            "timestamp": now_ts,
        },
    )
    assert verified.status_code == 200
    assert verified.json() == {"verified": True, "reason": "verified"}

    # Tampered amount fails verification
    tampered = client.post(
        "/v1/webhooks/verify",
        json={
            "payload": {**event_payload, "amount": 9999.0},
            "signature": sig_data["signature"],
            "timestamp": now_ts,
        },
    )
    assert tampered.json() == {"verified": False, "reason": "signature_mismatch"}

    # Replay timestamp outside tolerance fails
    ok, reason = verify_webhook_signature(
        payload=event_payload,
        signature_header=sig_data["signature"],
        timestamp=now_ts - 900,
        secret=secret,
        tolerance_seconds=300,
        now_epoch=now_ts,
    )
    assert ok is False
    assert reason == "timestamp_outside_tolerance"
