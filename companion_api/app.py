"""FastAPI companion microservice for n8n validation, deduplication, and webhook signing."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator

from companion_api.dedup import DedupStore
from companion_api.security import sign_webhook_payload, verify_webhook_signature

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


@dataclass(frozen=True)
class ServiceConfig:
    signing_secret: str
    tolerance_seconds: int = 300
    dedup_db_path: Path = Path("data/dedup.db")
    dedup_ttl_seconds: int = 86400


def load_service_config(env: Mapping[str, str] | None = None) -> ServiceConfig:
    if env is None:
        load_dotenv()
        src: Mapping[str, str] = os.environ
    else:
        src = env

    secret = src.get("WEBHOOK_SIGNING_SECRET", "dev-local-hmac-secret-override-in-env").strip()
    tolerance = int(src.get("WEBHOOK_TOLERANCE_SECONDS", "300"))
    db_path = Path(src.get("DEDUP_DB_PATH", "data/dedup.db"))
    ttl = int(src.get("DEDUP_TTL_SECONDS", "86400"))
    return ServiceConfig(
        signing_secret=secret,
        tolerance_seconds=tolerance,
        dedup_db_path=db_path,
        dedup_ttl_seconds=ttl,
    )


class LeadPayload(BaseModel):
    email: str = Field(..., min_length=5, max_length=254)
    full_name: str = Field(default="", max_length=120)
    company: str = Field(default="", max_length=120)
    message: str = Field(..., min_length=3, max_length=4000)
    source: str = Field(default="web_form", max_length=64)
    budget_usd: float | None = Field(default=None, ge=0)

    @field_validator("email")
    @classmethod
    def validate_and_normalize_email(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not EMAIL_RE.match(normalized):
            raise ValueError("Invalid email address format")
        return normalized

    @field_validator("full_name", "company", "message", "source")
    @classmethod
    def strip_whitespace(cls, value: str) -> str:
        return value.strip()


class LeadValidationResponse(BaseModel):
    valid: bool
    is_duplicate: bool
    fingerprint: str
    seen_count: int
    normalized_lead: dict[str, Any]


class DedupCheckRequest(BaseModel):
    namespace: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    event_key: str = Field(..., min_length=1, max_length=512)


class DedupCheckResponse(BaseModel):
    fingerprint: str
    is_duplicate: bool
    seen_count: int
    first_seen_epoch: float


class WebhookSignRequest(BaseModel):
    payload: dict[str, Any]
    timestamp: int | None = None


class WebhookSignResponse(BaseModel):
    timestamp: int
    signature: str
    canonical_body: str
    headers: dict[str, str]


class WebhookVerifyRequest(BaseModel):
    payload: dict[str, Any]
    signature: str = Field(..., min_length=10)
    timestamp: int


class WebhookVerifyResponse(BaseModel):
    verified: bool
    reason: str


def create_app(config: ServiceConfig | None = None) -> FastAPI:
    cfg = config or load_service_config()
    store = DedupStore(cfg.dedup_db_path, ttl_seconds=cfg.dedup_ttl_seconds)

    api = FastAPI(
        title="n8n Companion Validation & Signing API",
        version="0.1.0",
        docs_url="/docs",
    )
    api.state.config = cfg
    api.state.dedup_store = store

    @api.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "active_dedup_keys": store.active_count(),
            "dedup_ttl_seconds": cfg.dedup_ttl_seconds,
        }

    @api.post("/v1/leads/validate", response_model=LeadValidationResponse)
    def validate_lead(lead: LeadPayload) -> LeadValidationResponse:
        normalized = lead.model_dump()
        dedup_material = {
            "email": normalized["email"],
            "source": normalized["source"],
            "message": normalized["message"],
        }
        res = store.check_and_record(namespace="lead_intake", key_material=dedup_material)
        return LeadValidationResponse(
            valid=True,
            is_duplicate=res.is_duplicate,
            fingerprint=res.fingerprint,
            seen_count=res.seen_count,
            normalized_lead=normalized,
        )

    @api.post("/v1/dedup/check", response_model=DedupCheckResponse)
    def check_dedup(req: DedupCheckRequest) -> DedupCheckResponse:
        res = store.check_and_record(namespace=req.namespace, key_material=req.event_key)
        return DedupCheckResponse(
            fingerprint=res.fingerprint,
            is_duplicate=res.is_duplicate,
            seen_count=res.seen_count,
            first_seen_epoch=res.first_seen_epoch,
        )

    @api.post("/v1/webhooks/sign", response_model=WebhookSignResponse)
    def sign_webhook(req: WebhookSignRequest) -> WebhookSignResponse:
        if not cfg.signing_secret:
            raise HTTPException(status_code=500, detail="Signing secret is not configured")
        envelope = sign_webhook_payload(
            req.payload,
            cfg.signing_secret,
            timestamp=req.timestamp,
        )
        return WebhookSignResponse(
            timestamp=envelope.timestamp,
            signature=envelope.signature_header,
            canonical_body=envelope.canonical_body,
            headers={
                "X-Webhook-Timestamp": str(envelope.timestamp),
                "X-Signature-256": envelope.signature_header,
            },
        )

    @api.post("/v1/webhooks/verify", response_model=WebhookVerifyResponse)
    def verify_webhook(req: WebhookVerifyRequest) -> WebhookVerifyResponse:
        ok, reason = verify_webhook_signature(
            payload=req.payload,
            signature_header=req.signature,
            timestamp=req.timestamp,
            secret=cfg.signing_secret,
            tolerance_seconds=cfg.tolerance_seconds,
        )
        return WebhookVerifyResponse(verified=ok, reason=reason)

    return api


app = create_app()
