# n8n-ai-automation-kit

Importable n8n workflow templates paired with a Python FastAPI companion microservice for payload normalization, SQLite idempotency deduplication, and HMAC-SHA256 webhook signing.

## Problem

Self-hosted n8n automations frequently run into three reliability gaps in production:
- Webhook retries and polling overlaps trigger duplicate CRM inserts, double notifications, or repeated LLM calls because n8n Code nodes lack persistent cross-execution idempotency state.
- Embedding HMAC signing logic and raw secrets inside inline JavaScript nodes scatters credentials across exported workflow JSON files.
- On-chain payment alerts often get built around wallet SDKs that hold private keys when public RPC `eth_getLogs` polling on a watch-only `0x...` address is sufficient and eliminates custody risk.

`n8n-ai-automation-kit` provides three production-ready n8n v1 workflow JSON templates alongside `companion_api`, a lightweight FastAPI sidecar that handles schema validation, TTL-backed SQLite deduplication, and replay-safe HMAC-SHA256 signatures.

## Architecture

```mermaid
flowchart LR
    subgraph N8N["n8n Workflow Engine (workflows/*.json)"]
        W1["lead_qualifier_to_sheets.json\nWebhook + LLM Classifier + Error Trigger"]
        W2["telegram_ai_support_router.json\nTelegram Trigger + Intent Router"]
        W3["polygon_watchonly_payment_alert.json\nSchedule + Public Polygon RPC Logs"]
    end

    subgraph API["Companion FastAPI Sidecar (companion_api/)"]
        VAL["POST /v1/leads/validate"]
        DEDUP["POST /v1/dedup/check"]
        SIGN["POST /v1/webhooks/sign & /verify"]
        DB[("SQLite WAL\ndedup_keys (TTL)")]
    end

    W1 --> VAL
    W2 --> DEDUP
    W3 --> DEDUP
    W3 --> SIGN
    VAL --> DB
    DEDUP --> DB
    W1 --> EXT1["Google Sheets + Ops Alert"]
    W2 --> EXT2["Telegram Auto-Reply / Admin Escalation"]
    W3 --> EXT3["Signed Payment Webhook"]
```

### Included Workflows

1. **`workflows/lead_qualifier_to_sheets.json`** — Receives inbound lead webhooks, normalizes and deduplicates via `/v1/leads/validate`, classifies intent/score (`0–100`) through an OpenAI-compatible JSON endpoint, appends qualified leads (`score >= 70` and non-duplicate) to Google Sheets, and routes execution failures through an `Error Trigger` alert branch.
2. **`workflows/telegram_ai_support_router.json`** — Processes Telegram `message` updates idempotently by `update_id`, classifies customer intent (`faq` vs `escalate`), sends grounded draft replies for routine FAQs, and forwards escalations to `SUPPORT_ADMIN_CHAT_ID`.
3. **`workflows/polygon_watchonly_payment_alert.json`** — Strictly watch-only Polygon USDC/USDT monitor. Polls `eth_blockNumber` and `eth_getLogs` for `Transfer(address,address,uint256)` events matching a public `POLYGON_WATCH_ADDRESS`, deduplicates by `tx_hash:log_index`, signs the event via `/v1/webhooks/sign`, and dispatches an `X-Signature-256` webhook. Never touches private keys or signing RPCs.

## Quickstart

### 1. Start the Companion FastAPI Service

Requires Python 3.11+.

```bash
python -m venv .venv
# Windows PowerShell
.venv\Scripts\Activate.ps1
# Linux / macOS
# source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
uvicorn companion_api.app:app --host 127.0.0.1 --port 8080
```

Interactive OpenAPI docs are served at `http://127.0.0.1:8080/docs`.

### 2. Import Workflows into n8n

1. In n8n, open **Workflows -> Import from File** and select any JSON file under `workflows/`.
2. Set the environment variables listed in `.env.example` (`COMPANY_COMPANION_API_URL`, `LLM_BASE_URL`, `LLM_API_KEY`, `POLYGON_RPC_URL`, `POLYGON_WATCH_ADDRESS`, `PAYMENT_ALERT_WEBHOOK_URL`, `SUPPORT_ADMIN_CHAT_ID`) in your n8n container or host environment.
3. Attach your Google Sheets or Telegram Bot credentials in the n8n credential store where applicable and activate the workflow.

## Testing

The offline `pytest` suite validates both the n8n JSON graph topology and the FastAPI companion endpoints without external network calls.

```bash
pytest -v
```

Covered checks:
- JSON syntax, unique node IDs/names, valid `n8n-nodes-base.*` types, and valid source/target connection edges across all 3 workflows.
- Domain invariants: `Error Trigger` presence in lead qualification, dual-branch router in Telegram support, and strict absence of signing/broadcast RPC methods in the watch-only Polygon monitor.
- SQLite `DedupStore` fingerprint determinism and TTL window expiry.
- FastAPI lead email normalization, HTTP `422` validation errors, duplicate detection, HMAC-SHA256 signing, payload tamper detection, and timestamp replay rejection.

## Structure

```text
n8n-ai-automation-kit/
├── companion_api/
│   ├── __init__.py
│   ├── app.py             # FastAPI routes (/health, /v1/leads/validate, /v1/dedup/check, /v1/webhooks/*)
│   ├── dedup.py           # SQLite WAL TTL-aware idempotency store
│   └── security.py        # Canonical JSON HMAC-SHA256 signing & replay verification
├── workflows/
│   ├── lead_qualifier_to_sheets.json
│   ├── polygon_watchonly_payment_alert.json
│   └── telegram_ai_support_router.json
├── tests/
│   └── test_kit.py        # Offline workflow graph + FastAPI test suite
├── .env.example
├── .gitignore
├── LICENSE
├── pyproject.toml
├── requirements.txt
└── README.md
```
