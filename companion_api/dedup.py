"""SQLite-backed idempotency and deduplication store for n8n workflows."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class DedupResult:
    fingerprint: str
    is_duplicate: bool
    first_seen_epoch: float
    seen_count: int


class DedupStore:
    """Persistent TTL-aware deduplication store backed by SQLite WAL."""

    def __init__(self, db_path: Path | str, ttl_seconds: int = 86400) -> None:
        self.db_path = Path(db_path)
        self.ttl_seconds = max(1, int(ttl_seconds))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dedup_keys (
                    fingerprint TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    seen_count INTEGER NOT NULL DEFAULT 1
                );
                """
            )

    @staticmethod
    def compute_fingerprint(namespace: str, payload: dict[str, Any] | str) -> str:
        if isinstance(payload, str):
            canonical = payload.strip()
        else:
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        digest = hashlib.sha256(f"{namespace}:{canonical}".encode("utf-8")).hexdigest()
        return digest

    def check_and_record(
        self,
        *,
        namespace: str,
        key_material: dict[str, Any] | str,
        now_epoch: float | None = None,
    ) -> DedupResult:
        now = float(now_epoch if now_epoch is not None else time.time())
        cutoff = now - self.ttl_seconds
        fp = self.compute_fingerprint(namespace, key_material)

        with self._connect() as conn:
            conn.execute("DELETE FROM dedup_keys WHERE last_seen < ?", (cutoff,))
            row = conn.execute(
                "SELECT first_seen, seen_count FROM dedup_keys WHERE fingerprint = ?",
                (fp,),
            ).fetchone()

            if row is not None:
                new_count = int(row["seen_count"]) + 1
                conn.execute(
                    "UPDATE dedup_keys SET last_seen = ?, seen_count = ? WHERE fingerprint = ?",
                    (now, new_count, fp),
                )
                return DedupResult(
                    fingerprint=fp,
                    is_duplicate=True,
                    first_seen_epoch=float(row["first_seen"]),
                    seen_count=new_count,
                )

            conn.execute(
                """
                INSERT INTO dedup_keys (fingerprint, namespace, first_seen, last_seen, seen_count)
                VALUES (?, ?, ?, ?, 1)
                """,
                (fp, namespace, now, now),
            )
            return DedupResult(
                fingerprint=fp,
                is_duplicate=False,
                first_seen_epoch=now,
                seen_count=1,
            )

    def active_count(self) -> int:
        cutoff = time.time() - self.ttl_seconds
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM dedup_keys WHERE last_seen >= ?",
                (cutoff,),
            ).fetchone()
        return int(row["cnt"] if row else 0)
