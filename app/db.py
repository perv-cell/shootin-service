from __future__ import annotations

import json
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Optional

from psycopg import Connection
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from app.config import settings

SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS licenses (
        id BIGSERIAL PRIMARY KEY,
        uuid TEXT NOT NULL UNIQUE,
        key_hash TEXT NOT NULL UNIQUE,
        key_hint TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active'
            CHECK (status IN ('active', 'revoked')),
        label TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        revoked_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS access_requests (
        id BIGSERIAL PRIMARY KEY,
        uuid TEXT NOT NULL UNIQUE,
        request_code TEXT NOT NULL UNIQUE,
        device_id TEXT NOT NULL,
        device_label TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'approved', 'rejected')),
        created_at TEXT NOT NULL,
        decided_at TEXT,
        license_id BIGINT REFERENCES licenses(id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS devices (
        id BIGSERIAL PRIMARY KEY,
        uuid TEXT NOT NULL UNIQUE,
        license_id BIGINT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
        device_id TEXT NOT NULL,
        device_label TEXT NOT NULL DEFAULT '',
        device_token_hash TEXT NOT NULL,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        last_sync_at TEXT,
        UNIQUE (license_id, device_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sync_snapshots (
        license_id BIGINT PRIMARY KEY REFERENCES licenses(id) ON DELETE CASCADE,
        payload_json JSONB NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        updated_at TEXT NOT NULL,
        updated_by_device TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        id BIGSERIAL PRIMARY KEY,
        event TEXT NOT NULL,
        details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS device_auth_requests (
        id BIGSERIAL PRIMARY KEY,
        uuid TEXT NOT NULL UNIQUE,
        license_id BIGINT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
        device_id TEXT NOT NULL,
        device_label TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'approved', 'rejected')),
        created_at TEXT NOT NULL,
        decided_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS notify_outbox (
        id BIGSERIAL PRIMARY KEY,
        kind TEXT NOT NULL,
        payload_json JSONB NOT NULL,
        created_at TEXT NOT NULL,
        delivered_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS issued_keys (
        request_code TEXT PRIMARY KEY,
        access_key TEXT NOT NULL,
        created_at TEXT NOT NULL,
        consumed_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS approval_votes (
        id BIGSERIAL PRIMARY KEY,
        subject_type TEXT NOT NULL
            CHECK (subject_type IN ('access', 'device')),
        subject_id BIGINT NOT NULL,
        telegram_user_id BIGINT NOT NULL,
        decision TEXT NOT NULL
            CHECK (decision IN ('approve', 'reject')),
        created_at TEXT NOT NULL,
        UNIQUE (subject_type, subject_id, telegram_user_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS approvers (
        telegram_user_id BIGINT PRIMARY KEY,
        display_name TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        created_by BIGINT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_access_requests_device_pending
        ON access_requests (device_id)
        WHERE status = 'pending'
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_device_auth_pending
        ON device_auth_requests (license_id, device_id)
        WHERE status = 'pending'
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_notify_outbox_undelivered
        ON notify_outbox (id)
        WHERE delivered_at IS NULL
    """,
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _uid() -> str:
    return str(uuid.uuid4())


def _as_json(value: Any) -> Any:
    """JSONB может прийти уже как dict; TEXT — как str."""
    if isinstance(value, (bytes, bytearray)):
        value = value.decode()
    if isinstance(value, str):
        return json.loads(value)
    return value


class ServerDB:
    def __init__(self, dsn: str | None = None) -> None:
        self.dsn = dsn or settings.database_url
        self._pool: ConnectionPool | None = None

    def _ensure_pool(self) -> ConnectionPool:
        if self._pool is None:
            self._pool = ConnectionPool(
                conninfo=self.dsn,
                min_size=1,
                max_size=10,
                kwargs={"row_factory": dict_row},
                open=True,
            )
        return self._pool

    @contextmanager
    def connect(self) -> Iterator[Connection]:
        pool = self._ensure_pool()
        with pool.connection() as conn:
            yield conn

    def close(self) -> None:
        if self._pool is not None:
            self._pool.close()
            self._pool = None

    def initialize(self) -> None:
        with self.connect() as conn:
            for stmt in SCHEMA_STATEMENTS:
                conn.execute(stmt)

    def audit(self, event: str, details: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO audit_log (event, details_json, created_at) VALUES (%s, %s, %s)",
                (event, Jsonb(details), _now()),
            )

    def enqueue_notify(self, kind: str, payload: dict[str, Any]) -> int:
        with self.connect() as conn:
            row = conn.execute(
                """
                INSERT INTO notify_outbox (kind, payload_json, created_at)
                VALUES (%s, %s, %s)
                RETURNING id
                """,
                (kind, Jsonb(payload), _now()),
            ).fetchone()
            return int(row["id"])

    def list_undelivered_notifications(self, limit: int = 50) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM notify_outbox
                WHERE delivered_at IS NULL
                ORDER BY id ASC
                LIMIT %s
                """,
                (limit,),
            ).fetchall()
            result = []
            for r in rows:
                item = dict(r)
                item["payload"] = _as_json(item.pop("payload_json"))
                result.append(item)
            return result

    def ack_notification(self, notify_id: int) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE notify_outbox SET delivered_at = %s WHERE id = %s",
                (_now(), notify_id),
            )

    def store_issued_key(self, request_code: str, access_key: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO issued_keys (request_code, access_key, created_at)
                VALUES (%s, %s, %s)
                ON CONFLICT (request_code) DO UPDATE SET
                    access_key = EXCLUDED.access_key,
                    created_at = EXCLUDED.created_at,
                    consumed_at = NULL
                """,
                (request_code, access_key, _now()),
            )

    def consume_issued_key(self, request_code: str) -> Optional[str]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT access_key FROM issued_keys
                WHERE request_code = %s AND consumed_at IS NULL
                """,
                (request_code,),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE issued_keys SET consumed_at = %s WHERE request_code = %s",
                (_now(), request_code),
            )
            return row["access_key"]

    def get_license(self, license_id: int) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM licenses WHERE id = %s", (license_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_licenses(self, status: Optional[str] = "active") -> list[dict]:
        with self.connect() as conn:
            if status:
                rows = conn.execute(
                    """
                    SELECT l.*,
                           (SELECT COUNT(*) FROM devices d WHERE d.license_id = l.id) AS devices_count
                    FROM licenses l
                    WHERE l.status = %s
                    ORDER BY l.created_at DESC
                    """,
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT l.*,
                           (SELECT COUNT(*) FROM devices d WHERE d.license_id = l.id) AS devices_count
                    FROM licenses l
                    ORDER BY l.created_at DESC
                    """
                ).fetchall()
            return [dict(r) for r in rows]

    def list_db_approver_ids(self) -> list[int]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT telegram_user_id FROM approvers ORDER BY created_at"
            ).fetchall()
            return [int(r["telegram_user_id"]) for r in rows]

    def list_approvers(self) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM approvers ORDER BY created_at"
            ).fetchall()
            return [dict(r) for r in rows]

    def add_approver(
        self,
        telegram_user_id: int,
        display_name: str = "",
        created_by: Optional[int] = None,
    ) -> bool:
        """True если добавлен новый, False если уже был."""
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT 1 FROM approvers WHERE telegram_user_id = %s",
                (int(telegram_user_id),),
            ).fetchone()
            if existing:
                return False
            conn.execute(
                """
                INSERT INTO approvers (telegram_user_id, display_name, created_at, created_by)
                VALUES (%s, %s, %s, %s)
                """,
                (int(telegram_user_id), display_name.strip()[:80], _now(), created_by),
            )
            return True

    def remove_approver(self, telegram_user_id: int) -> bool:
        with self.connect() as conn:
            cur = conn.execute(
                "DELETE FROM approvers WHERE telegram_user_id = %s",
                (int(telegram_user_id),),
            )
            return cur.rowcount > 0

    def add_vote(
        self, subject_type: str, subject_id: int, telegram_user_id: int, decision: str
    ) -> dict[str, Any]:
        """Пишет/обновляет голос. Возвращает сводку голосов."""
        now = _now()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO approval_votes
                    (subject_type, subject_id, telegram_user_id, decision, created_at)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (subject_type, subject_id, telegram_user_id)
                DO UPDATE SET decision = EXCLUDED.decision, created_at = EXCLUDED.created_at
                """,
                (subject_type, subject_id, int(telegram_user_id), decision, now),
            )
            rows = conn.execute(
                """
                SELECT telegram_user_id, decision FROM approval_votes
                WHERE subject_type = %s AND subject_id = %s
                """,
                (subject_type, subject_id),
            ).fetchall()
        votes = [dict(r) for r in rows]
        approve_ids = [v["telegram_user_id"] for v in votes if v["decision"] == "approve"]
        reject_ids = [v["telegram_user_id"] for v in votes if v["decision"] == "reject"]
        return {
            "votes": votes,
            "approve_count": len(approve_ids),
            "reject_count": len(reject_ids),
            "approve_ids": approve_ids,
            "reject_ids": reject_ids,
        }

    def create_request(self, request_code: str, device_id: str, device_label: str) -> dict:
        now = _now()
        with self.connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM access_requests
                WHERE device_id = %s AND status = 'pending'
                ORDER BY id DESC LIMIT 1
                """,
                (device_id,),
            ).fetchone()
            if existing:
                return dict(existing)
            row = conn.execute(
                """
                INSERT INTO access_requests
                    (uuid, request_code, device_id, device_label, status, created_at)
                VALUES (%s, %s, %s, %s, 'pending', %s)
                RETURNING *
                """,
                (_uid(), request_code, device_id, device_label.strip()[:80], now),
            ).fetchone()
            return dict(row)

    def get_request(self, request_id: int) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM access_requests WHERE id = %s", (request_id,)
            ).fetchone()
            return dict(row) if row else None

    def get_request_by_code(self, code: str) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM access_requests WHERE request_code = %s",
                (code.strip().upper(),),
            ).fetchone()
            return dict(row) if row else None

    def reject_request(self, request_id: int) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE access_requests
                SET status = 'rejected', decided_at = %s
                WHERE id = %s AND status = 'pending'
                """,
                (_now(), request_id),
            )

    def approve_request(
        self, request_id: int, key_hash: str, key_hint: str, label: str = ""
    ) -> Optional[dict]:
        now = _now()
        with self.connect() as conn:
            req = conn.execute(
                "SELECT * FROM access_requests WHERE id = %s AND status = 'pending'",
                (request_id,),
            ).fetchone()
            if not req:
                return None
            lic = conn.execute(
                """
                INSERT INTO licenses (uuid, key_hash, key_hint, status, label, created_at)
                VALUES (%s, %s, %s, 'active', %s, %s)
                RETURNING id
                """,
                (_uid(), key_hash, key_hint, label or f"req-{req['request_code']}", now),
            ).fetchone()
            license_id = int(lic["id"])
            conn.execute(
                """
                UPDATE access_requests
                SET status = 'approved', decided_at = %s, license_id = %s
                WHERE id = %s
                """,
                (now, license_id, request_id),
            )
            return {"license_id": license_id, "request": dict(req)}

    def get_request_status(self, request_code: str, device_id: str) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM access_requests
                WHERE request_code = %s AND device_id = %s
                """,
                (request_code.strip().upper(), device_id),
            ).fetchone()
            return dict(row) if row else None

    def find_license_by_hash(self, key_hash: str) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM licenses WHERE key_hash = %s AND status = 'active'",
                (key_hash,),
            ).fetchone()
            return dict(row) if row else None

    def revoke_license(self, license_id: int) -> Optional[dict]:
        """Отзывает активный ключ. None если уже отозван или не найден."""
        with self.connect() as conn:
            row = conn.execute(
                """
                UPDATE licenses SET status = 'revoked', revoked_at = %s
                WHERE id = %s AND status = 'active'
                RETURNING *
                """,
                (_now(), license_id),
            ).fetchone()
            return dict(row) if row else None

    def remove_device(self, license_id: int, device_id: str) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                """
                DELETE FROM devices
                WHERE license_id = %s AND device_id = %s
                RETURNING id
                """,
                (license_id, device_id),
            ).fetchone()
            return row is not None

    def count_devices(self, license_id: int) -> int:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM devices WHERE license_id = %s",
                (license_id,),
            ).fetchone()
            return int(row["c"])

    def get_device(self, license_id: int, device_id: str) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM devices WHERE license_id = %s AND device_id = %s
                """,
                (license_id, device_id),
            ).fetchone()
            return dict(row) if row else None

    def register_device(
        self,
        license_id: int,
        device_id: str,
        device_label: str,
        device_token_hash: str,
    ) -> tuple[dict, bool]:
        """Возвращает (device, is_new)."""
        now = _now()
        existing = self.get_device(license_id, device_id)
        with self.connect() as conn:
            if existing:
                row = conn.execute(
                    """
                    UPDATE devices
                    SET last_seen_at = %s,
                        device_label = COALESCE(NULLIF(%s, ''), device_label),
                        device_token_hash = %s
                    WHERE id = %s
                    RETURNING *
                    """,
                    (now, device_label, device_token_hash, existing["id"]),
                ).fetchone()
                return dict(row), False
            row = conn.execute(
                """
                INSERT INTO devices
                    (uuid, license_id, device_id, device_label, device_token_hash,
                     first_seen_at, last_seen_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    _uid(),
                    license_id,
                    device_id,
                    device_label.strip()[:80],
                    device_token_hash,
                    now,
                    now,
                ),
            ).fetchone()
            return dict(row), True

    def list_devices(self, license_id: int) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM devices WHERE license_id = %s
                ORDER BY last_seen_at DESC
                """,
                (license_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_pending_device_auth(
        self, license_id: int, device_id: str
    ) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM device_auth_requests
                WHERE license_id = %s AND device_id = %s AND status = 'pending'
                ORDER BY id DESC LIMIT 1
                """,
                (license_id, device_id),
            ).fetchone()
            return dict(row) if row else None

    def get_device_auth(self, auth_id: int) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM device_auth_requests WHERE id = %s", (auth_id,)
            ).fetchone()
            return dict(row) if row else None

    def get_latest_device_auth(
        self, license_id: int, device_id: str
    ) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM device_auth_requests
                WHERE license_id = %s AND device_id = %s
                ORDER BY id DESC LIMIT 1
                """,
                (license_id, device_id),
            ).fetchone()
            return dict(row) if row else None

    def create_device_auth(
        self, license_id: int, device_id: str, device_label: str
    ) -> dict:
        existing = self.get_pending_device_auth(license_id, device_id)
        if existing:
            return existing
        now = _now()
        with self.connect() as conn:
            row = conn.execute(
                """
                INSERT INTO device_auth_requests
                    (uuid, license_id, device_id, device_label, status, created_at)
                VALUES (%s, %s, %s, %s, 'pending', %s)
                RETURNING *
                """,
                (_uid(), license_id, device_id, device_label.strip()[:80], now),
            ).fetchone()
            return dict(row)

    def decide_device_auth(self, auth_id: int, approve: bool) -> Optional[dict]:
        now = _now()
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM device_auth_requests WHERE id = %s AND status = 'pending'",
                (auth_id,),
            ).fetchone()
            if not row:
                return None
            status = "approved" if approve else "rejected"
            row = conn.execute(
                """
                UPDATE device_auth_requests
                SET status = %s, decided_at = %s
                WHERE id = %s
                RETURNING *
                """,
                (status, now, auth_id),
            ).fetchone()
            return dict(row) if row else None

    def touch_sync(self, license_id: int, device_id: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE devices SET last_seen_at = %s, last_sync_at = %s
                WHERE license_id = %s AND device_id = %s
                """,
                (_now(), _now(), license_id, device_id),
            )

    def get_snapshot(self, license_id: int) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM sync_snapshots WHERE license_id = %s",
                (license_id,),
            ).fetchone()
            return dict(row) if row else None

    def upsert_snapshot(
        self, license_id: int, payload: dict, device_id: str, client_revision: int
    ) -> dict:
        now = _now()
        with self.connect() as conn:
            current = conn.execute(
                "SELECT * FROM sync_snapshots WHERE license_id = %s",
                (license_id,),
            ).fetchone()
            if current is None:
                conn.execute(
                    """
                    INSERT INTO sync_snapshots
                        (license_id, payload_json, revision, updated_at, updated_by_device)
                    VALUES (%s, %s, 1, %s, %s)
                    """,
                    (license_id, Jsonb(payload), now, device_id),
                )
                rev = 1
            else:
                # last-write-wins, но не откатываем более новую ревизию сервера
                if client_revision < int(current["revision"]):
                    return {
                        "conflict": True,
                        "revision": int(current["revision"]),
                        "payload": _as_json(current["payload_json"]),
                        "updated_at": current["updated_at"],
                        "updated_by_device": current["updated_by_device"],
                    }
                rev = int(current["revision"]) + 1
                conn.execute(
                    """
                    UPDATE sync_snapshots
                    SET payload_json = %s, revision = %s, updated_at = %s, updated_by_device = %s
                    WHERE license_id = %s
                    """,
                    (Jsonb(payload), rev, now, device_id, license_id),
                )
            return {
                "conflict": False,
                "revision": rev,
                "payload": payload,
                "updated_at": now,
                "updated_by_device": device_id,
            }
