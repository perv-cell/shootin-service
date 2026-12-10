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
    CREATE TABLE IF NOT EXISTS license_secrets (
        license_id BIGINT PRIMARY KEY REFERENCES licenses(id) ON DELETE CASCADE,
        access_key TEXT NOT NULL,
        updated_at TEXT NOT NULL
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
    """
    CREATE TABLE IF NOT EXISTS teachers (
        id BIGSERIAL PRIMARY KEY,
        full_name TEXT NOT NULL,
        login TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'active', 'blocked')),
        created_at TEXT NOT NULL,
        created_by BIGINT,
        decided_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS teacher_licenses (
        teacher_id BIGINT PRIMARY KEY REFERENCES teachers(id) ON DELETE CASCADE,
        license_id BIGINT NOT NULL UNIQUE REFERENCES licenses(id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS teacher_groups (
        id BIGSERIAL PRIMARY KEY,
        teacher_id BIGINT NOT NULL REFERENCES teachers(id) ON DELETE CASCADE,
        group_name TEXT NOT NULL,
        UNIQUE (teacher_id, group_name)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sync_history (
        id BIGSERIAL PRIMARY KEY,
        license_id BIGINT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
        revision INTEGER NOT NULL,
        payload_json JSONB NOT NULL,
        created_at TEXT NOT NULL,
        updated_by_device TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sync_proposals (
        id BIGSERIAL PRIMARY KEY,
        license_id BIGINT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
        device_id TEXT NOT NULL,
        device_label TEXT NOT NULL DEFAULT '',
        base_revision INTEGER NOT NULL,
        payload_json JSONB NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'accepted', 'rejected')),
        created_at TEXT NOT NULL,
        decided_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS student_changes (
        id BIGSERIAL PRIMARY KEY,
        license_id BIGINT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
        teacher_id BIGINT NOT NULL,
        action TEXT NOT NULL CHECK (action IN ('rename', 'delete')),
        student_id BIGINT NOT NULL,
        student_name TEXT NOT NULL,
        new_name TEXT NOT NULL DEFAULT '',
        group_name TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'accepted', 'rejected')),
        created_by BIGINT NOT NULL,
        created_at TEXT NOT NULL,
        decided_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS staff_groups (
        id BIGSERIAL PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS staff_group_members (
        group_id BIGINT NOT NULL REFERENCES staff_groups(id) ON DELETE CASCADE,
        teacher_id BIGINT NOT NULL REFERENCES teachers(id) ON DELETE CASCADE,
        PRIMARY KEY (group_id, teacher_id)
    )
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
            conn.execute(
                """
                ALTER TABLE approval_votes
                DROP CONSTRAINT IF EXISTS approval_votes_subject_type_check
                """
            )
            conn.execute(
                """
                ALTER TABLE approval_votes
                ADD CONSTRAINT approval_votes_subject_type_check
                CHECK (subject_type IN ('access', 'device', 'teacher', 'teacher_remove', 'sync', 'student'))
                """
            )
            conn.execute(
                "ALTER TABLE teachers ADD COLUMN IF NOT EXISTS password_hash TEXT"
            )
            conn.execute(
                "ALTER TABLE teachers ADD COLUMN IF NOT EXISTS removal_requested_at TEXT"
            )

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

    def clear_votes(self, subject_type: str, subject_id: int) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                DELETE FROM approval_votes
                WHERE subject_type = %s AND subject_id = %s
                """,
                (subject_type, subject_id),
            )

    def set_teacher_removal(self, teacher_id: int, requested: bool) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE teachers SET removal_requested_at = %s WHERE id = %s
                """,
                (_now() if requested else None, teacher_id),
            )

    def clear_license_devices(self, license_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM devices WHERE license_id = %s", (license_id,))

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

    def remove_device_row(self, row_id: int) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                """
                DELETE FROM devices WHERE id = %s
                RETURNING id, license_id, device_id, device_label
                """,
                (row_id,),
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

    def create_teacher(self, full_name: str, created_by: int, groups: list[str]) -> dict:
        now = _now()
        name = full_name.strip()[:80]
        with self.connect() as conn:
            row = conn.execute(
                """
                INSERT INTO teachers (full_name, login, status, created_at, created_by)
                VALUES (%s, %s, 'pending', %s, %s)
                RETURNING *
                """,
                (name, f"tmp-{uuid.uuid4().hex[:10]}", now, int(created_by)),
            ).fetchone()
            teacher_id = int(row["id"])
            login = f"t{teacher_id}"
            conn.execute(
                "UPDATE teachers SET login = %s WHERE id = %s", (login, teacher_id)
            )
            for group in groups:
                label = group.strip()[:80]
                if not label:
                    continue
                conn.execute(
                    """
                    INSERT INTO teacher_groups (teacher_id, group_name)
                    VALUES (%s, %s)
                    ON CONFLICT (teacher_id, group_name) DO NOTHING
                    """,
                    (teacher_id, label),
                )
            fresh = conn.execute(
                "SELECT * FROM teachers WHERE id = %s", (teacher_id,)
            ).fetchone()
            return dict(fresh)

    def list_teachers(self) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM teachers ORDER BY created_at DESC"
            ).fetchall()
            result = []
            for row in rows:
                item = dict(row)
                item["groups"] = [
                    g["group_name"]
                    for g in conn.execute(
                        "SELECT group_name FROM teacher_groups WHERE teacher_id = %s ORDER BY id",
                        (item["id"],),
                    ).fetchall()
                ]
                link = conn.execute(
                    "SELECT license_id FROM teacher_licenses WHERE teacher_id = %s",
                    (item["id"],),
                ).fetchone()
                item["license_id"] = int(link["license_id"]) if link else None
                result.append(item)
            return result

    def get_teacher(self, teacher_id: int) -> Optional[dict]:
        for item in self.list_teachers():
            if int(item["id"]) == int(teacher_id):
                return item
        return None

    def teacher_by_license(self, license_id: int) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT teacher_id FROM teacher_licenses WHERE license_id = %s",
                (license_id,),
            ).fetchone()
        if not row:
            return None
        return self.get_teacher(int(row["teacher_id"]))

    def ensure_group_in_snapshot(self, license_id: int, group_name: str) -> bool:
        """Кладёт взвод в снимок и помечает его правкой администратора. False, если он уже там."""
        label = group_name.strip()[:80]
        if not label:
            return False
        current = self.get_snapshot(license_id)
        payload = _as_json(current["payload_json"]) if current else {
            "version": 1,
            "groups": [],
            "students": [],
            "sessions": [],
            "remarks": [],
            "media": [],
        }
        if not isinstance(payload, dict):
            payload = {"version": 1, "groups": [], "students": [], "sessions": [], "remarks": [], "media": []}
        groups = list(payload.get("groups") or [])
        key = label.casefold()
        if any(str(group.get("name") or "").strip().casefold() == key for group in groups):
            return False
        next_id = 1
        for group in groups:
            try:
                next_id = max(next_id, int(group.get("id") or 0) + 1)
            except (TypeError, ValueError):
                continue
        now = _now()
        groups.append(
            {
                "id": next_id,
                "uuid": _uid(),
                "name": label,
                "description": "",
                "created_at": now,
                "updated_at": now,
            }
        )
        payload["groups"] = groups
        self.archive_and_apply_snapshot(license_id, payload, "admin")
        return True

    def drop_group_from_snapshot(self, license_id: int, group_name: str) -> bool:
        """Убирает взвод и его учеников из снимка и помечает правку администратора."""
        label = group_name.strip()
        if not label:
            return False
        current = self.get_snapshot(license_id)
        if not current:
            return False
        payload = _as_json(current["payload_json"])
        if not isinstance(payload, dict):
            return False
        key = label.casefold()
        removed_ids: set[int] = set()
        groups = []
        for group in payload.get("groups") or []:
            if str(group.get("name") or "").strip().casefold() == key:
                try:
                    removed_ids.add(int(group.get("id")))
                except (TypeError, ValueError):
                    pass
                continue
            groups.append(group)
        if len(groups) == len(list(payload.get("groups") or [])):
            return False
        removed_students: set[int] = set()
        students = []
        for student in payload.get("students") or []:
            try:
                gid = int(student.get("group_id")) if student.get("group_id") is not None else None
            except (TypeError, ValueError):
                gid = None
            if gid in removed_ids:
                try:
                    removed_students.add(int(student.get("id")))
                except (TypeError, ValueError):
                    pass
                continue
            students.append(student)
        removed_sessions: set[int] = set()
        sessions = []
        for session in payload.get("sessions") or []:
            try:
                sid = int(session.get("student_id"))
            except (TypeError, ValueError):
                sid = None
            if sid in removed_students:
                try:
                    removed_sessions.add(int(session.get("id")))
                except (TypeError, ValueError):
                    pass
                continue
            sessions.append(session)
        remarks = []
        for remark in payload.get("remarks") or []:
            try:
                sid = int(remark.get("student_id")) if remark.get("student_id") is not None else None
            except (TypeError, ValueError):
                sid = None
            try:
                sess = int(remark.get("session_id")) if remark.get("session_id") is not None else None
            except (TypeError, ValueError):
                sess = None
            if sid in removed_students or sess in removed_sessions:
                continue
            remarks.append(remark)
        media = []
        for item in payload.get("media") or []:
            try:
                sid = int(item.get("student_id")) if item.get("student_id") is not None else None
            except (TypeError, ValueError):
                sid = None
            try:
                sess = int(item.get("session_id")) if item.get("session_id") is not None else None
            except (TypeError, ValueError):
                sess = None
            if sid in removed_students or sess in removed_sessions:
                continue
            media.append(item)
        payload["groups"] = groups
        payload["students"] = students
        payload["sessions"] = sessions
        payload["remarks"] = remarks
        payload["media"] = media
        self.archive_and_apply_snapshot(license_id, payload, "admin")
        return True

    def create_staff_group(self, name: str) -> dict:
        label = name.strip()[:80]
        if not label:
            raise ValueError("Укажите название группы")
        with self.connect() as conn:
            row = conn.execute(
                """
                INSERT INTO staff_groups (name, created_at)
                VALUES (%s, %s)
                ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
                RETURNING id, name
                """,
                (label, _now()),
            ).fetchone()
            return {"id": int(row["id"]), "name": row["name"]}

    def list_staff_groups(self) -> list[dict]:
        with self.connect() as conn:
            groups = conn.execute(
                "SELECT id, name FROM staff_groups ORDER BY name"
            ).fetchall()
            result = []
            for group in groups:
                members = conn.execute(
                    """
                    SELECT t.id, t.full_name, t.login
                    FROM staff_group_members m
                    JOIN teachers t ON t.id = m.teacher_id
                    WHERE m.group_id = %s
                    ORDER BY t.full_name
                    """,
                    (group["id"],),
                ).fetchall()
                result.append(
                    {
                        "id": int(group["id"]),
                        "name": group["name"],
                        "teachers": [
                            {
                                "teacher_id": int(m["id"]),
                                "full_name": m["full_name"],
                                "login": m["login"],
                            }
                            for m in members
                        ],
                    }
                )
            return result

    def add_staff_member(self, group_id: int, teacher_id: int) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO staff_group_members (group_id, teacher_id)
                VALUES (%s, %s)
                ON CONFLICT DO NOTHING
                """,
                (group_id, teacher_id),
            )

    def remove_staff_member(self, group_id: int, teacher_id: int) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                DELETE FROM staff_group_members
                WHERE group_id = %s AND teacher_id = %s
                """,
                (group_id, teacher_id),
            )

    def staff_group_names(self, teacher_id: int) -> list[str]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT g.name
                FROM staff_group_members m
                JOIN staff_groups g ON g.id = m.group_id
                WHERE m.teacher_id = %s
                ORDER BY g.name
                """,
                (teacher_id,),
            ).fetchall()
            return [r["name"] for r in rows]

    def peer_teacher_ids(self, teacher_id: int) -> list[int]:
        """Другие преподы из тех же общих групп."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT m2.teacher_id
                FROM staff_group_members m1
                JOIN staff_group_members m2 ON m2.group_id = m1.group_id
                WHERE m1.teacher_id = %s AND m2.teacher_id <> %s
                """,
                (teacher_id, teacher_id),
            ).fetchall()
            return [int(r["teacher_id"]) for r in rows]

    def add_teacher_group(self, teacher_id: int, group_name: str) -> None:
        label = group_name.strip()[:80]
        if not label:
            return
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO teacher_groups (teacher_id, group_name)
                VALUES (%s, %s)
                ON CONFLICT (teacher_id, group_name) DO NOTHING
                """,
                (teacher_id, label),
            )

    def remove_teacher_group(self, teacher_id: int, group_name: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "DELETE FROM teacher_groups WHERE teacher_id = %s AND group_name = %s",
                (teacher_id, group_name.strip()),
            )

    def set_teacher_password(self, teacher_id: int, password_hash: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE teachers SET password_hash = %s WHERE id = %s",
                (password_hash, teacher_id),
            )

    def teacher_by_login(self, login: str) -> Optional[dict]:
        wanted = login.strip().casefold()
        if not wanted:
            return None
        for item in self.list_teachers():
            if str(item.get("login") or "").casefold() == wanted:
                return item
        return None

    def rename_teacher(self, teacher_id: int, full_name: str) -> Optional[dict]:
        name = full_name.strip()[:80]
        with self.connect() as conn:
            row = conn.execute(
                """
                UPDATE teachers SET full_name = %s WHERE id = %s
                RETURNING id
                """,
                (name, teacher_id),
            ).fetchone()
            if not row:
                return None
            link = conn.execute(
                "SELECT license_id FROM teacher_licenses WHERE teacher_id = %s",
                (teacher_id,),
            ).fetchone()
            if link:
                conn.execute(
                    "UPDATE licenses SET label = %s WHERE id = %s",
                    (name, int(link["license_id"])),
                )
        return self.get_teacher(teacher_id)

    def delete_teacher(self, teacher_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM teachers WHERE id = %s", (teacher_id,))

    def set_teacher_status(self, teacher_id: int, status: str) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                """
                UPDATE teachers SET status = %s, decided_at = %s
                WHERE id = %s
                RETURNING *
                """,
                (status, _now(), teacher_id),
            ).fetchone()
            return dict(row) if row else None

    def bind_teacher_license(self, teacher_id: int, license_id: int) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO teacher_licenses (teacher_id, license_id)
                VALUES (%s, %s)
                ON CONFLICT (teacher_id) DO UPDATE SET license_id = EXCLUDED.license_id
                """,
                (teacher_id, license_id),
            )

    def create_license(self, key_hash: str, hint: str, label: str) -> int:
        with self.connect() as conn:
            row = conn.execute(
                """
                INSERT INTO licenses (uuid, key_hash, key_hint, status, label, created_at)
                VALUES (%s, %s, %s, 'active', %s, %s)
                RETURNING id
                """,
                (_uid(), key_hash, hint, label[:80], _now()),
            ).fetchone()
            return int(row["id"])

    def save_license_secret(self, license_id: int, access_key: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO license_secrets (license_id, access_key, updated_at)
                VALUES (%s, %s, %s)
                ON CONFLICT (license_id) DO UPDATE
                SET access_key = EXCLUDED.access_key,
                    updated_at = EXCLUDED.updated_at
                """,
                (license_id, access_key, _now()),
            )

    def get_license_secret(self, license_id: int) -> Optional[str]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT access_key FROM license_secrets WHERE license_id = %s",
                (license_id,),
            ).fetchone()
            return str(row["access_key"]) if row else None

    def rotate_license_key(self, license_id: int, key_hash: str, hint: str) -> None:
        """Новый ключ на той же лицензии: снимок и история остаются, старые устройства снимаются."""
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE licenses
                SET key_hash = %s, key_hint = %s, status = 'active', revoked_at = NULL
                WHERE id = %s
                """,
                (key_hash, hint, license_id),
            )
            conn.execute("DELETE FROM devices WHERE license_id = %s", (license_id,))
            conn.execute(
                """
                UPDATE sync_proposals
                SET status = 'rejected', decided_at = %s
                WHERE license_id = %s AND status = 'pending'
                """,
                (_now(), license_id),
            )

    def create_sync_proposal(
        self,
        license_id: int,
        device_id: str,
        device_label: str,
        base_revision: int,
        payload: dict,
    ) -> dict:
        now = _now()
        with self.connect() as conn:
            old = conn.execute(
                """
                SELECT id FROM sync_proposals
                WHERE license_id = %s AND status = 'pending'
                """,
                (license_id,),
            ).fetchall()
            old_ids = [int(r["id"]) for r in old]
            if old_ids:
                conn.execute(
                    """
                    DELETE FROM approval_votes
                    WHERE subject_type = 'sync' AND subject_id = ANY(%s)
                    """,
                    (old_ids,),
                )
            conn.execute(
                """
                UPDATE sync_proposals
                SET status = 'rejected', decided_at = %s
                WHERE license_id = %s AND status = 'pending'
                """,
                (now, license_id),
            )
            row = conn.execute(
                """
                INSERT INTO sync_proposals
                    (license_id, device_id, device_label, base_revision,
                     payload_json, status, created_at)
                VALUES (%s, %s, %s, %s, %s, 'pending', %s)
                RETURNING id, created_at
                """,
                (
                    license_id,
                    device_id,
                    device_label[:80],
                    base_revision,
                    Jsonb(payload),
                    now,
                ),
            ).fetchone()
            return {
                "id": int(row["id"]),
                "status": "pending",
                "created_at": row["created_at"],
                "base_revision": base_revision,
            }

    def list_sync_proposals(self, status: str = "pending") -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, license_id, device_id, device_label, base_revision,
                       status, created_at, decided_at, payload_json
                FROM sync_proposals
                WHERE status = %s
                ORDER BY id DESC
                LIMIT 30
                """,
                (status,),
            ).fetchall()
            items = []
            for row in rows:
                item = dict(row)
                payload = _as_json(item.pop("payload_json"))
                names: list[str] = []
                seen: set[str] = set()
                for group in (payload or {}).get("groups") or []:
                    name = str(group.get("name") or "").strip()
                    key = name.casefold()
                    if not name or key in seen:
                        continue
                    seen.add(key)
                    names.append(name)
                item["groups"] = names
                items.append(item)
            return items

    def get_sync_proposal(self, proposal_id: int) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM sync_proposals WHERE id = %s", (proposal_id,)
            ).fetchone()
            if not row:
                return None
            item = dict(row)
            item["payload"] = _as_json(item.pop("payload_json"))
            return item

    def latest_proposal(self, license_id: int) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT id, status, base_revision, created_at, decided_at
                FROM sync_proposals
                WHERE license_id = %s
                ORDER BY id DESC LIMIT 1
                """,
                (license_id,),
            ).fetchone()
            return dict(row) if row else None

    def latest_pending_proposal(self, license_id: int) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT id, status, base_revision, created_at
                FROM sync_proposals
                WHERE license_id = %s AND status = 'pending'
                ORDER BY id DESC LIMIT 1
                """,
                (license_id,),
            ).fetchone()
            return dict(row) if row else None

    def create_student_change(
        self,
        license_id: int,
        teacher_id: int,
        action: str,
        student_id: int,
        student_name: str,
        new_name: str,
        group_name: str,
        created_by: int,
    ) -> dict:
        with self.connect() as conn:
            row = conn.execute(
                """
                INSERT INTO student_changes
                    (license_id, teacher_id, action, student_id, student_name,
                     new_name, group_name, status, created_by, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, 'pending', %s, %s)
                RETURNING id
                """,
                (
                    license_id,
                    teacher_id,
                    action,
                    student_id,
                    student_name[:80],
                    (new_name or "")[:80],
                    (group_name or "")[:80],
                    int(created_by),
                    _now(),
                ),
            ).fetchone()
            return {"id": int(row["id"]), "status": "pending"}

    def get_student_change(self, change_id: int) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM student_changes WHERE id = %s", (change_id,)
            ).fetchone()
            return dict(row) if row else None

    def pending_student_change(self, license_id: int, student_id: int) -> Optional[dict]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM student_changes
                WHERE license_id = %s AND student_id = %s AND status = 'pending'
                ORDER BY id DESC LIMIT 1
                """,
                (license_id, student_id),
            ).fetchone()
            return dict(row) if row else None

    def mark_student_change(self, change_id: int, status: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE student_changes SET status = %s, decided_at = %s WHERE id = %s",
                (status, _now(), change_id),
            )

    def mark_proposal(self, proposal_id: int, status: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE sync_proposals SET status = %s, decided_at = %s WHERE id = %s",
                (status, _now(), proposal_id),
            )

    def archive_and_apply_snapshot(
        self, license_id: int, payload: dict, device_id: str
    ) -> dict:
        current = self.get_snapshot(license_id)
        now = _now()
        with self.connect() as conn:
            if current:
                conn.execute(
                    """
                    INSERT INTO sync_history
                        (license_id, revision, payload_json, created_at, updated_by_device)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        license_id,
                        int(current["revision"]),
                        Jsonb(_as_json(current["payload_json"])),
                        now,
                        current.get("updated_by_device") or "",
                    ),
                )
                conn.execute(
                    """
                    DELETE FROM sync_history
                    WHERE license_id = %s AND id NOT IN (
                        SELECT id FROM sync_history
                        WHERE license_id = %s
                        ORDER BY id DESC
                        LIMIT 20
                    )
                    """,
                    (license_id, license_id),
                )
                rev = int(current["revision"]) + 1
                conn.execute(
                    """
                    UPDATE sync_snapshots
                    SET payload_json = %s, revision = %s, updated_at = %s, updated_by_device = %s
                    WHERE license_id = %s
                    """,
                    (Jsonb(payload), rev, now, device_id, license_id),
                )
            else:
                rev = 1
                conn.execute(
                    """
                    INSERT INTO sync_snapshots
                        (license_id, payload_json, revision, updated_at, updated_by_device)
                    VALUES (%s, %s, 1, %s, %s)
                    """,
                    (license_id, Jsonb(payload), now, device_id),
                )
        return {"revision": rev, "updated_at": now}

    def list_sync_history(self, license_id: int, limit: int = 5) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, license_id, revision, created_at, updated_by_device
                FROM sync_history
                WHERE license_id = %s
                ORDER BY id DESC
                LIMIT %s
                """,
                (license_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def rollback_snapshot(self, license_id: int) -> Optional[dict]:
        with self.connect() as conn:
            prev = conn.execute(
                """
                SELECT * FROM sync_history
                WHERE license_id = %s
                ORDER BY id DESC
                LIMIT 1
                """,
                (license_id,),
            ).fetchone()
            if not prev:
                return None
            current = conn.execute(
                "SELECT * FROM sync_snapshots WHERE license_id = %s",
                (license_id,),
            ).fetchone()
            now = _now()
            if current:
                conn.execute(
                    """
                    INSERT INTO sync_history
                        (license_id, revision, payload_json, created_at, updated_by_device)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        license_id,
                        int(current["revision"]),
                        Jsonb(_as_json(current["payload_json"])),
                        now,
                        current.get("updated_by_device") or "",
                    ),
                )
                rev = int(current["revision"]) + 1
                conn.execute(
                    """
                    UPDATE sync_snapshots
                    SET payload_json = %s, revision = %s, updated_at = %s, updated_by_device = %s
                    WHERE license_id = %s
                    """,
                    (
                        Jsonb(_as_json(prev["payload_json"])),
                        rev,
                        now,
                        "rollback",
                        license_id,
                    ),
                )
            conn.execute("DELETE FROM sync_history WHERE id = %s", (prev["id"],))
            return {
                "revision": rev if current else int(prev["revision"]),
                "restored_from": int(prev["revision"]),
            }
