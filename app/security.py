from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Optional


def hash_key(raw_key: str, pepper: str) -> str:
    """Храним только хэш ключа. Сам ключ на сервере не лежит."""
    return hashlib.sha256(f"{pepper}:{raw_key}".encode("utf-8")).hexdigest()


def generate_access_key() -> str:
    # Короткий читаемый ключ для передачи преподавателю
    return f"OK-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}"


def generate_request_code() -> str:
    return secrets.token_hex(3).upper()  # 6 hex chars


def generate_device_token() -> str:
    return secrets.token_urlsafe(32)


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def make_session_token(license_id: int, device_id: str, pepper: str, ttl_sec: int = 86400) -> str:
    exp = int(time.time()) + ttl_sec
    payload = f"{license_id}:{device_id}:{exp}"
    sig = hmac.new(pepper.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def parse_session_token(token: str, pepper: str) -> Optional[tuple[int, str]]:
    try:
        license_id_s, device_id, exp_s, sig = token.split(":", 3)
        payload = f"{license_id_s}:{device_id}:{exp_s}"
        expect = hmac.new(pepper.encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expect):
            return None
        if int(exp_s) < int(time.time()):
            return None
        return int(license_id_s), device_id
    except Exception:
        return None
