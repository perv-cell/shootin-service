from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from typing import Any, Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from app.config import settings
from app.db import ServerDB
from app.security import (
    generate_access_key,
    generate_device_token,
    generate_request_code,
    hash_key,
    make_session_token,
    parse_session_token,
)

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("server")

db = ServerDB()


class RegisterRequest(BaseModel):
    device_id: str = Field(min_length=8, max_length=80)
    device_label: str = Field(default="", max_length=80)


class ActivateRequest(BaseModel):
    access_key: str = Field(min_length=8, max_length=80)
    device_id: str = Field(min_length=8, max_length=80)
    device_label: str = Field(default="", max_length=80)


class SyncPushRequest(BaseModel):
    revision: int = Field(ge=0)
    payload: dict[str, Any]


class VoteBody(BaseModel):
    telegram_user_id: int
    decision: Literal["approve", "reject"]


class RegisterApproverBody(BaseModel):
    telegram_user_id: int
    setup_code: str
    display_name: str = ""


class AddApproverBody(BaseModel):
    telegram_user_id: int
    by_telegram_user_id: int
    display_name: str = ""


class ClaimApproverBody(BaseModel):
    telegram_user_id: int
    username: str = ""
    display_name: str = ""


def auth_session(
    authorization: Optional[str] = Header(default=None),
) -> tuple[int, str]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Нужен Bearer-токен сессии")
    token = authorization.removeprefix("Bearer ").strip()
    parsed = parse_session_token(token, settings.app_secret)
    if not parsed:
        raise HTTPException(401, "Сессия недействительна или истекла")
    license_id, device_id = parsed
    lic = db.get_license(license_id)
    if not lic or lic.get("status") != "active":
        raise HTTPException(401, "Ключ отозван. Войдите заново после новой выдачи.")
    return license_id, device_id


class RevokeBody(BaseModel):
    telegram_user_id: int


def auth_admin(x_admin_token: Optional[str] = Header(default=None)) -> None:
    if not x_admin_token or x_admin_token != settings.admin_api_token:
        raise HTTPException(401, "Неверный admin token")


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.initialize()
    log.info("Sync API готов (PostgreSQL, без встроенного Telegram)")
    yield
    db.close()


app = FastAPI(title="Огневая кафедра Sync API", version="1.1.0", lifespan=lifespan)


@app.get("/health")
@app.get("/v1/health")
def health() -> dict:
    return {"ok": True, "service": "shooting-sync"}


# ── Client API ────────────────────────────────────────────


@app.post("/v1/access/request")
def request_access(body: RegisterRequest) -> dict:
    code = generate_request_code()
    req = db.create_request(code, body.device_id, body.device_label)
    code = req["request_code"]
    db.audit(
        "access_request",
        {"request_id": req["id"], "code": code, "device_id": body.device_id},
    )
    db.enqueue_notify(
        "access_request",
        {
            "request_id": req["id"],
            "request_code": code,
            "device_id": body.device_id,
            "device_label": body.device_label,
        },
    )
    return {
        "request_id": req["id"],
        "request_code": code,
        "status": req["status"],
        "message": "Заявка создана. Администратор получит уведомление через Telegram-бота.",
    }


@app.get("/v1/access/status")
def access_status(request_code: str, device_id: str) -> dict:
    req = db.get_request_status(request_code, device_id)
    if not req:
        raise HTTPException(404, "Заявка не найдена")
    result: dict[str, Any] = {
        "status": req["status"],
        "request_code": req["request_code"],
    }
    if req["status"] == "approved":
        raw = db.consume_issued_key(req["request_code"])
        if raw:
            result["access_key"] = raw
            result["message"] = "Доступ одобрен. Сохраните ключ — повторно он не покажется."
        else:
            result["message"] = (
                "Заявка одобрена, ключ уже выдан. Введите ключ вручную, если сохранили."
            )
    elif req["status"] == "rejected":
        result["message"] = "Заявка отклонена администратором"
    else:
        result["message"] = "Ожидает решения администратора"
    return result


def _issue_session(lic: dict, device_id: str, device_label: str, is_new: bool) -> dict:
    device_token = generate_device_token()
    db.register_device(
        lic["id"],
        device_id,
        device_label,
        hash_key(device_token, settings.app_secret),
    )
    session = make_session_token(lic["id"], device_id, settings.app_secret)
    devices = db.list_devices(lic["id"])
    db.audit(
        "activate_ok",
        {"license_id": lic["id"], "device_id": device_id, "is_new": is_new},
    )
    return {
        "status": "active",
        "session_token": session,
        "device_token": device_token,
        "license_hint": lic["key_hint"],
        "is_new_device": is_new,
        "devices_count": len(devices),
        "max_devices": settings.max_devices_per_key,
        "message": "Онлайн-режим активен",
    }


@app.post("/v1/access/activate")
def activate(body: ActivateRequest) -> dict:
    key_hash = hash_key(body.access_key.strip(), settings.app_secret)
    lic = db.find_license_by_hash(key_hash)
    if not lic:
        db.audit("activate_fail", {"device_id": body.device_id})
        raise HTTPException(403, "Неверный или отозванный ключ")

    existing = db.get_device(lic["id"], body.device_id)
    if existing is not None:
        return _issue_session(lic, body.device_id, body.device_label, is_new=False)

    count = db.count_devices(lic["id"])
    if count >= settings.max_devices_per_key:
        db.enqueue_notify(
            "device_limit",
            {
                "key_hint": lic["key_hint"],
                "device_id": body.device_id,
                "device_label": body.device_label,
                "count": count,
                "max": settings.max_devices_per_key,
            },
        )
        raise HTTPException(403, "Достигнут лимит устройств для этого ключа")

    if count == 0:
        result = _issue_session(lic, body.device_id, body.device_label, is_new=True)
        db.enqueue_notify(
            "first_device",
            {
                "key_hint": lic["key_hint"],
                "device_id": body.device_id,
                "device_label": body.device_label,
            },
        )
        return result

    auth = db.create_device_auth(lic["id"], body.device_id, body.device_label)
    if auth["status"] == "pending":
        known = db.list_devices(lic["id"])
        db.enqueue_notify(
            "device_auth",
            {
                "auth_id": auth["id"],
                "key_hint": lic["key_hint"],
                "device_id": body.device_id,
                "device_label": body.device_label,
                "known_devices": [
                    {"device_id": d["device_id"], "device_label": d["device_label"]}
                    for d in known
                ],
            },
        )
        db.audit(
            "device_auth_pending",
            {"license_id": lic["id"], "device_id": body.device_id, "auth_id": auth["id"]},
        )
    return {
        "status": "pending_device_auth",
        "device_auth_id": auth["id"],
        "license_hint": lic["key_hint"],
        "message": "Запрос отправлен администратору. Ждите разрешения устройства.",
    }


@app.get("/v1/access/device-status")
def device_status(access_key: str, device_id: str) -> dict:
    key_hash = hash_key(access_key.strip(), settings.app_secret)
    lic = db.find_license_by_hash(key_hash)
    if not lic:
        raise HTTPException(403, "Неверный или отозванный ключ")

    if db.get_device(lic["id"], device_id):
        return _issue_session(lic, device_id, "", is_new=False)

    pending = db.get_pending_device_auth(lic["id"], device_id)
    if pending:
        return {
            "status": "pending_device_auth",
            "device_auth_id": pending["id"],
            "message": "Ожидает решения администратора",
        }

    auth = db.get_latest_device_auth(lic["id"], device_id)
    if not auth:
        return {"status": "none", "message": "Нет заявки на устройство"}
    if auth["status"] == "approved":
        return _issue_session(lic, device_id, auth.get("device_label") or "", is_new=True)
    if auth["status"] == "rejected":
        return {"status": "rejected", "message": "Администратор запретил это устройство"}
    return {"status": auth["status"]}


@app.get("/v1/sync")
def sync_pull(auth: tuple[int, str] = Depends(auth_session)) -> dict:
    license_id, device_id = auth
    snap = db.get_snapshot(license_id)
    db.touch_sync(license_id, device_id)
    if not snap:
        return {"revision": 0, "payload": None, "updated_at": None}
    payload = snap["payload_json"]
    if isinstance(payload, str):
        payload = json.loads(payload)
    return {
        "revision": int(snap["revision"]),
        "payload": payload,
        "updated_at": snap["updated_at"],
        "updated_by_device": snap["updated_by_device"],
    }


@app.put("/v1/sync")
def sync_push(
    body: SyncPushRequest, auth: tuple[int, str] = Depends(auth_session)
) -> dict:
    license_id, device_id = auth
    result = db.upsert_snapshot(license_id, body.payload, device_id, body.revision)
    db.touch_sync(license_id, device_id)
    devices = db.list_devices(license_id)
    lic = db.get_license(license_id) or {"key_hint": "????"}
    if not result.get("conflict"):
        db.enqueue_notify(
            "sync",
            {
                "key_hint": lic["key_hint"],
                "revision": result["revision"],
                "device_id": device_id,
                "devices": [
                    {"device_id": d["device_id"], "device_label": d["device_label"]}
                    for d in devices
                ],
            },
        )
        db.audit(
            "sync_push",
            {"license_id": license_id, "device_id": device_id, "revision": result["revision"]},
        )
    return result


@app.get("/v1/devices")
def devices(auth: tuple[int, str] = Depends(auth_session)) -> dict:
    license_id, _ = auth
    return {"devices": db.list_devices(license_id)}


# ── Admin API (для отдельного Telegram-бота) ──────────────


def all_approver_ids() -> list[int]:
    """Числовые id из конфига + те, кто уже написал боту (БД)."""
    ids = settings.configured_approver_ids() + db.list_db_approver_ids()
    seen: set[int] = set()
    result: list[int] = []
    for i in ids:
        if i not in seen:
            seen.add(i)
            result.append(i)
    return result


def notify_chat_ids() -> list[int]:
    # уведомления только тем, чей chat id уже известен (написали боту / число в конфиге)
    return settings.notify_chat_ids or all_approver_ids()


def username_allowed(username: str) -> bool:
    name = (username or "").lower().lstrip("@")
    return bool(name) and name in settings.configured_approver_usernames()


@app.get("/v1/admin/policy")
def admin_policy(_: None = Depends(auth_admin)) -> dict:
    """Политика подтверждений — бот берёт отсюда список id/username и кворум."""
    approvers = all_approver_ids()
    usernames = settings.configured_approver_usernames()
    # setup нужен только если в конфиге ни id, ни username, и в БД пусто
    setup_needed = (
        len(approvers) == 0
        and len(usernames) == 0
        and not settings.admin_setup_code
    )
    pool = max(len(approvers), len(usernames), 1)
    required = max(1, min(settings.required_approvals, pool))
    return {
        "approver_telegram_ids": approvers,
        "approver_usernames": usernames,
        "notify_chat_ids": notify_chat_ids(),
        "required_approvals": required,
        "reject_on_single_no": settings.reject_on_single_no,
        "approver_count": len(approvers),
        "setup_needed": setup_needed,
        "setup_hint": (
            "Пропишите APPROVERS=@username в server/.env или /register КОД"
            if setup_needed or (not approvers and usernames)
            else ""
        ),
    }


@app.post("/v1/admin/approvers/claim")
def admin_claim_approver(
    body: ClaimApproverBody, _: None = Depends(auth_admin)
) -> dict:
    """
    Бот вызывает, когда человек написал /start.
    Пускаем, если его id или @username есть в APPROVERS.
    """
    uname = (body.username or "").lower().lstrip("@")
    allowed = (
        body.telegram_user_id in settings.configured_approver_ids()
        or username_allowed(uname)
    )
    if not allowed:
        raise HTTPException(403, "Нет в списке APPROVERS")
    created = db.add_approver(
        body.telegram_user_id,
        body.display_name or uname,
    )
    db.audit(
        "approver_claim",
        {
            "telegram_user_id": body.telegram_user_id,
            "username": uname,
            "created": created,
        },
    )
    return {
        "ok": True,
        "created": created,
        "telegram_user_id": body.telegram_user_id,
        "approver_telegram_ids": all_approver_ids(),
        "message": "Доступ подтверждающего активен",
    }


@app.post("/v1/admin/approvers/register")
def admin_register_approver(
    body: RegisterApproverBody, _: None = Depends(auth_admin)
) -> dict:
    """Запасной вариант: /register КОД, если ADMIN_SETUP_CODE задан."""
    if not settings.admin_setup_code or body.setup_code.strip() != settings.admin_setup_code:
        raise HTTPException(403, "Неверный код регистрации")
    created = db.add_approver(body.telegram_user_id, body.display_name)
    db.audit(
        "approver_register",
        {"telegram_user_id": body.telegram_user_id, "created": created},
    )
    return {
        "ok": True,
        "created": created,
        "telegram_user_id": body.telegram_user_id,
        "approver_telegram_ids": all_approver_ids(),
        "message": "Вы добавлены в подтверждающие" if created else "Вы уже в списке",
    }


@app.post("/v1/admin/approvers/add")
def admin_add_approver(body: AddApproverBody, _: None = Depends(auth_admin)) -> dict:
    """Действующий подтверждающий добавляет коллегу по Telegram id."""
    if body.by_telegram_user_id not in all_approver_ids():
        raise HTTPException(403, "Добавлять может только действующий подтверждающий")
    created = db.add_approver(
        body.telegram_user_id, body.display_name, created_by=body.by_telegram_user_id
    )
    db.audit(
        "approver_add",
        {
            "telegram_user_id": body.telegram_user_id,
            "by": body.by_telegram_user_id,
            "created": created,
        },
    )
    return {
        "ok": True,
        "created": created,
        "approver_telegram_ids": all_approver_ids(),
    }


@app.get("/v1/admin/licenses")
def admin_list_licenses(
    _: None = Depends(auth_admin), status: str = "active"
) -> dict:
    allowed = {"active", "revoked", "all"}
    if status not in allowed:
        raise HTTPException(400, f"status: {', '.join(sorted(allowed))}")
    items = db.list_licenses(None if status == "all" else status)
    return {
        "items": [
            {
                "license_id": int(row["id"]),
                "key_hint": row.get("key_hint") or "",
                "label": row.get("label") or "",
                "status": row.get("status"),
                "devices_count": int(row.get("devices_count") or 0),
                "created_at": row.get("created_at"),
                "revoked_at": row.get("revoked_at"),
            }
            for row in items
        ]
    }


@app.post("/v1/admin/licenses/{license_id}/revoke")
def admin_revoke_license(
    license_id: int, body: RevokeBody, _: None = Depends(auth_admin)
) -> dict:
    """Отзыв ключа одним подтверждающим — без кворума (в отличие от выдачи)."""
    _ensure_approver(body.telegram_user_id)
    lic = db.get_license(license_id)
    if not lic:
        raise HTTPException(404, "Ключ не найден")
    if lic.get("status") != "active":
        return {
            "ok": True,
            "already_revoked": True,
            "license_id": license_id,
            "key_hint": lic.get("key_hint") or "",
            "message": "Ключ уже был отозван",
        }
    revoked = db.revoke_license(license_id)
    if not revoked:
        raise HTTPException(409, "Не удалось отозвать (гонка состояний)")
    devices = db.list_devices(license_id)
    db.audit(
        "license_revoked",
        {
            "license_id": license_id,
            "by": body.telegram_user_id,
            "key_hint": revoked.get("key_hint"),
            "devices": len(devices),
        },
    )
    db.enqueue_notify(
        "license_revoked",
        {
            "license_id": license_id,
            "key_hint": revoked.get("key_hint") or "",
            "by_telegram_user_id": body.telegram_user_id,
            "devices_count": len(devices),
        },
    )
    return {
        "ok": True,
        "already_revoked": False,
        "license_id": license_id,
        "key_hint": revoked.get("key_hint") or "",
        "devices_count": len(devices),
        "message": "Ключ отозван. Синхронизация по нему больше невозможна.",
    }


@app.post("/v1/access/logout")
def access_logout(auth: tuple[int, str] = Depends(auth_session)) -> dict:
    """Клиент выходит из онлайн: снимаем регистрацию этого устройства."""
    license_id, device_id = auth
    removed = db.remove_device(license_id, device_id)
    db.audit(
        "client_logout",
        {"license_id": license_id, "device_id": device_id, "removed": removed},
    )
    return {"ok": True, "removed": removed, "message": "Устройство отвязано от ключа"}


@app.get("/v1/admin/outbox")
def admin_outbox(_: None = Depends(auth_admin), limit: int = 50) -> dict:
    return {"items": db.list_undelivered_notifications(limit)}


@app.post("/v1/admin/outbox/{notify_id}/ack")
def admin_outbox_ack(notify_id: int, _: None = Depends(auth_admin)) -> dict:
    db.ack_notification(notify_id)
    return {"ok": True}


def _ensure_approver(telegram_user_id: int) -> None:
    if telegram_user_id not in all_approver_ids():
        raise HTTPException(403, "Этот Telegram-пользователь не входит в список подтверждающих")


def _required() -> int:
    return max(1, min(settings.required_approvals, len(all_approver_ids()) or 1))


@app.post("/v1/admin/access/{request_id}/vote")
def admin_vote_access(
    request_id: int, body: VoteBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    req = db.get_request(request_id)
    if not req:
        raise HTTPException(404, "Заявка не найдена")
    if req["status"] != "pending":
        return {
            "ok": True,
            "finalized": True,
            "status": req["status"],
            "message": "Заявка уже обработана",
        }

    summary = db.add_vote("access", request_id, body.telegram_user_id, body.decision)
    required = _required()

    if body.decision == "reject" and settings.reject_on_single_no:
        db.reject_request(request_id)
        db.audit(
            "reject",
            {"request_id": request_id, "by": body.telegram_user_id, "votes": summary},
        )
        return {
            "ok": True,
            "finalized": True,
            "status": "rejected",
            "approve_count": summary["approve_count"],
            "reject_count": summary["reject_count"],
            "required_approvals": required,
            "message": "Отклонено одним из подтверждающих",
        }

    if summary["approve_count"] >= required:
        raw_key = generate_access_key()
        key_hash = hash_key(raw_key, settings.app_secret)
        hint = raw_key[-4:]
        approved = db.approve_request(request_id, key_hash, hint)
        if not approved:
            raise HTTPException(409, "Не удалось подтвердить (гонка состояний)")
        db.store_issued_key(approved["request"]["request_code"], raw_key)
        db.audit(
            "approve",
            {
                "request_id": request_id,
                "license_id": approved["license_id"],
                "votes": summary,
            },
        )
        return {
            "ok": True,
            "finalized": True,
            "status": "approved",
            "request_code": approved["request"]["request_code"],
            "access_key": raw_key,
            "license_id": approved["license_id"],
            "approve_count": summary["approve_count"],
            "reject_count": summary["reject_count"],
            "required_approvals": required,
            "message": f"Кворум набран ({summary['approve_count']}/{required})",
        }

    return {
        "ok": True,
        "finalized": False,
        "status": "pending",
        "approve_count": summary["approve_count"],
        "reject_count": summary["reject_count"],
        "required_approvals": required,
        "approve_ids": summary["approve_ids"],
        "message": f"Голос учтён: {summary['approve_count']}/{required}",
    }


@app.post("/v1/admin/device-auth/{auth_id}/vote")
def admin_vote_device(
    auth_id: int, body: VoteBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    auth = db.get_device_auth(auth_id)
    if not auth:
        raise HTTPException(404, "Заявка на устройство не найдена")
    if auth["status"] != "pending":
        return {
            "ok": True,
            "finalized": True,
            "status": auth["status"],
            "device_id": auth["device_id"],
            "device_label": auth["device_label"],
            "message": "Уже обработано",
        }

    summary = db.add_vote("device", auth_id, body.telegram_user_id, body.decision)
    required = _required()

    if body.decision == "reject" and settings.reject_on_single_no:
        decided = db.decide_device_auth(auth_id, approve=False)
        db.audit(
            "device_auth_rejected",
            {"auth_id": auth_id, "by": body.telegram_user_id, "votes": summary},
        )
        return {
            "ok": True,
            "finalized": True,
            "status": "rejected",
            "device_id": (decided or auth)["device_id"],
            "device_label": (decided or auth)["device_label"],
            "approve_count": summary["approve_count"],
            "reject_count": summary["reject_count"],
            "required_approvals": required,
            "message": "Устройство запрещено",
        }

    if summary["approve_count"] >= required:
        decided = db.decide_device_auth(auth_id, approve=True)
        if not decided:
            raise HTTPException(409, "Не удалось подтвердить устройство")
        db.audit(
            "device_auth_approved",
            {"auth_id": auth_id, "by": body.telegram_user_id, "votes": summary},
        )
        return {
            "ok": True,
            "finalized": True,
            "status": "approved",
            "device_id": decided["device_id"],
            "device_label": decided["device_label"],
            "approve_count": summary["approve_count"],
            "reject_count": summary["reject_count"],
            "required_approvals": required,
            "message": f"Кворум набран ({summary['approve_count']}/{required})",
        }

    return {
        "ok": True,
        "finalized": False,
        "status": "pending",
        "device_id": auth["device_id"],
        "device_label": auth["device_label"],
        "approve_count": summary["approve_count"],
        "reject_count": summary["reject_count"],
        "required_approvals": required,
        "approve_ids": summary["approve_ids"],
        "message": f"Голос учтён: {summary['approve_count']}/{required}",
    }


def run() -> None:
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        reload=False,
    )


if __name__ == "__main__":
    run()
