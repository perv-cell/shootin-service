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


class LoginRequest(BaseModel):
    login: str = Field(min_length=1, max_length=80)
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
    if not db.get_device(license_id, device_id):
        raise HTTPException(401, "Устройство отвязано от ключа. Войдите заново.")
    return license_id, device_id


class RevokeBody(BaseModel):
    telegram_user_id: int


class TeacherCreateBody(BaseModel):
    telegram_user_id: int
    full_name: str = Field(min_length=2, max_length=80)
    groups: list[str] = []


class StaffGroupBody(BaseModel):
    telegram_user_id: int
    name: str = Field(min_length=1, max_length=80)


class StaffMemberBody(BaseModel):
    telegram_user_id: int
    teacher_id: int


class TeacherRenameBody(BaseModel):
    telegram_user_id: int
    full_name: str = Field(min_length=2, max_length=80)


class TeacherGroupBody(BaseModel):
    telegram_user_id: int
    group_name: str = Field(min_length=1, max_length=80)


class TeacherVoteBody(BaseModel):
    telegram_user_id: int
    decision: Literal["approve", "reject"]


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

    return _admit_device(lic, body.device_id, body.device_label)


def _admit_device(lic: dict, device_id: str, device_label: str) -> dict:
    existing = db.get_device(lic["id"], device_id)
    if existing is not None:
        return _with_teacher(_issue_session(lic, device_id, device_label, is_new=False), lic)

    count = db.count_devices(lic["id"])
    if count >= settings.max_devices_per_key:
        db.enqueue_notify(
            "device_limit",
            {
                "key_hint": lic["key_hint"],
                "device_id": device_id,
                "device_label": device_label,
                "count": count,
                "max": settings.max_devices_per_key,
            },
        )
        raise HTTPException(403, "Достигнут лимит устройств для этого ключа")

    teacher = db.teacher_by_license(int(lic["id"]))
    result = _issue_session(lic, device_id, device_label, is_new=True)
    db.enqueue_notify(
        "first_device" if count == 0 else "extra_device",
        {
            "key_hint": lic["key_hint"],
            "device_id": device_id,
            "device_label": device_label,
            "teacher_name": (teacher or {}).get("full_name") or "",
            "devices_count": result["devices_count"],
            "max_devices": settings.max_devices_per_key,
        },
    )
    return _with_teacher(result, lic)


def _with_teacher(result: dict, lic: dict) -> dict:
    teacher = db.teacher_by_license(int(lic["id"]))
    if teacher:
        result["teacher_login"] = teacher.get("login") or ""
        result["teacher_name"] = teacher.get("full_name") or ""
        secret = db.get_license_secret(int(lic["id"]))
        if secret:
            result["access_key"] = secret
    return result


@app.post("/v1/access/login")
def access_login(body: LoginRequest) -> dict:
    """Кабинет открывается парой: логин преподавателя и его секретный ключ."""
    teacher = db.teacher_by_login(body.login)
    key_hash = hash_key(body.access_key.strip(), settings.app_secret)
    lic = db.find_license_by_hash(key_hash)
    linked = int((teacher or {}).get("license_id") or 0)
    if (
        not teacher
        or teacher.get("status") != "active"
        or not lic
        or int(lic["id"]) != linked
    ):
        db.audit("login_fail", {"login": body.login.strip(), "device_id": body.device_id})
        raise HTTPException(403, "Неверный логин или ключ")
    return _admit_device(lic, body.device_id, body.device_label)


@app.post("/v1/access/refresh")
def refresh_access(body: ActivateRequest) -> dict:
    """Продлить сессию только если этот компьютер всё ещё привязан. Новое устройство не создаёт."""
    key_hash = hash_key(body.access_key.strip(), settings.app_secret)
    lic = db.find_license_by_hash(key_hash)
    if not lic:
        raise HTTPException(403, "Неверный или отозванный ключ")
    if not db.get_device(lic["id"], body.device_id):
        raise HTTPException(401, "Устройство отвязано от ключа. Войдите заново.")
    return _with_teacher(
        _issue_session(lic, body.device_id, body.device_label, is_new=False),
        lic,
    )


@app.get("/v1/access/session")
def access_session(auth: tuple[int, str] = Depends(auth_session)) -> dict:
    license_id, device_id = auth
    return {"ok": True, "license_id": license_id, "device_id": device_id}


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


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _merge_shared(teacher_id: int, payload: dict, own_revision: int) -> tuple[dict, int]:
    """Добавляет взводы преподавателей из тех же общих групп. Свои взводы не затирает."""
    base = dict(payload)
    groups = list(base.get("groups") or [])
    students = list(base.get("students") or [])
    sessions = list(base.get("sessions") or [])
    remarks = list(base.get("remarks") or [])
    own_names = {str(g.get("name") or "").strip().casefold() for g in groups}
    teacher = db.get_teacher(teacher_id)
    for name in (teacher or {}).get("groups") or []:
        own_names.add(str(name).strip().casefold())
    next_group = 1 + max([_as_int(g.get("id")) for g in groups] or [0])
    next_student = 1 + max([_as_int(s.get("id")) for s in students] or [0])
    next_session = 1 + max([_as_int(s.get("id")) for s in sessions] or [0])
    peer_revision = 0
    for peer_id in db.peer_teacher_ids(teacher_id):
        peer = db.get_teacher(peer_id)
        if not peer or not peer.get("license_id"):
            continue
        snap = db.get_snapshot(int(peer["license_id"]))
        if not snap:
            continue
        peer_revision += int(snap["revision"])
        raw = snap.get("payload_json")
        if isinstance(raw, str):
            raw = json.loads(raw)
        if not isinstance(raw, dict):
            continue
        owned = {str(name).strip().casefold() for name in (peer.get("groups") or [])}
        group_map: dict[int, int] = {}
        for group in raw.get("groups") or []:
            name = str(group.get("name") or "").strip()
            key = name.casefold()
            if not name or key not in owned or key in own_names:
                continue
            new_id = next_group
            next_group += 1
            group_map[_as_int(group.get("id"))] = new_id
            copied = dict(group)
            copied["id"] = new_id
            copied["shared"] = True
            groups.append(copied)
            own_names.add(key)
        student_map: dict[int, int] = {}
        for student in raw.get("students") or []:
            mapped = group_map.get(_as_int(student.get("group_id")))
            if mapped is None:
                continue
            new_id = next_student
            next_student += 1
            student_map[_as_int(student.get("id"))] = new_id
            copied = dict(student)
            copied["id"] = new_id
            copied["group_id"] = mapped
            students.append(copied)
        session_map: dict[int, int] = {}
        for session in raw.get("sessions") or []:
            mapped_student = student_map.get(_as_int(session.get("student_id")))
            if mapped_student is None:
                continue
            new_id = next_session
            next_session += 1
            session_map[_as_int(session.get("id"))] = new_id
            copied = dict(session)
            copied["id"] = new_id
            copied["student_id"] = mapped_student
            sessions.append(copied)
        for remark in raw.get("remarks") or []:
            mapped_student = student_map.get(_as_int(remark.get("student_id")))
            if mapped_student is None:
                continue
            copied = dict(remark)
            copied["student_id"] = mapped_student
            if remark.get("session_id"):
                copied["session_id"] = session_map.get(_as_int(remark.get("session_id")))
            remarks.append(copied)
    base["groups"] = groups
    base["students"] = students
    base["sessions"] = sessions
    base["remarks"] = remarks
    return base, int(own_revision) + peer_revision


def _visible_snapshot(license_id: int) -> tuple[dict | None, int, str]:
    snap = db.get_snapshot(license_id)
    teacher = db.teacher_by_license(license_id)
    own_revision = int(snap["revision"]) if snap else 0
    updated_by = (snap or {}).get("updated_by_device") or ""
    payload = None
    if snap:
        payload = snap.get("payload_json")
        if isinstance(payload, str):
            payload = json.loads(payload)
    if not isinstance(payload, dict):
        payload = {"version": 1, "groups": [], "students": [], "sessions": [], "remarks": [], "media": []}
    if teacher:
        payload, view_revision = _merge_shared(int(teacher["id"]), payload, own_revision)
    else:
        view_revision = own_revision
    has_groups = bool(payload.get("groups"))
    if not snap and not has_groups:
        return None, 0, ""
    return payload, view_revision, updated_by


@app.get("/v1/sync")
def sync_pull(auth: tuple[int, str] = Depends(auth_session)) -> dict:
    license_id, device_id = auth
    db.touch_sync(license_id, device_id)
    payload, revision, updated_by = _visible_snapshot(license_id)
    if payload is None:
        return {"revision": 0, "payload": None, "updated_at": None, "updated_by_device": ""}
    return {
        "revision": revision,
        "payload": payload,
        "updated_at": None,
        "updated_by_device": updated_by,
    }


def _payload_group_names(payload: dict) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for group in payload.get("groups") or []:
        name = str(group.get("name") or "").strip()
        key = name.casefold()
        if not name or key in seen:
            continue
        seen.add(key)
        names.append(name[:80])
    return names


def _remember_synced_groups(license_id: int, payload: dict) -> list[str]:
    """Взводы из принятого снимка появляются в карточке препода в боте."""
    teacher = db.teacher_by_license(license_id)
    if not teacher:
        return []
    existing = {str(name).casefold() for name in (teacher.get("groups") or [])}
    added: list[str] = []
    for name in _payload_group_names(payload):
        if name.casefold() not in existing:
            added.append(name)
        db.add_teacher_group(int(teacher["id"]), name)
    return added


def _snapshot_payload(license_id: int) -> Optional[dict]:
    snap = db.get_snapshot(license_id)
    if not snap:
        return None
    payload = snap.get("payload_json")
    if isinstance(payload, str):
        payload = json.loads(payload)
    return payload if isinstance(payload, dict) else None


def _roster(license_id: int) -> list[dict]:
    visible, _revision, _by = _visible_snapshot(license_id)
    payload = visible or {}
    groups = []
    by_id: dict[int, dict] = {}
    for group in payload.get("groups") or []:
        try:
            gid = int(group.get("id"))
        except (TypeError, ValueError):
            continue
        item = {
            "id": gid,
            "name": str(group.get("name") or "Взвод"),
            "shared": bool(group.get("shared")),
            "students": [],
        }
        groups.append(item)
        by_id[gid] = item
    loose = {"id": 0, "name": "Без взвода", "students": []}
    for student in payload.get("students") or []:
        try:
            sid = int(student.get("id"))
        except (TypeError, ValueError):
            continue
        person = {"id": sid, "full_name": str(student.get("full_name") or "без имени")}
        try:
            gid = int(student.get("group_id")) if student.get("group_id") is not None else 0
        except (TypeError, ValueError):
            gid = 0
        bucket = by_id.get(gid)
        if bucket is None:
            loose["students"].append(person)
        else:
            bucket["students"].append(person)
    if loose["students"]:
        groups.append(loose)
    for group in groups:
        group["students"].sort(key=lambda s: s["full_name"].casefold())
    return groups


def _find_roster_student(license_id: int, student_id: int) -> Optional[dict]:
    for group in _roster(license_id):
        for student in group["students"]:
            if int(student["id"]) == int(student_id):
                return {"student": student, "group_name": group["name"], "group_id": group["id"]}
    return None


def _apply_student_change(change: dict) -> dict:
    license_id = int(change["license_id"])
    payload = _snapshot_payload(license_id)
    if payload is None:
        raise HTTPException(409, "В снимке ещё нет данных. Сначала примите синхронизацию препода.")
    student_id = int(change["student_id"])
    students = list(payload.get("students") or [])
    if change["action"] == "rename":
        found = False
        renamed = []
        for student in students:
            if int(student.get("id") or 0) == student_id:
                student = dict(student)
                student["full_name"] = change["new_name"]
                found = True
            renamed.append(student)
        if not found:
            raise HTTPException(404, "Ученик в снимке не найден")
        payload["students"] = renamed
    else:
        payload["students"] = [s for s in students if int(s.get("id") or 0) != student_id]
        sessions = [
            s for s in (payload.get("sessions") or []) if int(s.get("student_id") or 0) != student_id
        ]
        session_ids = {int(s.get("id") or 0) for s in sessions}
        payload["sessions"] = sessions
        payload["remarks"] = [
            r for r in (payload.get("remarks") or []) if int(r.get("student_id") or 0) != student_id
        ]
        kept_media = []
        for item in payload.get("media") or []:
            if int(item.get("student_id") or 0) == student_id:
                continue
            session_id = item.get("session_id")
            if session_id and int(session_id) not in session_ids:
                continue
            kept_media.append(item)
        payload["media"] = kept_media
    return db.archive_and_apply_snapshot(license_id, payload, "admin")


def _open_student_change(
    teacher: dict, student_id: int, action: str, new_name: str, by_user: int
) -> dict:
    if not teacher.get("license_id"):
        raise HTTPException(409, "У препода ещё нет ключа и снимка")
    license_id = int(teacher["license_id"])
    found = _find_roster_student(license_id, student_id)
    if not found:
        raise HTTPException(404, "Ученик не найден в снимке")
    if db.pending_student_change(license_id, student_id):
        raise HTTPException(409, "По этому ученику уже есть заявка на кворум")
    change = db.create_student_change(
        license_id,
        int(teacher["id"]),
        action,
        student_id,
        found["student"]["full_name"],
        new_name,
        found["group_name"],
        by_user,
    )
    summary = db.add_vote("student", int(change["id"]), by_user, "approve")
    required = _required()
    db.audit(
        "student_change_request",
        {"change_id": change["id"], "action": action, "student_id": student_id, "by": by_user},
    )
    if summary["approve_count"] >= required:
        _finish_student_change(int(change["id"]), by_user)
        return {
            "ok": True,
            "finalized": True,
            "status": "accepted",
            "change_id": int(change["id"]),
            "message": "Кворум собран. Изменение ученика записано. Препод увидит его при синхронизации.",
        }
    fresh = db.get_student_change(int(change["id"])) or {}
    db.enqueue_notify(
        "student_change",
        {
            "change_id": int(change["id"]),
            "action": action,
            "teacher_name": teacher.get("full_name") or "",
            "student_name": fresh.get("student_name") or found["student"]["full_name"],
            "new_name": new_name,
            "group_name": found["group_name"],
        },
    )
    verb = "переименование" if action == "rename" else "удаление"
    return {
        "ok": True,
        "finalized": False,
        "status": "pending",
        "change_id": int(change["id"]),
        "message": f"Заявка на {verb} ушла на кворум: {summary['approve_count']} из {required}.",
    }


def _finish_student_change(change_id: int, by_user: int) -> None:
    change = db.get_student_change(change_id)
    if not change or change["status"] != "pending":
        return
    _apply_student_change(change)
    db.mark_student_change(change_id, "accepted")
    db.clear_votes("student", change_id)
    db.audit("student_change_accepted", {"change_id": change_id, "by": by_user})


def _scoped_payload(license_id: int, payload: dict) -> dict:
    """Каталоги едут целиком. Взвод из снимка препода не выкидывается, даже если в боте его ещё нет."""
    teacher = db.teacher_by_license(license_id)
    if teacher is None:
        return payload
    assigned = {str(name).casefold() for name in (teacher.get("groups") or [])}
    foreign: set[str] = set()
    for peer_id in db.peer_teacher_ids(int(teacher["id"])):
        peer = db.get_teacher(peer_id)
        for name in (peer or {}).get("groups") or []:
            key = str(name).strip().casefold()
            if key and key not in assigned:
                foreign.add(key)
    incoming = {
        name.casefold()
        for name in _payload_group_names(payload)
        if name.casefold() not in foreign
    }
    allowed = assigned | incoming
    if not allowed:
        scoped = dict(payload)
        scoped["groups"] = []
        scoped["students"] = []
        scoped["sessions"] = []
        scoped["remarks"] = []
        scoped["media"] = []
        return scoped
    groups = [
        g
        for g in (payload.get("groups") or [])
        if str(g.get("name") or "").casefold() in allowed
    ]
    group_ids = {g.get("id") for g in groups}
    students = [
        s for s in (payload.get("students") or []) if s.get("group_id") in group_ids
    ]
    student_ids = {s.get("id") for s in students}
    sessions = [
        s for s in (payload.get("sessions") or []) if s.get("student_id") in student_ids
    ]
    session_ids = {s.get("id") for s in sessions}
    remarks = [
        r for r in (payload.get("remarks") or []) if r.get("student_id") in student_ids
    ]
    media = []
    for item in payload.get("media") or []:
        if item.get("student_id") in student_ids or item.get("session_id") in session_ids:
            media.append(item)
    scoped = dict(payload)
    scoped["groups"] = groups
    scoped["students"] = students
    scoped["sessions"] = sessions
    scoped["remarks"] = remarks
    scoped["media"] = media
    return scoped


@app.put("/v1/sync")
def sync_push(
    body: SyncPushRequest, auth: tuple[int, str] = Depends(auth_session)
) -> dict:
    """Пуш не меняет боевой снимок: создаёт заявку на подтверждение админом."""
    license_id, device_id = auth
    live = db.get_snapshot(license_id)
    live_rev = int(live["revision"]) if live else 0
    device = db.get_device(license_id, device_id) or {}
    payload = _scoped_payload(license_id, body.payload)
    proposal = db.create_sync_proposal(
        license_id,
        device_id,
        str(device.get("device_label") or ""),
        live_rev,
        payload,
    )
    db.touch_sync(license_id, device_id)
    teacher = db.teacher_by_license(license_id)
    lic = db.get_license(license_id) or {"key_hint": "????"}
    db.enqueue_notify(
        "sync_proposal",
        {
            "proposal_id": proposal["id"],
            "license_id": license_id,
            "key_hint": lic.get("key_hint") or "",
            "teacher_name": (teacher or {}).get("full_name") or "",
            "device_id": device_id,
            "device_label": device.get("device_label") or "",
            "base_revision": live_rev,
            "groups": _payload_group_names(payload) or ((teacher or {}).get("groups") or []),
        },
    )
    db.audit(
        "sync_proposal",
        {"license_id": license_id, "proposal_id": proposal["id"], "device_id": device_id},
    )
    return {
        "status": "pending_approval",
        "proposal_id": proposal["id"],
        "revision": live_rev,
        "message": "Изменения учеников отправлены на кворум администраторов.",
    }


@app.get("/v1/sync/proposal")
def sync_proposal_status(auth: tuple[int, str] = Depends(auth_session)) -> dict:
    license_id, _device_id = auth
    latest = db.latest_proposal(license_id)
    _payload, revision, updated_by = _visible_snapshot(license_id)

    def _view(status: str, proposal_id: Optional[int], message: str) -> dict:
        return {
            "status": status,
            "proposal_id": proposal_id,
            "revision": revision,
            "updated_by_device": updated_by,
            "message": message,
        }

    if not latest:
        return _view("idle", None, "Нет заявок на синхронизацию.")
    status = latest["status"]
    if status == "pending":
        return _view(
            "pending_approval",
            int(latest["id"]),
            "Изменения ещё не синхронизированы: ждём подтверждения администратора.",
        )
    if status == "accepted":
        return _view(
            "accepted",
            int(latest["id"]),
            "Изменения синхронизированы. Администратор принял их.",
        )
    return _view(
        "rejected",
        int(latest["id"]),
        "Изменения не синхронизированы. Администратор отклонил их.",
    )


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


def _finish_teacher_removal(teacher: dict, by_user: int) -> None:
    """Кворум удаляет препода из списка. Ключ при этом умирает."""
    teacher_id = int(teacher["id"])
    if teacher.get("license_id"):
        license_id = int(teacher["license_id"])
        db.revoke_license(license_id)
        db.clear_license_devices(license_id)
    db.clear_votes("teacher", teacher_id)
    db.clear_votes("teacher_remove", teacher_id)
    db.delete_teacher(teacher_id)
    db.audit(
        "teacher_removed",
        {"teacher_id": teacher_id, "full_name": teacher.get("full_name") or "", "by": by_user},
    )


def _teacher_public(row: dict) -> dict:
    lic = db.get_license(int(row["license_id"])) if row.get("license_id") else None
    devices = db.list_devices(int(row["license_id"])) if row.get("license_id") else []
    return {
        "teacher_id": int(row["id"]),
        "full_name": row.get("full_name") or "",
        "login": row.get("login") or "",
        "status": row.get("status"),
        "groups": row.get("groups") or [],
        "license_id": row.get("license_id"),
        "key_hint": (lic or {}).get("key_hint") or "",
        "access_key": db.get_license_secret(int(row["license_id"])) if row.get("license_id") else "",
        "devices_count": len(devices),
        "max_devices": settings.max_devices_per_key,
        "removal_pending": bool(row.get("removal_requested_at")),
        "staff_groups": db.staff_group_names(int(row["id"])),
        "devices": [
            {
                "id": int(d["id"]),
                "device_label": d.get("device_label") or "",
                "device_id": d.get("device_id") or "",
            }
            for d in devices
        ],
    }


@app.get("/v1/admin/staff-groups")
def admin_list_staff_groups(_: None = Depends(auth_admin)) -> dict:
    return {"items": db.list_staff_groups()}


@app.post("/v1/admin/staff-groups")
def admin_create_staff_group(body: StaffGroupBody, _: None = Depends(auth_admin)) -> dict:
    _ensure_approver(body.telegram_user_id)
    group = db.create_staff_group(body.name)
    db.audit("staff_group_created", {"group_id": group["id"], "name": group["name"], "by": body.telegram_user_id})
    return {"ok": True, "group": group}


@app.post("/v1/admin/staff-groups/{group_id}/members")
def admin_add_staff_member(
    group_id: int, body: StaffMemberBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    if not db.get_teacher(body.teacher_id):
        raise HTTPException(404, "Препод не найден")
    db.add_staff_member(group_id, body.teacher_id)
    db.audit(
        "staff_member_added",
        {"group_id": group_id, "teacher_id": body.teacher_id, "by": body.telegram_user_id},
    )
    return {"ok": True, "items": db.list_staff_groups()}


@app.delete("/v1/admin/staff-groups/{group_id}/members")
def admin_remove_staff_member(
    group_id: int,
    teacher_id: int,
    telegram_user_id: int,
    _: None = Depends(auth_admin),
) -> dict:
    _ensure_approver(telegram_user_id)
    db.remove_staff_member(group_id, teacher_id)
    return {"ok": True, "items": db.list_staff_groups()}


@app.get("/v1/admin/teachers")
def admin_list_teachers(_: None = Depends(auth_admin)) -> dict:
    return {"items": [_teacher_public(row) for row in db.list_teachers()]}


@app.post("/v1/admin/teachers")
def admin_create_teacher(body: TeacherCreateBody, _: None = Depends(auth_admin)) -> dict:
    _ensure_approver(body.telegram_user_id)
    teacher = db.create_teacher(body.full_name, body.telegram_user_id, body.groups)
    db.enqueue_notify(
        "teacher_request",
        {
            "teacher_id": int(teacher["id"]),
            "full_name": teacher["full_name"],
            "login": teacher["login"],
            "groups": body.groups,
            "by": body.telegram_user_id,
        },
    )
    db.audit("teacher_request", {"teacher_id": int(teacher["id"]), "by": body.telegram_user_id})
    return {"ok": True, "teacher": _teacher_public(db.get_teacher(int(teacher["id"])) or teacher)}


@app.post("/v1/admin/teachers/{teacher_id}/vote")
def admin_vote_teacher(
    teacher_id: int, body: TeacherVoteBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    if teacher["status"] != "pending":
        return {
            "ok": True,
            "finalized": True,
            "status": teacher["status"],
            "message": "Заявка уже обработана",
            "teacher": _teacher_public(teacher),
        }
    summary = db.add_vote("teacher", teacher_id, body.telegram_user_id, body.decision)
    required = _required()
    if body.decision == "reject" and settings.reject_on_single_no:
        db.set_teacher_status(teacher_id, "blocked")
        return {
            "ok": True,
            "finalized": True,
            "status": "blocked",
            "message": "Отклонено",
            "approve_count": summary["approve_count"],
            "required_approvals": required,
        }
    if summary["approve_count"] < required:
        return {
            "ok": True,
            "finalized": False,
            "status": "pending",
            "message": "Голос учтён",
            "approve_count": summary["approve_count"],
            "required_approvals": required,
        }
    raw_key = generate_access_key()
    license_id = db.create_license(
        hash_key(raw_key, settings.app_secret),
        raw_key[-4:],
        teacher["full_name"],
    )
    db.bind_teacher_license(teacher_id, license_id)
    db.save_license_secret(license_id, raw_key)
    db.set_teacher_status(teacher_id, "active")
    fresh = db.get_teacher(teacher_id) or teacher
    db.audit("teacher_approved", {"teacher_id": teacher_id, "license_id": license_id})
    return {
        "ok": True,
        "finalized": True,
        "status": "active",
        "access_key": raw_key,
        "login": fresh.get("login"),
        "message": "Препод одобрен. Передайте ключ лично.",
        "approve_count": summary["approve_count"],
        "required_approvals": required,
        "teacher": _teacher_public(fresh),
    }


@app.post("/v1/admin/teachers/{teacher_id}/rename")
def admin_rename_teacher(
    teacher_id: int, body: TeacherRenameBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    new_name = body.full_name.strip()
    old_name = str(teacher.get("full_name") or "")
    if new_name.casefold() == old_name.casefold():
        return {
            "ok": True,
            "changed": False,
            "message": "Имя не изменилось",
            "teacher": _teacher_public(teacher),
        }
    fresh = db.rename_teacher(teacher_id, new_name)
    if not fresh:
        raise HTTPException(404, "Препод не найден")
    db.enqueue_notify(
        "teacher_renamed",
        {
            "teacher_id": teacher_id,
            "old_name": old_name,
            "new_name": fresh.get("full_name") or new_name,
            "login": fresh.get("login") or "",
            "by": body.telegram_user_id,
        },
    )
    db.audit(
        "teacher_renamed",
        {
            "teacher_id": teacher_id,
            "old_name": old_name,
            "new_name": fresh.get("full_name") or new_name,
            "by": body.telegram_user_id,
        },
    )
    return {
        "ok": True,
        "changed": True,
        "message": f"Препод переименован: {old_name} → {fresh.get('full_name') or new_name}",
        "teacher": _teacher_public(fresh),
    }


@app.post("/v1/admin/teachers/{teacher_id}/remove-request")
def admin_request_teacher_removal(
    teacher_id: int, body: RevokeBody, _: None = Depends(auth_admin)
) -> dict:
    """Удаление препода начинается заявкой и завершается только кворумом."""
    _ensure_approver(body.telegram_user_id)
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    if teacher.get("removal_requested_at"):
        return {
            "ok": True,
            "status": "pending",
            "teacher_id": teacher_id,
            "message": "Удаление уже ждёт кворум",
        }
    db.clear_votes("teacher_remove", teacher_id)
    db.set_teacher_removal(teacher_id, True)
    summary = db.add_vote("teacher_remove", teacher_id, body.telegram_user_id, "approve")
    required = _required()
    db.audit("teacher_remove_request", {"teacher_id": teacher_id, "by": body.telegram_user_id})
    if summary["approve_count"] >= required:
        _finish_teacher_removal(teacher, body.telegram_user_id)
        return {
            "ok": True,
            "finalized": True,
            "status": "deleted",
            "teacher_id": teacher_id,
            "approve_count": summary["approve_count"],
            "required_approvals": required,
            "message": "Кворум собран. Препод удалён и больше не отображается. Ключ отозван.",
        }
    db.enqueue_notify(
        "teacher_remove",
        {
            "teacher_id": teacher_id,
            "full_name": teacher.get("full_name") or "",
            "login": teacher.get("login") or "",
            "by": body.telegram_user_id,
        },
    )
    return {
        "ok": True,
        "status": "pending",
        "teacher_id": teacher_id,
        "approve_count": summary["approve_count"],
        "required_approvals": required,
        "message": (
            f"Ваш голос учтён: {summary['approve_count']} из {required}. "
            "Ждём остальных. Пока кворума нет, кабинет препода работает."
        ),
    }


@app.post("/v1/admin/teachers/{teacher_id}/remove-vote")
def admin_vote_teacher_removal(
    teacher_id: int, body: TeacherVoteBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    if not teacher.get("removal_requested_at"):
        return {
            "ok": True,
            "finalized": True,
            "status": teacher.get("status"),
            "message": "Заявка на удаление уже закрыта",
        }
    summary = db.add_vote("teacher_remove", teacher_id, body.telegram_user_id, body.decision)
    required = _required()
    if body.decision == "reject" and settings.reject_on_single_no:
        db.set_teacher_removal(teacher_id, False)
        db.clear_votes("teacher_remove", teacher_id)
        db.audit("teacher_remove_cancelled", {"teacher_id": teacher_id, "by": body.telegram_user_id})
        return {
            "ok": True,
            "finalized": True,
            "status": teacher.get("status"),
            "message": "Удаление отменено. Препод остаётся в списке.",
            "approve_count": summary["approve_count"],
            "required_approvals": required,
        }
    if summary["approve_count"] < required:
        return {
            "ok": True,
            "finalized": False,
            "status": "pending",
            "message": f"Голос учтён: {summary['approve_count']} из {required}",
            "approve_count": summary["approve_count"],
            "required_approvals": required,
        }
    _finish_teacher_removal(teacher, body.telegram_user_id)
    return {
        "ok": True,
        "finalized": True,
        "status": "deleted",
        "message": "Препод удалён и больше не отображается. Ключ отозван.",
        "approve_count": summary["approve_count"],
        "required_approvals": required,
    }


@app.post("/v1/admin/teachers/{teacher_id}/block")
def admin_block_teacher(
    teacher_id: int, body: RevokeBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    db.set_teacher_status(teacher_id, "blocked")
    if teacher.get("license_id"):
        db.revoke_license(int(teacher["license_id"]))
    db.audit("teacher_blocked", {"teacher_id": teacher_id, "by": body.telegram_user_id})
    return {"ok": True, "status": "blocked", "teacher_id": teacher_id}


@app.get("/v1/admin/teachers/{teacher_id}/key")
def admin_teacher_key(
    teacher_id: int, telegram_user_id: int, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(telegram_user_id)
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    if teacher["status"] != "active" or not teacher.get("license_id"):
        return {
            "ok": True,
            "stored": False,
            "access_key": "",
            "message": "Ключ ещё не выдан",
        }
    raw = db.get_license_secret(int(teacher["license_id"]))
    if not raw:
        return {
            "ok": True,
            "stored": False,
            "access_key": "",
            "message": (
                "Этот ключ выдан до сохранения, восстановить его нельзя. "
                "Выдайте новый — препода, взводы и данные останутся."
            ),
        }
    return {"ok": True, "stored": True, "access_key": raw, "message": ""}


@app.post("/v1/admin/teachers/{teacher_id}/reissue")
def admin_reissue_teacher_key(
    teacher_id: int, body: RevokeBody, _: None = Depends(auth_admin)
) -> dict:
    """Новый ключ тому же преподу. Учётка, взводы и снимок не удаляются."""
    _ensure_approver(body.telegram_user_id)
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    if teacher["status"] != "active":
        raise HTTPException(409, "Новый ключ можно выдать только активному преподу")
    raw_key = generate_access_key()
    key_hash = hash_key(raw_key, settings.app_secret)
    hint = raw_key[-4:]
    license_id = teacher.get("license_id")
    if license_id:
        db.rotate_license_key(int(license_id), key_hash, hint)
        license_id = int(license_id)
    else:
        license_id = db.create_license(key_hash, hint, teacher["full_name"])
        db.bind_teacher_license(teacher_id, license_id)
    db.save_license_secret(license_id, raw_key)
    db.audit(
        "teacher_key_reissued",
        {"teacher_id": teacher_id, "license_id": license_id, "by": body.telegram_user_id},
    )
    return {
        "ok": True,
        "access_key": raw_key,
        "license_id": license_id,
        "message": "Старый ключ больше не действует. Препод, взводы и данные на месте.",
    }


@app.post("/v1/admin/teachers/{teacher_id}/groups")
def admin_add_group(
    teacher_id: int, body: TeacherGroupBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    db.add_teacher_group(teacher_id, body.group_name)
    published = False
    if teacher.get("license_id"):
        published = db.ensure_group_in_snapshot(int(teacher["license_id"]), body.group_name)
    if published:
        message = (
            "Взвод добавлен. Он появится у препода, когда тот примет изменения администратора при синхронизации."
        )
    elif not teacher.get("license_id"):
        message = "Взвод записан в карточку. На клиенте он появится после выдачи ключа и синхронизации."
    else:
        message = "Такой взвод уже есть в снимке препода."
    fresh = db.get_teacher(teacher_id) or teacher
    return {"ok": True, "published": published, "message": message, "teacher": _teacher_public(fresh)}


@app.delete("/v1/admin/teachers/{teacher_id}/groups")
def admin_remove_group(
    teacher_id: int,
    group_name: str,
    telegram_user_id: int,
    _: None = Depends(auth_admin),
) -> dict:
    _ensure_approver(telegram_user_id)
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    removed = False
    if teacher.get("license_id"):
        removed = db.drop_group_from_snapshot(int(teacher["license_id"]), group_name)
    db.remove_teacher_group(teacher_id, group_name)
    fresh = db.get_teacher(teacher_id) or teacher
    if removed:
        message = (
            "Взвод удалён из снимка. У препода на компьютере появится вопрос, "
            "согласен ли он с этим. Если нет — взвод останется у него локально, "
            "а его синхронизация не уйдёт, пока он не примет изменение."
        )
    else:
        message = "Взвод убран из карточки. В снимке его не было, клиент сам ничего не потеряет."
    return {"ok": True, "removed": removed, "message": message, "teacher": _teacher_public(fresh)}


@app.get("/v1/admin/teachers/{teacher_id}/roster")
def admin_teacher_roster(teacher_id: int, _: None = Depends(auth_admin)) -> dict:
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    if not teacher.get("license_id"):
        return {"groups": [], "message": "Снимка ещё нет. Нужна принятая синхронизация."}
    return {"groups": _roster(int(teacher["license_id"]))}


@app.post("/v1/admin/teachers/{teacher_id}/students/{student_id}/rename-request")
def admin_rename_student_request(
    teacher_id: int, student_id: int, body: TeacherRenameBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    return _open_student_change(teacher, student_id, "rename", body.full_name.strip(), body.telegram_user_id)


@app.post("/v1/admin/teachers/{teacher_id}/students/{student_id}/delete-request")
def admin_delete_student_request(
    teacher_id: int, student_id: int, body: RevokeBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    teacher = db.get_teacher(teacher_id)
    if not teacher:
        raise HTTPException(404, "Препод не найден")
    return _open_student_change(teacher, student_id, "delete", "", body.telegram_user_id)


@app.post("/v1/admin/student-changes/{change_id}/vote")
def admin_vote_student_change(
    change_id: int, body: TeacherVoteBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    change = db.get_student_change(change_id)
    if not change:
        raise HTTPException(404, "Заявка не найдена")
    if change["status"] != "pending":
        return {"ok": True, "finalized": True, "status": change["status"], "message": "Уже обработано"}
    required = _required()
    if body.decision == "reject" and settings.reject_on_single_no:
        db.mark_student_change(change_id, "rejected")
        db.clear_votes("student", change_id)
        return {"ok": True, "finalized": True, "status": "rejected", "message": "Изменение ученика отклонено"}
    summary = db.add_vote("student", change_id, body.telegram_user_id, body.decision)
    if summary["approve_count"] < required:
        return {
            "ok": True,
            "finalized": False,
            "status": "pending",
            "message": f"Голос учтён: {summary['approve_count']} из {required}",
        }
    _finish_student_change(change_id, body.telegram_user_id)
    return {
        "ok": True,
        "finalized": True,
        "status": "accepted",
        "message": "Кворум собран. Изменение ученика записано. Препод примет его при синхронизации.",
    }


@app.get("/v1/admin/sync/proposals")
def admin_sync_proposals(_: None = Depends(auth_admin)) -> dict:
    items = []
    for row in db.list_sync_proposals("pending"):
        teacher = db.teacher_by_license(int(row["license_id"]))
        lic = db.get_license(int(row["license_id"])) or {}
        items.append(
            {
                "proposal_id": int(row["id"]),
                "license_id": int(row["license_id"]),
                "teacher_name": (teacher or {}).get("full_name") or "",
                "key_hint": lic.get("key_hint") or "",
                "device_label": row.get("device_label") or "",
                "base_revision": int(row["base_revision"]),
                "groups": row.get("groups") or (teacher or {}).get("groups") or [],
            }
        )
    return {"items": items}


@app.post("/v1/admin/sync/proposals/{proposal_id}/vote")
def admin_vote_proposal(
    proposal_id: int, body: TeacherVoteBody, _: None = Depends(auth_admin)
) -> dict:
    """Синхронизация учеников принимается кворумом. Один отказ отменяет заявку."""
    _ensure_approver(body.telegram_user_id)
    proposal = db.get_sync_proposal(proposal_id)
    if not proposal:
        raise HTTPException(404, "Заявка не найдена")
    if proposal["status"] != "pending":
        return {"ok": True, "status": proposal["status"], "message": "Уже обработано"}
    required = _required()
    if body.decision == "reject" and settings.reject_on_single_no:
        db.mark_proposal(proposal_id, "rejected")
        db.clear_votes("sync", proposal_id)
        db.audit("sync_rejected", {"proposal_id": proposal_id, "by": body.telegram_user_id})
        return {
            "ok": True,
            "status": "rejected",
            "proposal_id": proposal_id,
            "message": "Изменения не синхронизированы. Заявка отклонена.",
        }
    summary = db.add_vote("sync", proposal_id, body.telegram_user_id, body.decision)
    if summary["approve_count"] < required:
        return {
            "ok": True,
            "finalized": False,
            "status": "pending",
            "proposal_id": proposal_id,
            "message": f"Голос учтён: {summary['approve_count']} из {required}",
            "approve_count": summary["approve_count"],
            "required_approvals": required,
        }
    applied = db.archive_and_apply_snapshot(
        int(proposal["license_id"]),
        proposal["payload"],
        str(proposal.get("device_id") or ""),
    )
    added_groups = _remember_synced_groups(int(proposal["license_id"]), proposal["payload"] or {})
    db.mark_proposal(proposal_id, "accepted")
    db.clear_votes("sync", proposal_id)
    db.audit(
        "sync_accepted",
        {
            "proposal_id": proposal_id,
            "license_id": proposal["license_id"],
            "revision": applied["revision"],
            "by": body.telegram_user_id,
        },
    )
    db.enqueue_notify(
        "sync_accepted",
        {
            "proposal_id": proposal_id,
            "license_id": proposal["license_id"],
            "revision": applied["revision"],
            "groups": _payload_group_names(proposal["payload"] or {}),
            "added_groups": added_groups,
        },
    )
    group_note = ""
    if added_groups:
        group_note = " В карточке появились взводы: " + ", ".join(added_groups) + "."
    return {
        "ok": True,
        "status": "accepted",
        "proposal_id": proposal_id,
        "license_id": int(proposal["license_id"]),
        "revision": applied["revision"],
        "message": "Изменения синхронизированы." + group_note,
    }


@app.get("/v1/admin/sync/history")
def admin_sync_history(_: None = Depends(auth_admin)) -> dict:
    items = []
    for teacher in db.list_teachers():
        if not teacher.get("license_id") or teacher.get("status") != "active":
            continue
        history = db.list_sync_history(int(teacher["license_id"]), limit=1)
        if not history:
            continue
        items.append(
            {
                "license_id": int(teacher["license_id"]),
                "teacher_name": teacher.get("full_name") or "",
                "key_hint": _teacher_public(teacher).get("key_hint") or "",
                "revision": int(history[0]["revision"]),
            }
        )
    return {"items": items}


@app.post("/v1/admin/sync/{license_id}/rollback")
def admin_rollback(
    license_id: int, body: RevokeBody, _: None = Depends(auth_admin)
) -> dict:
    _ensure_approver(body.telegram_user_id)
    result = db.rollback_snapshot(license_id)
    if not result:
        raise HTTPException(404, "Нет версии для отката")
    db.audit("sync_rollback", {"license_id": license_id, "by": body.telegram_user_id, **result})
    return {"ok": True, **result, "message": "Откат выполнен"}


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


@app.post("/v1/admin/devices/{device_row_id}/remove")
def admin_remove_device(
    device_row_id: int, body: RevokeBody, _: None = Depends(auth_admin)
) -> dict:
    """Снять одно устройство препода. Остальные его компьютеры и ключ остаются."""
    _ensure_approver(body.telegram_user_id)
    removed = db.remove_device_row(device_row_id)
    if not removed:
        raise HTTPException(404, "Устройство не найдено")
    teacher = db.teacher_by_license(int(removed["license_id"]))
    db.audit(
        "device_removed",
        {
            "device_row_id": device_row_id,
            "license_id": int(removed["license_id"]),
            "by": body.telegram_user_id,
        },
    )
    return {
        "ok": True,
        "teacher_id": int(teacher["id"]) if teacher else None,
        "message": "Устройство отвязано. Остальные компьютеры этого препода работают.",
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
