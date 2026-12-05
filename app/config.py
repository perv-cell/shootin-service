from __future__ import annotations

from pathlib import Path
from typing import Annotated, List

from pydantic import field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


def _parse_id_list(value: object) -> List[int]:
    if value is None or value == "":
        return []
    if isinstance(value, list):
        out: List[int] = []
        for x in value:
            s = str(x).strip().lstrip("@")
            if s.isdigit():
                out.append(int(s))
        return out
    text = str(value).strip()
    if not text:
        return []
    if text.startswith("["):
        import json

        raw = json.loads(text)
        return [int(x) for x in raw if str(x).lstrip("@").isdigit()]
    result: List[int] = []
    for part in text.split(","):
        s = part.strip().lstrip("@")
        if s.isdigit():
            result.append(int(s))
    return result


def _parse_username_list(value: object) -> List[str]:
    """Юзернеймы без @, lower-case."""
    if value is None or value == "":
        return []
    if isinstance(value, list):
        items = [str(x) for x in value]
    else:
        text = str(value).strip()
        if text.startswith("["):
            import json

            items = [str(x) for x in json.loads(text)]
        else:
            items = text.split(",")
    result: List[str] = []
    for item in items:
        name = item.strip().lstrip("@").lower()
        # не число — это username
        if name and not name.isdigit():
            result.append(name)
    return result


def _parse_approvers_mixed(value: object) -> tuple[List[int], List[str]]:
    """Строка вида: 123456,@ivanov,petrov → (ids, usernames)."""
    if value is None or value == "":
        return [], []
    if isinstance(value, list):
        parts = [str(x) for x in value]
    else:
        text = str(value).strip()
        if text.startswith("["):
            import json

            parts = [str(x) for x in json.loads(text)]
        else:
            parts = text.split(",")
    ids: List[int] = []
    names: List[str] = []
    for part in parts:
        s = part.strip().lstrip("@")
        if not s:
            continue
        if s.isdigit():
            ids.append(int(s))
        else:
            names.append(s.lower())
    return ids, names


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # PostgreSQL DSN, например:
    # postgresql://user:pass@localhost:5432/shooting_sync
    database_url: str = "postgresql://postgres:postgres@127.0.0.1:5432/shooting_sync"

    # Общий секрет приложения (хэш ключей, сессии)
    app_secret: str = "dev-secret-change-me"
    # Токен для Telegram-бота / админ-API (отдельный процесс)
    admin_api_token: str = "change-me-admin-token"
    max_devices_per_key: int = 3
    host: str = "0.0.0.0"
    port: int = 8000
    public_base_url: str = "http://127.0.0.1:8000"

    # Удобный смешанный список: 123456789,@ivanov,@petrov
    approvers: Annotated[str, NoDecode] = ""
    # Старые поля (опционально, дополняют APPROVERS)
    approver_telegram_ids: Annotated[List[int], NoDecode] = []
    approver_usernames: Annotated[List[str], NoDecode] = []
    # Куда слать уведомления (числа / можно пусто)
    notify_chat_ids: Annotated[List[int], NoDecode] = []
    # Сколько «да» нужно для финального подтверждения
    required_approvals: int = 1
    # Одно «нет» сразу отклоняет
    reject_on_single_no: bool = True
    # Запасной код: /register КОД (если не хотите username в конфиге)
    admin_setup_code: str = ""

    @field_validator("approver_telegram_ids", "notify_chat_ids", mode="before")
    @classmethod
    def _ids(cls, value: object) -> List[int]:
        return _parse_id_list(value)

    @field_validator("approver_usernames", mode="before")
    @classmethod
    def _names(cls, value: object) -> List[str]:
        return _parse_username_list(value)

    def configured_approver_ids(self) -> List[int]:
        mixed_ids, _ = _parse_approvers_mixed(self.approvers)
        seen: set[int] = set()
        out: List[int] = []
        for i in mixed_ids + list(self.approver_telegram_ids):
            if i not in seen:
                seen.add(i)
                out.append(i)
        return out

    def configured_approver_usernames(self) -> List[str]:
        _, mixed_names = _parse_approvers_mixed(self.approvers)
        seen: set[str] = set()
        out: List[str] = []
        for n in mixed_names + list(self.approver_usernames):
            n = n.lower().lstrip("@")
            if n and n not in seen:
                seen.add(n)
                out.append(n)
        return out

    def effective_notify_chat_ids(self) -> List[int]:
        return self.notify_chat_ids or self.configured_approver_ids()


settings = Settings()
