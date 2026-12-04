# Sync-сервис (отдельный процесс на сервере)

Хранит заявки, ключи (хэш), устройства и снимки статистики учеников.  
**Telegram сюда не встроен** — уведомления кладутся в outbox, их забирает отдельный бот.

## Запуск

```bash
cd server
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# APP_SECRET, ADMIN_API_TOKEN
python run.py
```

Клиент ходит на публичные `/v1/...`.  
Бот — на `/v1/admin/...` с заголовком `X-Admin-Token`.
