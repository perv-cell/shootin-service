# Sync-сервис (отдельный процесс на сервере)

Хранит заявки, ключи (хэш), устройства и снимки статистики учеников в **PostgreSQL**.  
**Telegram сюда не встроен** — уведомления кладутся в outbox, их забирает отдельный бот.

## База данных

Нужен PostgreSQL 14+. Создайте БД и укажите DSN в `.env`:

```bash
createdb shooting_sync
# или:
# psql -c "CREATE DATABASE shooting_sync;"
```

```env
DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:5432/shooting_sync
```

Схема создаётся автоматически при старте (`ServerDB.initialize`).

Опционально через Docker:

```bash
docker run -d --name shooting-pg \
  -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=shooting_sync \
  -p 5432:5432 postgres:16
```

## Запуск

```bash
cd shootin-service
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# APP_SECRET, ADMIN_API_TOKEN, DATABASE_URL
python run.py
```

Клиент ходит на публичные `/v1/...`.  
Бот — на `/v1/admin/...` с заголовком `X-Admin-Token`.

Препод заводится админами (кворум) и получает личный ключ. Ключ хранится для повторного показа в кабинете. `POST /v1/admin/teachers/{id}/reissue` меняет ключ и снимает устройства, не удаляя препода и снимок.  
`PUT /v1/sync` не пишет боевой снимок сразу: создаёт заявку, её принимают в Telegram.  
Откат — `POST /v1/admin/sync/{license_id}/rollback`.  
`MAX_DEVICES_PER_KEY` по умолчанию 5: несколько компьютеров одного препода делят его ключ и снимок. Чужой ключ по-прежнему видит только свой контур.
