# Архитектура

## Раскладка на хосте

| Path | Назначение |
|------|------------|
| `/opt/weba` | Корень установки |
| `deploy/docker-compose.yml` | Стек (postgres, api, frontend, nginx) |
| `scripts/install.sh` | Первичная установка |
| `scripts/apply-update.sh` + systemd path | Host-side обновления |
| `packaging/systemd/*.service` | `weba.service`, `weba-update.*` |
| `configs/backend.env` | Настройки API |
| `data/update.requested` | Маркер запроса обновления из UI |

## Компоненты

```
Browser → nginx → frontend
                → api (FastAPI)
                      ↓
                 PostgreSQL
                      ↓
            data/ (uploads, markers)
            backups/ (pg dumps)

systemd weba.service          → docker compose up/stop
systemd weba-update.path      → watches data/update.requested
scripts/apply-update.sh       → backup, git pull, build, restart, health, rollback
```

API **не** монтирует Docker socket. Обновление выполняет только host-side скрипт.

## Схема БД

hosts, baseline_*, event_catalog, mitre_techniques, analysis_*, recommendations, update_history, audit_log, organizations/users.

Результаты анализа иммутабельны относительно правок Baseline.
