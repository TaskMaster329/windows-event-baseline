# Архитектура

## Раскладка как у Browser-Gateway

| Browser-Gateway | WEBA |
|-----------------|------|
| `/opt/browser-gateway` | `/opt/weba` |
| `deploy/docker-compose.yml` | то же |
| `scripts/install.sh` | то же |
| `scripts/apply-update.sh` + systemd path | то же |
| `packaging/systemd/*.service` | `weba.service`, `weba-update.*` |
| `configs/backend.env` | то же |
| Updates UI → marker file | `data/update.requested` |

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

hosts, baseline_*, event_catalog, mitre_techniques, analysis_*, recommendations, update_history, audit_log.

Результаты анализа иммутабельны относительно правок Baseline.
