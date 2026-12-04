# Windows Event Baseline Compliance Analyzer (WEBA)

Внутренний SOC-инструмент для контроля полноты сбора Windows Event Logs.

CSV-выгрузка Event ID → сравнение с Baseline-профилями → Compliance Score → история версий → экспорт → безопасные обновления.

## Install (bare Ubuntu/Debian)

Всё ставится в `/opt/weba` — по тому же принципу, что и [Browser-Gateway](https://github.com/TaskMaster329/Browser-Gateway).

```bash
curl -fsSL https://raw.githubusercontent.com/TaskMaster329/windows-event-baseline/main/scripts/install.sh | sudo bash
```

Опционально задать хост/порт:

```bash
curl -fsSL https://raw.githubusercontent.com/TaskMaster329/windows-event-baseline/main/scripts/install.sh \
  | sudo WEBA_PUBLIC_HOST='weba.example.local' WEBA_PORT=443 bash
```

После установки:

| Item | Path / command |
|------|----------------|
| App | `/opt/weba` |
| UI | `https://<host>:443/` (self-signed TLS; браузер предупредит — это нормально) |
| HTTP | `:80` → redirect на HTTPS |
| TLS certs | `/opt/weba/deploy/certs/` (`ensure-tls-cert.sh`) |
| Compose env | `/opt/weba/deploy/.env` |
| Backend env | `/opt/weba/configs/backend.env` |
| Data / uploads | `/opt/weba/data` |
| Backups | `/opt/weba/backups` |
| Service | `systemctl start\|stop\|restart\|reload\|status weba` |
| Updates | UI → Администрирование → Обновления (или Hard update) |
| Manual update | `sudo /opt/weba/scripts/manual-update.sh` |
| Hard update | `sudo /opt/weba/scripts/hard-update.sh` — если обычный апдейт застрял |
| Admin / RBAC | Пользователи, роли, аудит — в разделе «Администрирование» (права на API) |

## Обновление

### С кнопки

UI → **Настройки** → **Проверить обновления** → **Обновить**

Нужен GitHub Release с тегом новее текущего `APP_VERSION`. Лог: `/opt/weba/data/update.log`.

Если апдейт упал или git ругается на local changes → **Hard update** (reset + build без кэша).

### Вручную

```bash
# последний релиз
sudo /opt/weba/scripts/manual-update.sh

# конкретный тег
sudo /opt/weba/scripts/manual-update.sh v1.1.6

# жёсткий апдейт (грязное дерево / failed apply)
sudo /opt/weba/scripts/hard-update.sh
```

Подробности и команды без скрипта: [docs/updates.md](docs/updates.md).

## Repository layout

```
backend/          FastAPI + SQLAlchemy + Alembic
frontend/         React + TypeScript + Tailwind
configs/          backend.env.example
deploy/           docker-compose.yml + nginx + .env.example
packaging/        systemd units
scripts/          install.sh, apply-update.sh, systemd-exec.sh
docs/             architecture, releases, updates
samples/          example CSV exports
updater/          optional in-cluster update agent (legacy/alternate)
```

## Stack

| Layer | Tech |
|-------|------|
| Backend | Python 3.12, FastAPI, SQLAlchemy, Alembic |
| Frontend | React, TypeScript, Vite, Tailwind |
| DB | PostgreSQL 16 |
| Edge | Nginx |
| Deploy | Docker Compose + systemd on a single host |

## Manual Compose (без install.sh)

```bash
git clone https://github.com/TaskMaster329/windows-event-baseline.git
cd windows-event-baseline
cp deploy/.env.example deploy/.env
cp configs/backend.env.example configs/backend.env
# задайте POSTGRES_PASSWORD в deploy/.env
cd deploy
docker compose --env-file .env up -d --build
```

UI: https://localhost:443/ (self-signed → `curl -k https://localhost/api/health`)

## Что умеет приложение

- Drag & Drop CSV, автоопределение кодировки/разделителя/колонки Event ID
- Multi-profile Baseline (DC, Member, File, DNS, DHCP, Exchange, IIS, SQL, Workstation, Generic)
- Статусы PRESENT / MISSING / UNKNOWN / OUT OF BASELINE / NOT APPLICABLE
- Взвешенный Compliance Score; Critical Missing не маскируется процентом
- История версий хоста и diff (NEW / REMOVED / GAPS / REGRESSIONS / IMPROVEMENTS)
- Каталог событий + MITRE ATT&CK (только обоснованные связи)
- Экспорт HTML / PDF / CSV / JSON / XLSX
- Обновления через GitHub Releases + host-side apply (как у Browser-Gateway)

## Обновления

**Кнопка:** Настройки → Проверить → Обновить.  
**Вручную:** `sudo /opt/weba/scripts/manual-update.sh [vX.Y.Z]`.

Подробнее: [docs/updates.md](docs/updates.md), [docs/releases.md](docs/releases.md).

## Тесты

```bash
cd backend
python -m pip install -r requirements.txt
python -m pytest -q
```

## Важно

- Каталог — проверенный набор, не полный перечень всех Windows Event ID.
- Отсутствие Event ID в CSV ≠ доказательство выключенной Audit Policy.
- Канал не угадывается, если его нет в CSV.
