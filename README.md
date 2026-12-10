# Windows Event Baseline Compliance Analyzer (WEBA)

Внутренний SOC-инструмент для контроля полноты сбора Windows Event Logs.

CSV-выгрузка Event ID → сравнение с Baseline-профилями → Compliance Score → история версий → экспорт → безопасные обновления.

## Install (bare Ubuntu/Debian)

Установка в `/opt/weba` (Docker Compose + systemd).

```bash
curl -fsSL https://raw.githubusercontent.com/TaskMaster329/windows-event-baseline/main/scripts/install.sh | sudo bash
```

### Offline / air-gap (`.deb`)

Для серверов без интернета соберите пакет на машине с Docker и перенесите `.deb`:

```bash
./scripts/build-offline-deb.sh
# опционально со встроенным Docker Engine:
WEBA_BUNDLE_DOCKER=1 WEBA_DOCKER_CODENAME=jammy ./scripts/build-offline-deb.sh

# на изолированном хосте:
sudo dpkg -i dist/weba_*_amd64.deb
```

Подробности: [docs/offline-deb.md](docs/offline-deb.md).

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
| TLS certs | `/opt/weba/deploy/certs/` |
| Compose env | `/opt/weba/deploy/.env` |
| Backend env | `/opt/weba/configs/backend.env` |
| Data / uploads | `/opt/weba/data` |
| Backups | `/opt/weba/backups` |
| Admin bootstrap | `/opt/weba/data/initial_admin_credentials.txt` (удалить после входа) |
| Service | `systemctl start\|stop\|restart\|reload\|status weba` |
| Updates | UI → Администрирование → Обновления |
| Manual update | `sudo /opt/weba/scripts/manual-update.sh` |
| Hard update | `sudo /opt/weba/scripts/hard-update.sh` |

## Обновление

```bash
# последний релиз
sudo /opt/weba/scripts/manual-update.sh

# конкретный тег
sudo /opt/weba/scripts/manual-update.sh v1.5.1

# жёсткий апдейт (грязное дерево / failed apply)
sudo /opt/weba/scripts/hard-update.sh
```

Из UI: **Администрирование → Обновления**. Подробности: [docs/updates.md](docs/updates.md).

## Repository layout

```
backend/          FastAPI + SQLAlchemy + Alembic
frontend/         React + TypeScript + Tailwind
configs/          backend.env.example
deploy/           docker-compose.yml + nginx + .env.example
packaging/        systemd units + offline .deb metadata
scripts/          install.sh, build-offline-deb.sh, apply-update.sh
docs/             architecture, releases, updates, offline-deb
samples/          example CSV exports
```

## Stack

| Layer | Tech |
|-------|------|
| Backend | Python 3.12, FastAPI, SQLAlchemy, Alembic |
| Frontend | React, TypeScript, Vite, Tailwind |
| DB | PostgreSQL 16 |
| Edge | Nginx |
| Deploy | Docker Compose + systemd on a single host |

## Manual Compose

```bash
git clone https://github.com/TaskMaster329/windows-event-baseline.git
cd windows-event-baseline
cp deploy/.env.example deploy/.env
cp configs/backend.env.example configs/backend.env
# задайте POSTGRES_PASSWORD в deploy/.env
cd deploy
docker compose --env-file .env up -d --build
```

UI: `https://localhost:443/` (`curl -k https://localhost/api/health`).

## Возможности

- Drag & Drop CSV, автоопределение кодировки/разделителя/колонки Event ID
- Multi-profile Baseline (DC, Member, File, DNS, DHCP, Exchange, IIS, SQL, Workstation, Generic)
- Статусы PRESENT / MISSING / UNKNOWN / OUT OF BASELINE / NOT APPLICABLE
- Взвешенный Compliance Score; Critical Missing не маскируется процентом
- История версий хоста и diff
- Каталог событий + MITRE ATT&CK (только обоснованные связи)
- ОАЦ №130/№98 overlay, импорт Event ID из SIEM (ClickHouse-KQL)
- Экспорт HTML / PDF / CSV / JSON / XLSX
- Обновления через GitHub Releases + host-side apply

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
