# Обновление и откат

Механизм близок к Browser-Gateway: API только **запрашивает** обновление, применяет его **host-side** скрипт через systemd.

## Как обновить с кнопки

1. В GitHub должен быть **Release** с тегом новее текущего `APP_VERSION` (например `v1.1.1`).
2. Откройте UI → **Настройки**.
3. Нажмите **«Проверить обновления»** — увидите новую версию и Release Notes.
4. Нажмите **«Обновить»** — хост сам сделает backup, checkout тега, rebuild и restart.
5. Дождитесь прогресса / перезагрузки, затем снова откройте Настройки: текущая версия должна совпасть с релизом.

Автоустановка не выполняется.

Лог: `/opt/weba/data/update.log`

---

## Hard update (если обычный апдейт застрял)

Когда checkout ругается на local changes, остался half-finished merge/rebase, или UI пишет failed в `update.progress`:

1. В UI → **Настройки** → **Hard update** (работает даже если «обновление не требуется»).
2. Или на хосте:

```bash
sudo /opt/weba/scripts/hard-update.sh
# или
sudo /opt/weba/scripts/manual-update.sh --hard v1.1.6
```

Hard-режим: `git reset --hard` + `clean` (с исключениями для `data/`, `backups/`, `deploy/.env`), принудительный checkout тега, `docker compose build --no-cache --pull`, restart.

---

## Ручное обновление

Если кнопка недоступна, упал `update.log`, или нужно принудительно поставить конкретный тег.

### Вариант A — скрипт (рекомендуется)

На сервере:

```bash
# последний стабильный релиз
sudo /opt/weba/scripts/manual-update.sh

# конкретная версия
sudo /opt/weba/scripts/manual-update.sh v1.1.1

# жёсткий апдейт
sudo /opt/weba/scripts/hard-update.sh
```

Скрипт:

1. делает `pg_dump` в `/opt/weba/backups/`
2. `git fetch --tags` + `checkout` тега
3. сбрасывает локальные правки tracked-файлов (не трогает `data/`, `backups/`, `deploy/.env`)
4. пишет `APP_VERSION` в `deploy/.env`
5. `docker compose build` + `systemctl restart weba`
6. проверяет `/api/health`

### Вариант B — команды вручную

```bash
cd /opt/weba

# 1) backup
mkdir -p backups
stamp=$(date -u +%Y%m%dT%H%M%SZ)
cd deploy
docker compose --env-file .env exec -T postgres \
  pg_dump -U weba weba > "../backups/manual_pg_${stamp}.sql"
cd ..

# 2) взять нужный релиз
git fetch --tags --force origin
git reset --hard
git checkout v1.1.1

# 3) версия в env
sed -i 's/^APP_VERSION=.*/APP_VERSION=1.1.1/' deploy/.env

# 4) сборка и restart
./scripts/systemd-exec.sh build
systemctl restart weba

# 5) проверка
curl -fkSs https://127.0.0.1:443/api/health
systemctl status weba --no-pager
```

Список релизов: https://github.com/TaskMaster329/windows-event-baseline/releases

### Если checkout ругается на local changes

```bash
cd /opt/weba
git fetch --tags --force origin
git reset --hard
git clean -fd -e data -e backups -e deploy/.env -e deploy/certs -e configs/backend.env
git checkout v1.1.1
chmod a+x /opt/weba/scripts/*.sh
```

`deploy/.env`, `configs/backend.env`, `data/` и `backups/` не удаляются.

### Если update не стартует: Permission denied / нет +x у скриптов

После `git checkout` скрипты иногда оказываются `644`. Unit’ы с v1.1.7 вызывают их через `/bin/bash`, а apply/manual сами делают `chmod a+x scripts/*.sh`.

Сейчас на хосте:

```bash
sudo chmod a+x /opt/weba/scripts/*.sh
# или сразу:
sudo bash /opt/weba/scripts/manual-update.sh v1.1.7
```

---

## Проверка (кнопка)

Settings → «Проверить обновления»:

1. GitHub Releases API
2. Выбор последнего стабильного релиза (не draft / не prerelease)
3. Сравнение SemVer с `APP_VERSION`
4. Показ Release Notes

## Применение (кнопка)

1. API пишет `data/update.requested` и `data/update.progress`
2. systemd unit `weba-update.path` замечает файл
3. `scripts/apply-update.sh`:
   - `pg_dump` → `backups/pg_*.sql`
   - `git fetch --tags` + checkout тега релиза
   - обновляет `APP_VERSION` в `deploy/.env`
   - `docker compose build`
   - `systemctl restart weba`
   - healthcheck `https://127.0.0.1:$WEBA_PORT/api/health` (`curl -k`, self-signed)
4. При ошибке — restore dump и попытка отката

## Управление сервисом

```bash
systemctl status weba
systemctl restart weba
journalctl -u weba -u weba-update -f
tail -f /opt/weba/data/update.log
```

## Ручной откат

```bash
cd /opt/weba/deploy
# восстановить БД
docker compose --env-file .env exec -T postgres \
  psql -U weba -d weba -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
docker compose --env-file .env exec -T postgres \
  psql -U weba -d weba < /opt/weba/backups/pg_YYYYMMDDTHHMMSSZ.sql

# откатить код на предыдущий тег
cd /opt/weba
sudo ./scripts/manual-update.sh v1.1.0
```
