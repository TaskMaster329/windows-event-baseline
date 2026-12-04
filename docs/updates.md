# Обновление и откат

Механизм близок к Browser-Gateway: API только **запрашивает** обновление, применяет его **host-side** скрипт через systemd.

## Проверка

Settings → «Проверить обновления»:

1. GitHub Releases API
2. Выбор последнего стабильного релиза (не draft / не prerelease)
3. Сравнение SemVer с `APP_VERSION`
4. Показ Release Notes

Автоустановка не выполняется.

## Применение

Кнопка «Обновить»:

1. API пишет `data/update.requested` и `data/update.progress`
2. systemd unit `weba-update.path` замечает файл
3. `scripts/apply-update.sh`:
   - `pg_dump` → `backups/pg_*.sql`
   - `git fetch origin main` + checkout
   - `docker compose build`
   - `systemctl restart weba`
   - healthcheck `http://127.0.0.1:$WEBA_PORT/api/health`
4. При ошибке — restore dump и попытка отката

Лог: `/opt/weba/data/update.log`

## Управление сервисом

```bash
systemctl status weba
systemctl restart weba
journalctl -u weba -u weba-update -f
```

## Ручной откат

```bash
cd /opt/weba/deploy
# восстановить БД
docker compose --env-file .env exec -T postgres \
  psql -U weba -d weba -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
docker compose --env-file .env exec -T postgres \
  psql -U weba -d weba < /opt/weba/backups/pg_YYYYMMDDTHHMMSSZ.sql

# при необходимости откатить git
cd /opt/weba
git checkout <previous-commit>
./scripts/systemd-exec.sh build
systemctl restart weba
```
