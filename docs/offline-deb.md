# Offline / air-gapped `.deb` install

Для серверов **без доступа в интернет**. Пакет содержит:

- дерево `/opt/weba` (код, compose, systemd units, скрипты)
- архив Docker-образов: `weba-api`, `weba-frontend`, `postgres:16-alpine`, `nginx:1.27-alpine`
- маркер `offline/.airgap` → `systemd-exec` никогда не делает `pull`/`build`
- опционально: `.deb` Docker Engine (`WEBA_BUNDLE_DOCKER=1`)

Сборка пакета делается на машине **с** Docker и сетью; на целевой хост уносится один файл `.deb`.

## Сборка

На Linux (amd64) с Docker Compose v2:

```bash
git clone https://github.com/TaskMaster329/windows-event-baseline.git
cd windows-event-baseline
git checkout v1.7.11   # или нужный тег

# Только образы WEBA (+ postgres/nginx). Docker на целевом хосте уже есть.
./scripts/build-offline-deb.sh

# Или вместе с Docker Engine .debs (Ubuntu 22.04 jammy):
WEBA_BUNDLE_DOCKER=1 WEBA_DOCKER_CODENAME=jammy ./scripts/build-offline-deb.sh

# Ubuntu 24.04:
WEBA_BUNDLE_DOCKER=1 WEBA_DOCKER_CODENAME=noble ./scripts/build-offline-deb.sh

# Debian 12:
WEBA_BUNDLE_DOCKER=1 WEBA_DOCKER_DISTRO=debian WEBA_DOCKER_CODENAME=bookworm \
  ./scripts/build-offline-deb.sh
```

Артефакт: `dist/weba_<version>_amd64.deb` (обычно сотни МБ — это нормально).

## Установка на изолированном хосте

```bash
# скопировать .deb любым офлайн-каналом (USB, scp из DMZ, …)
sudo dpkg -i weba_1.7.11_amd64.deb
```

`postinst`:

1. при необходимости ставит Docker из `offline/docker-debs`
2. `docker load` образов
3. пишет `deploy/.env` + self-signed TLS
4. `systemctl enable --now weba`
5. печатает первичный admin email/password

UI: `https://<ip>:443/` (self-signed).

Файл пароля: `/opt/weba/data/initial_admin_credentials.txt` — удалите после входа.

## Требования к целевому хосту

| Компонент | Нужно |
|-----------|--------|
| ОС | Ubuntu 22.04/24.04 или Debian 12 (amd64) |
| Docker | Уже установлен **или** пакет собран с `WEBA_BUNDLE_DOCKER=1` |
| Порты | 443 (HTTPS), 80 (redirect) |
| Диск | ≥ 5–10 ГБ свободно |

## Обновление в air-gap

Обычные GitHub Updates **не работают** (в offline `.env` `GITHUB_REPO` пустой).

Новая версия:

```bash
sudo dpkg -i weba_<new>_amd64.deb
# data/ и volume postgres сохраняются; образы перезагружаются из пакета
```

## Проверка

```bash
systemctl status weba
docker images | grep -E 'weba-|postgres|nginx'
curl -fk https://127.0.0.1/api/health
cat /opt/weba/offline/MANIFEST.txt
```

## Удаление

```bash
sudo dpkg -r weba          # оставляет /opt/weba/data и volume
sudo WEBA_PURGE_DATA=1 dpkg -P weba   # полное уничтожение данных
```
