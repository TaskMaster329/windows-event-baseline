# Публикация GitHub Releases

1. Соберите и опубликуйте образы с фиксированным тегом SemVer, например `1.1.0`:

```bash
docker build -t ghcr.io/<org>/weba-api:1.1.0 ./backend
docker build -t ghcr.io/<org>/weba-frontend:1.1.0 ./frontend
docker push ghcr.io/<org>/weba-api:1.1.0
docker push ghcr.io/<org>/weba-frontend:1.1.0
```

2. Получите digest:

```bash
docker buildx imagetools inspect ghcr.io/<org>/weba-api:1.1.0 --format '{{json .Manifest.Digest}}'
docker buildx imagetools inspect ghcr.io/<org>/weba-frontend:1.1.0 --format '{{json .Manifest.Digest}}'
```

3. Создайте файлы артефактов релиза:

- `api.digest` — одна строка `sha256:...`
- `frontend.digest` — одна строка `sha256:...`
- `SHA256SUMS` — классический формат:

```
<sha256 of api.digest>  api.digest
<sha256 of frontend.digest>  frontend.digest
```

4. Создайте GitHub Release `v1.1.0` и приложите эти три файла.

5. В `.env` развёртывания укажите:

```
GITHUB_REPO=<org>/windows-event-baseline
API_IMAGE=ghcr.io/<org>/weba-api
FRONTEND_IMAGE=ghcr.io/<org>/weba-frontend
APP_VERSION=1.0.0
```

Обновление из UI сравнивает SemVer текущего `APP_VERSION` с latest stable release.
