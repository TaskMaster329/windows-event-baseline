"""GitHub Releases check. Applying an update is a separate explicit action."""

from __future__ import annotations

import httpx

from app.services.update_plan import is_newer, select_latest_stable, url_allowed


class GitHubError(Exception):
    pass


def _client(token: str) -> httpx.Client:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "windows-event-baseline-analyzer",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.Client(timeout=20.0, headers=headers, follow_redirects=False)


def fetch_releases(repo: str, token: str = "") -> list[dict]:
    repo = repo.strip().strip("/")
    if repo.count("/") != 1:
        raise GitHubError("GITHUB_REPO должен иметь вид owner/name.")
    url = f"https://api.github.com/repos/{repo}/releases?per_page=30"
    if not url_allowed(url):
        raise GitHubError("Адрес GitHub API отклонён.")
    with _client(token) as client:
        response = client.get(url)
    if response.status_code == 404:
        raise GitHubError("Репозиторий или релизы не найдены.")
    if response.status_code in (401, 403, 429):
        raise GitHubError(f"GitHub API отклонил запрос ({response.status_code}). Проверьте GITHUB_TOKEN и лимит.")
    if response.status_code >= 300:
        raise GitHubError(f"GitHub API вернул {response.status_code}.")
    data = response.json()
    if not isinstance(data, list):
        raise GitHubError("Неожиданный ответ GitHub Releases.")
    return data


def check_update(repo: str, current_version: str, token: str = "") -> dict:
    if not repo.strip():
        return {
            "configured": False,
            "current_version": current_version,
            "update_available": False,
            "message": "Репозиторий приложения не задан. Укажите GITHUB_REPO=owner/name.",
        }
    releases = fetch_releases(repo, token)
    latest = select_latest_stable(releases)
    if latest is None:
        return {
            "configured": True,
            "current_version": current_version,
            "update_available": False,
            "repository": repo,
            "message": "Стабильные релизы не найдены.",
            "releases_seen": len(releases),
        }
    tag = latest.get("tag_name") or ""
    available = is_newer(tag, current_version)
    assets = []
    for asset in latest.get("assets") or []:
        download = asset.get("browser_download_url") or ""
        if download and not url_allowed(download):
            continue
        assets.append(
            {
                "name": asset.get("name"),
                "size": asset.get("size"),
                "digest": asset.get("digest"),
                "url": download,
            }
        )
    return {
        "configured": True,
        "current_version": current_version,
        "latest_version": tag.lstrip("v") if tag.startswith("v") else tag,
        "latest_tag": tag,
        "published_at": latest.get("published_at"),
        "html_url": latest.get("html_url"),
        "release_notes": latest.get("body") or "",
        "update_available": available,
        "prerelease": bool(latest.get("prerelease")),
        "assets": assets,
        "repository": repo,
        "message": "Доступно обновление." if available else "Установлена последняя стабильная версия.",
    }
