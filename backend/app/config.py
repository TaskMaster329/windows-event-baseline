"""Environment-backed settings. Secrets come only from the environment."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://weba:weba@postgres:5432/weba"
    data_dir: str = "data"
    backup_dir: str = "backups"
    app_version: str = "1.1.4"
    github_repo: str = ""
    github_token: str = ""
    updater_url: str = "http://updater:8090"
    updater_token: str = ""
    max_upload_mb: int = 20
    api_image: str = ""
    frontend_image: str = ""
    log_level: str = "INFO"
    auth_mode: str = "none"


@lru_cache
def get_settings() -> Settings:
    return Settings()
