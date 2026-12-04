"""Environment-backed settings. Secrets come only from the environment."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://weba:weba@postgres:5432/weba"
    data_dir: str = "data"
    backup_dir: str = "backups"
    app_version: str = "1.2.2"
    github_repo: str = ""
    github_token: str = ""
    updater_url: str = "http://updater:8090"
    updater_token: str = ""
    max_upload_mb: int = 20
    api_image: str = ""
    frontend_image: str = ""
    log_level: str = "INFO"
    # local = JWT login + org isolation; none = open API (tests/legacy)
    auth_mode: str = "local"
    jwt_secret: str = "change-me-weba-jwt-secret"
    jwt_expire_hours: int = 12
    bootstrap_admin_email: str = "admin@weba.local"
    # Empty / weak value → random password written to data/initial_admin_credentials.txt
    bootstrap_admin_password: str = ""
    bootstrap_org_name: str = "Default Organization"
    bootstrap_org_slug: str = "default"


@lru_cache
def get_settings() -> Settings:
    return Settings()
