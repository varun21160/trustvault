from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_SECRET_KEY = "dev-insecure-secret-key-change-in-prod"


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    database_url: str = "postgresql+psycopg://postgres:postgres@localhost:5432/trustvault"
    secret_key: str = DEV_SECRET_KEY
    cookie_secure: bool = True
    session_expire_hours: int = 24
    environment: str = "production"
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-3.8-flash"
    gemini_fallback_model: str = ""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @model_validator(mode="after")
    def _reject_insecure_prod_secret(self) -> "Settings":
        if self.environment == "production" and (not self.secret_key or self.secret_key == DEV_SECRET_KEY):
            raise ValueError("SECRET_KEY must be set to a secure random value in production.")
        return self


settings = Settings()
