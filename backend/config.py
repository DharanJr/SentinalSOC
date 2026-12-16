from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "SentinelSOC"
    API_V1_STR: str = "/api/v1"
    SECRET_KEY: str = Field(
        min_length=32,
        validation_alias=AliasChoices("SECRET_KEY", "JWT_SECRET_KEY"),
    )
    ALGORITHM: str = Field(
        default="HS256",
        validation_alias=AliasChoices("ALGORITHM", "JWT_ALGORITHM"),
    )
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    CORS_ORIGINS: list[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]
    SUPABASE_URL: str = "https://your-project.supabase.co"
    SUPABASE_KEY: str = "your-supabase-key"
    ANTHROPIC_API_KEY: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @field_validator("CORS_ORIGINS")
    @classmethod
    def validate_cors_origins(cls, origins: list[str]) -> list[str]:
        if not origins or any("*" in origin for origin in origins):
            raise ValueError("CORS_ORIGINS must contain explicit trusted origins")
        return [origin.rstrip("/") for origin in origins]

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, secret: str) -> str:
        if secret.strip().lower() in {"default_secret_key", "change_me", "changeme"}:
            raise ValueError("SECRET_KEY must be set to a private random value")
        return secret


settings = Settings()
