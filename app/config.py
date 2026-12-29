"""Runtime settings, read from environment variables (12-factor)."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="REDTEAM_", extra="ignore")

    database_url: str | None = None          # None: in-memory store (tests, local demo)
    model_provider: str = "offline"          # "offline" (rule judge) or "bedrock" (model-assisted judge)
    bedrock_model_id: str = "anthropic.claude-3-5-haiku-20241022-v1:0"
    aws_region: str = "us-east-1"
    # Lab isolation: the only hosts the lab may talk to, and whether live model calls are allowed.
    allowed_hosts: str = "localhost,127.0.0.1,postgres"
    allow_live_targets: bool = False


@lru_cache
def get_settings() -> Settings:
    return Settings()
