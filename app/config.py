from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    log_file_path: str = "sample_logs/auth.log"
    discord_webhook_url: str = ""
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    debug: bool = False
    database_url: str = "sqlite:///./cybersentinel.db"
    ssh_fail_threshold: int = 5
    event_spike_window_seconds: int = 60
    event_spike_threshold: int = 20

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache()
def get_settings() -> Settings:
    return Settings()
