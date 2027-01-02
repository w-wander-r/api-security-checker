from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    APP_NAME: str = "API Vulnerability Scanner"
    DATABASE_URL: str = ""
    SQL_ECHO: bool = False
    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:3000"
    SCAN_ALLOWED_HOSTS: str = "localhost:3000,127.0.0.1:3000,localhost:5173"
    SCAN_RPS: float = 5
    SCAN_TIMEOUT: float = 10
    SCAN_MAX_REQUESTS: int = 1000

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

settings = Settings()
