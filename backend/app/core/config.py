from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Optional

class Settings(BaseSettings):
    PROJECT_NAME: str = "CampusBites"
    
    # JWT Auth
    JWT_SECRET: str
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    EMAIL_VERIFY_TOKEN_EXPIRE_HOURS: int = 24
    
    # CSRF & Cookie Security
    CSRF_SECRET: str
    SECURE_COOKIES: bool = True
    SAME_SITE: str = "lax"
    COOKIE_DOMAIN: Optional[str] = None
    FRONTEND_URL: str = "http://localhost:3000"

    # Database
    DATABASE_URL: str
    
    # SMTP Configuration
    SMTP_HOST: str = "smtp.mailtrap.io"
    SMTP_PORT: int = 2525
    SMTP_USER: str = ""
    SMTP_PASS: str = ""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

settings = Settings()
