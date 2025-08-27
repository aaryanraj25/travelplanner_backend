from pydantic_settings import BaseSettings
from typing import Optional

class Settings(BaseSettings):
    mongodb_url: str
    database_name: str = "travelplanner"
    secret_key: str
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    email_host: str
    email_port: int = 587
    email_username: str
    email_password: str
    
    class Config:
        env_file = ".env"

settings = Settings()
