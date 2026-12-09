"""Central settings. All secrets come from environment variables only."""
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", extra="ignore")

    env: str = "development"
    database_url: str = ""
    admin_database_url: str = ""
    hash_salt: str = ""
    jwt_secret: str = ""
    safe_browsing_api_key: str = ""
    llm_api_key: str = ""
    llm_model: str = "claude-haiku-5-5"
    stt_url: str = ""
    stt_api_key: str = ""
    stt_model: str = "whisper-1"
    cors_origins: str = "http://localhost:8000"
    max_text_chars: int = 5000
    max_audio_bytes: int = 1_000_000
    retention_days: int = 180
    # SMS provider for phone OTP ('mock' prints OTP to server console in dev; TODO-VERIFY: real SMS gateway before release)
    sms_provider: str = "mock"
    # Reputation thresholds (independent reporters). Design choice, TODO-VERIFY.
    reputation_medium_at: int = 3
    reputation_high_at: int = 10

    def validate_for_env(self) -> None:
        """Refuse to start in production with weak/missing secrets."""
        if self.env == "production":
            if len(self.hash_salt) < 32 or len(self.jwt_secret) < 32:
                raise RuntimeError("HASH_SALT and JWT_SECRET must be >= 32 chars in production")

    @property
    def salt(self) -> str:
        return self.hash_salt or "dev-only-salt-not-for-production"

    @property
    def jwt_key(self) -> str:
        return self.jwt_secret or "dev-only-jwt-secret-not-for-production!!"


settings = Settings()
