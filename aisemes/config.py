"""Runtime configuration. Every value can be overridden by an AISEMES_* environment
variable (pydantic-settings); nothing secret is hard-coded (NFR-01)."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AISEMES_", env_file=".env", extra="ignore")

    # storage
    data_dir: Path = Path("./var")
    db_url: str = ""  # default: sqlite file under data_dir

    # challenge / freshness (FR-05, FR-08)
    challenge_ttl_s: int = 30
    clock_skew_s: int = 5
    nonce_bytes: int = 32
    telemetry_max_age_s: int = 120

    # consensus (section 12.4)
    validators: int = 4
    commit_policy: str = "on_change"  # "on_change" | "every"
    vote_timeout_s: float = 5.0
    stranded_retry_window_s: float = 55.0  # < validators' 60 s proposal freshness window

    # adaptive scheduling bounds (FR-18): admin-defined
    base_interval_s: float = 300.0
    min_interval_s: float = 15.0
    max_interval_s: float = 900.0
    risk_medium: float = 0.35
    risk_high: float = 0.60
    risk_critical: float = 0.85
    risk_weights: tuple[float, float, float, float] = (0.30, 0.35, 0.20, 0.15)

    # resource bounds (NFR-12, AV-1)
    max_body_bytes: int = 256 * 1024
    rate_per_client: float = 50.0  # tokens / s
    burst_per_client: int = 100
    queue_bound: int = 10_000
    max_artefacts_per_manifest: int = 10_000

    # TLS (NFR-01)
    tls_cert: Path | None = None
    tls_key: Path | None = None
    tls_ca: Path | None = None

    log_level: str = Field(default="INFO")

    @model_validator(mode="after")
    def _check(self) -> "Settings":
        if not (0 < self.min_interval_s <= self.base_interval_s <= self.max_interval_s):
            raise ValueError("require 0 < min_interval <= base_interval <= max_interval")
        if not (0 < self.risk_medium < self.risk_high < self.risk_critical <= 1):
            raise ValueError("risk thresholds must be increasing in (0, 1]")
        if abs(sum(self.risk_weights) - 1.0) > 1e-6 or min(self.risk_weights) < 0:
            raise ValueError("risk weights must be non-negative and sum to 1")
        if self.validators < 1:
            raise ValueError("need at least one validator")
        if self.commit_policy not in ("on_change", "every"):
            raise ValueError("commit_policy must be on_change or every")
        return self

    @property
    def resolved_db_url(self) -> str:
        if self.db_url:
            return self.db_url
        return f"sqlite:///{(self.data_dir / 'aisemes.db').resolve()}"
