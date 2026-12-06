"""Configuration management for red-ai."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Optional

from pydantic import Field
from pydantic_settings import BaseSettings


class ProviderName(str, Enum):
    """Supported LLM providers."""

    ANTHROPIC = "anthropic"
    OPENAI = "openai"


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = {"env_prefix": "RED_AI_", "env_file": ".env", "extra": "ignore"}

    # API keys (no prefix — standard env var names)
    anthropic_api_key: Optional[str] = Field(
        default=None,
        alias="ANTHROPIC_API_KEY",
        description="Anthropic API key for Claude models",
    )
    openai_api_key: Optional[str] = Field(
        default=None,
        alias="OPENAI_API_KEY",
        description="OpenAI API key",
    )

    # Provider configuration
    provider: ProviderName = Field(
        default=ProviderName.ANTHROPIC,
        description="LLM provider to use",
    )
    model: str = Field(
        default="claude-sonnet-4-20250514",
        description="Model identifier",
    )
    max_tokens: int = Field(
        default=4096,
        description="Maximum tokens per completion",
    )

    # Optional tool keys
    shodan_api_key: Optional[str] = Field(
        default=None,
        alias="SHODAN_API_KEY",
        description="Shodan API key for OSINT enrichment",
    )

    # Paths
    wordlist_path: Optional[Path] = Field(
        default=None,
        description="Custom wordlist path for subdomain brute-forcing",
    )


def load_settings() -> Settings:
    """Load settings from environment and .env file."""
    return Settings()  # type: ignore[call-arg]
