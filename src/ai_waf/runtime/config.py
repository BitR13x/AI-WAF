"""Runtime configuration model and YAML/environment loader for AI-WAF."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from pydantic import BaseModel, field_validator
import yaml

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})

_ENV_FIELD_SPECS: dict[str, tuple[str, str]] = {
    "AI_WAF_BLOCK_REQUESTS": ("block_requests", "bool"),
    "AI_WAF_UPSTREAM_URL": ("upstream_url", "str"),
    "AI_WAF_UPSTREAM_VERIFY_TLS": ("upstream_verify_tls", "bool"),
    "AI_WAF_UPSTREAM_TIMEOUT_S": ("upstream_timeout_s", "float"),
    "AI_WAF_ENABLE_IP_REPUTATION": ("enable_ip_reputation", "bool"),
    "AI_WAF_ENABLE_SIGNATURES": ("enable_signatures", "bool"),
    "AI_WAF_ENABLE_AI": ("enable_ai", "bool"),
    "AI_WAF_ENABLE_RESPONSE_LEAK": ("enable_response_leak", "bool"),
    "AI_WAF_ENABLE_FORWARD_AUTH": ("enable_forward_auth", "bool"),
    "AI_WAF_ENFORCE_WHITELIST": ("enforce_whitelist", "bool"),
    "AI_WAF_REQUIRE_USER_AGENT": ("require_user_agent", "bool"),
    "AI_WAF_TRUST_PROXY_HEADERS": ("trust_proxy_headers", "bool"),
    "AI_WAF_MAX_BODY_BYTES": ("max_body_bytes", "int"),
    "AI_WAF_MAX_RESPONSE_BYTES": ("max_response_bytes", "int"),
    "AI_WAF_MODEL_DIR": ("model_dir", "opt_str"),
    "AI_WAF_RULES_DIR": ("rules_dir", "str"),
    "AI_WAF_BLOCK_TEMPLATE_PATH": ("block_template_path", "str"),
    "AI_WAF_ADMIN_TOKEN": ("admin_token", "opt_str"),
    "AI_WAF_AI_CACHE_SIZE": ("ai_cache_size", "int"),
    "AI_WAF_LISTEN_HOST": ("listen_host", "str"),
    "AI_WAF_LISTEN_PORT": ("listen_port", "int"),
    "AI_WAF_TLS_CERTFILE": ("tls_certfile", "opt_str"),
    "AI_WAF_TLS_KEYFILE": ("tls_keyfile", "opt_str"),
    "AI_WAF_LOG_LEVEL": ("log_level", "str"),
    "AI_WAF_LOG_FORMAT": ("log_format", "str"),
    "AI_WAF_LOG_FILE": ("log_file", "opt_str"),
    "AI_WAF_LOG_MAX_BYTES": ("log_max_bytes", "int"),
    "AI_WAF_LOG_BACKUP_COUNT": ("log_backup_count", "int"),
}


def _parse_bool(raw: str, env_name: str) -> bool:
    normalized = raw.strip().lower()
    if normalized in _TRUTHY:
        return True
    if normalized in _FALSY:
        return False
    raise ValueError(f"Invalid boolean value for {env_name}: {raw!r}")


class WAFConfig(BaseModel):
    """Runtime settings controlling inspection stages, proxy upstream, and blocking mode."""

    block_requests: bool = True
    upstream_url: str = "http://127.0.0.1:8000"
    upstream_verify_tls: bool = True
    upstream_timeout_s: float = 15.0
    enable_ip_reputation: bool = True
    enable_signatures: bool = True
    enable_ai: bool = False
    enable_response_leak: bool = True
    enable_forward_auth: bool = True
    enforce_whitelist: bool = False
    require_user_agent: bool = True
    trust_proxy_headers: bool = False
    max_body_bytes: int = 10 * 1024 * 1024
    max_response_bytes: int = 50 * 1024 * 1024
    model_dir: Path | None = None
    rules_dir: Path = Path("rules")
    block_template_path: Path = Path("page/error.html")
    admin_token: str | None = None
    ai_cache_size: int = 2048
    listen_host: str = "0.0.0.0"
    listen_port: int = 9999
    tls_certfile: Path | None = None
    tls_keyfile: Path | None = None
    log_level: str = "INFO"
    log_format: str = "text"
    log_file: Path | None = None
    log_max_bytes: int = 10 * 1024 * 1024
    log_backup_count: int = 5

    @field_validator("model_dir", "tls_certfile", "tls_keyfile", mode="before")
    @classmethod
    def _empty_path_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("admin_token", mode="before")
    @classmethod
    def _empty_token_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("max_body_bytes", "max_response_bytes")
    @classmethod
    def _non_negative_limit(cls, value: int) -> int:
        if value < 0:
            raise ValueError(f"Byte limit must be non-negative, got {value}")
        return value


def load_config(path: Path | None = None) -> WAFConfig:
    """Load WAFConfig from YAML (optional) and apply AI_WAF_* environment overrides."""
    resolved_path: Path | None = path
    if resolved_path is None:
        env_cfg = os.environ.get("AI_WAF_CONFIG")
        if env_cfg:
            resolved_path = Path(env_cfg)
        elif Path("config/waf.yaml").is_file():
            resolved_path = Path("config/waf.yaml")

    raw_data: dict[str, Any] = {}
    if resolved_path is not None:
        if not resolved_path.is_file():
            raise FileNotFoundError(f"WAF config file not found: {resolved_path}")
        loaded = yaml.safe_load(resolved_path.read_text(encoding="utf-8"))
        if loaded is None:
            raw_data = {}
        elif isinstance(loaded, dict):
            raw_data = dict(loaded)
        else:
            raise ValueError(f"Expected YAML mapping in {resolved_path}, got {type(loaded).__name__}")

    for env_name, (field_name, kind) in _ENV_FIELD_SPECS.items():
        env_val = os.environ.get(env_name)
        if env_val is None:
            continue
        if kind == "bool":
            raw_data[field_name] = _parse_bool(env_val, env_name)
        elif kind == "int":
            raw_data[field_name] = int(env_val)
        elif kind == "float":
            raw_data[field_name] = float(env_val)
        elif kind == "opt_str":
            raw_data[field_name] = env_val.strip() or None
        else:
            raw_data[field_name] = env_val

    return WAFConfig(**raw_data)
