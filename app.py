"""
EONIX backend v2.0 (hardened rewrite)

Run:
    python app.py                      # dev / simple prod (waitress if installed)
    gunicorn -w 1 --threads 16 app:app # single worker only (state is in memory)

Required in production (set as environment variables):
    SECRET_KEY, JWT_SECRET            long random strings (else sessions die on restart)
    FRONTEND_URL                      e.g. https://your-app.onrender.com
    GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET
    at least one of DEEPSEEK_API_KEY, GROQ_API_KEY, GEMINI_API_KEY, OPENROUTER_API_KEY

Useful optional settings:
    ADMIN_EMAILS=you@gmail.com,other@x.com   (no default admins any more)
    DATA_FILE=/var/data/eonix.json           (persist chats across restarts)
    CORS_EXTRA_ORIGINS=https://a.com,https://b.com
    CORS_ALLOW_LOCALHOST=true                (allow local frontends in production)
    ALLOW_QUERY_TOKEN=true                   (legacy ?token= auth on API calls)
    STRIP_HTML_TAGS=true                     (legacy behaviour: strip <tags> from text)
"""
from __future__ import annotations

import atexit
import base64
import binascii
import hmac
import json
import logging
import math
import os
import re
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlencode

import jwt
import requests
from flask import Flask, g, jsonify, redirect, request, send_from_directory, session
from flask_cors import CORS
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("eonix")
logging.getLogger("werkzeug").setLevel(logging.WARNING)
logging.getLogger("urllib3").setLevel(logging.WARNING)


# ---------------------------------------------------------------------------
# Environment helpers (bad values fall back to defaults instead of crashing)
# ---------------------------------------------------------------------------
def _env_str(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    return value.strip() if value and value.strip() else default


def _env_int(name: str, default: int, minimum: Optional[int] = None, maximum: Optional[int] = None) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        logger.warning("Invalid integer for %s=%r, using default %s", name, raw, default)
        return default
    if minimum is not None:
        value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
class Config:
    APP_NAME = "EONIX"
    VERSION = "2.0"
    ENVIRONMENT = _env_str("FLASK_ENV", "production").lower()
    IS_PRODUCTION = ENVIRONMENT == "production"
    PORT = _env_int("PORT", 5000, 1, 65535)
    THREADS = _env_int("WAITRESS_THREADS", 16, 1, 128)
    PROXY_HOPS = _env_int("PROXY_HOPS", 1, 0, 5)

    FRONTEND_URL = _env_str("FRONTEND_URL", "https://eonix-7nmk.onrender.com").rstrip("/")
    GOOGLE_REDIRECT_URI = _env_str("GOOGLE_REDIRECT_URI", f"{FRONTEND_URL}/login/callback")

    _SECRET_KEY_ENV = _env_str("SECRET_KEY")
    _JWT_SECRET_ENV = _env_str("JWT_SECRET")
    SECRET_KEY = _SECRET_KEY_ENV or secrets.token_urlsafe(48)
    JWT_SECRET = _JWT_SECRET_ENV or secrets.token_urlsafe(48)
    EPHEMERAL_SECRETS = not (_SECRET_KEY_ENV and _JWT_SECRET_ENV)
    JWT_ALGORITHM = "HS256"
    JWT_EXPIRY_HOURS = _env_int("JWT_EXPIRY_HOURS", 168, 1, 24 * 90)
    MAX_ACTIVE_TOKENS = _env_int("MAX_ACTIVE_TOKENS", 5, 1, 50)
    ALLOW_QUERY_TOKEN = _env_bool("ALLOW_QUERY_TOKEN", False)

    SESSION_COOKIE_SECURE = ENVIRONMENT != "development"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    # Size and storage limits
    MAX_CONTENT_LENGTH = _env_int("MAX_CONTENT_LENGTH", 14 * 1024 * 1024, 1024)
    MAX_MESSAGE_LENGTH = _env_int("MAX_MESSAGE_LENGTH", 8000, 1)
    MAX_STORED_MESSAGE_LENGTH = _env_int("MAX_STORED_MESSAGE_LENGTH", 60000, 1000)
    MAX_SESSION_TITLE = _env_int("MAX_SESSION_TITLE", 120, 10)
    MAX_HISTORY_MESSAGES = _env_int("MAX_HISTORY_MESSAGES", 18, 0, 200)
    MAX_HISTORY_CHARS = _env_int("MAX_HISTORY_CHARS", 24000, 1000)
    MAX_IMAGE_BYTES = _env_int("MAX_IMAGE_BYTES", 10 * 1024 * 1024, 1024)
    MAX_SESSIONS_PER_USER = _env_int("MAX_SESSIONS_PER_USER", 200, 1)
    MAX_MESSAGES_PER_SESSION = _env_int("MAX_MESSAGES_PER_SESSION", 1000, 2)
    STRIP_HTML_TAGS = _env_bool("STRIP_HTML_TAGS", False)

    # Timeouts
    CONNECT_TIMEOUT = _env_int("AI_CONNECT_TIMEOUT", 8, 1)
    REQUEST_TIMEOUT = _env_int("AI_REQUEST_TIMEOUT", 45, 5)
    IMAGE_REQUEST_TIMEOUT = _env_int("AI_IMAGE_REQUEST_TIMEOUT", 75, 5)
    GENERATE_DEADLINE = _env_int("AI_GENERATE_DEADLINE", 120, 10)
    MODEL_PROBE_TIMEOUT = _env_int("MODEL_PROBE_TIMEOUT", 12, 3)

    # Circuit breaker for failing models
    BREAKER_THRESHOLD = _env_int("BREAKER_THRESHOLD", 3, 1)
    BREAKER_COOLDOWN = _env_int("BREAKER_COOLDOWN", 120, 5)

    # Rate limits (per window seconds)
    RATE_LIMIT_MESSAGES = _env_int("RATE_LIMIT_MESSAGES", 24, 1)
    RATE_LIMIT_SESSIONS = _env_int("RATE_LIMIT_SESSIONS", 80, 1)
    RATE_LIMIT_MEDIA = _env_int("RATE_LIMIT_MEDIA", 10, 1)
    RATE_LIMIT_AUTH = _env_int("RATE_LIMIT_AUTH", 20, 1)
    RATE_LIMIT_WINDOW = _env_int("RATE_LIMIT_WINDOW", 60, 1)
    RATE_LIMIT_CLEANUP_INTERVAL = _env_int("RATE_LIMIT_CLEANUP_INTERVAL", 300, 10)
    RATE_LIMIT_MAX_KEYS = _env_int("RATE_LIMIT_MAX_KEYS", 50000, 100)

    ALLOW_DEV_LOGIN = _env_bool("ALLOW_DEV_LOGIN", False)
    ENABLE_MODEL_BOOT_PROBE = _env_bool("ENABLE_MODEL_BOOT_PROBE", False)

    # Optional persistence (JSON snapshot, single process only)
    DATA_FILE = _env_str("DATA_FILE") or None
    PERSIST_INTERVAL = _env_int("PERSIST_INTERVAL", 15, 2)

    ADMIN_EMAILS = frozenset(
        email.strip().lower() for email in _env_str("ADMIN_EMAILS").split(",") if email.strip()
    )

    # Provider API keys
    DEEPSEEK_KEY = _env_str("DEEPSEEK_API_KEY") or _env_str("DEEPSEEK_KEY") or None
    GROQ_KEY = _env_str("GROQ_API_KEY") or _env_str("GROQ_KEY") or None
    GEMINI_KEY = _env_str("GEMINI_API_KEY") or _env_str("GEMINI_KEY") or None
    OPENROUTER_KEY = _env_str("OPENROUTER_API_KEY") or _env_str("OPENROUTER_KEY") or None

    # Google OAuth
    GOOGLE_CLIENT_ID = _env_str("GOOGLE_CLIENT_ID") or None
    GOOGLE_CLIENT_SECRET = _env_str("GOOGLE_CLIENT_SECRET") or None

    # Provider base URLs
    DEEPSEEK_BASE = _env_str("DEEPSEEK_BASE_URL", "https://api.deepseek.com").rstrip("/")
    GROQ_BASE = _env_str("GROQ_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/")
    OPENROUTER_BASE = _env_str("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1").rstrip("/")
    GEMINI_BASE = _env_str(
        "GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta"
    ).rstrip("/")

    @classmethod
    def cors_origins(cls) -> List[str]:
        origins = [cls.FRONTEND_URL]
        origins += [o.strip().rstrip("/") for o in _env_str("CORS_EXTRA_ORIGINS").split(",") if o.strip()]
        if not cls.IS_PRODUCTION or _env_bool("CORS_ALLOW_LOCALHOST", False):
            origins += [
                "http://127.0.0.1:8123",
                "http://localhost:8123",
                "http://127.0.0.1:5000",
                "http://localhost:5000",
            ]
        return list(dict.fromkeys(origins))

    @classmethod
    def provider_flags(cls) -> Dict[str, bool]:
        return {
            "deepseek": bool(cls.DEEPSEEK_KEY),
            "groq": bool(cls.GROQ_KEY),
            "gemini": bool(cls.GEMINI_KEY),
            "openrouter": bool(cls.OPENROUTER_KEY),
            "google_oauth": bool(cls.GOOGLE_CLIENT_ID and cls.GOOGLE_CLIENT_SECRET),
        }

    @classmethod
    def secret_values(cls) -> List[str]:
        values = [
            cls.DEEPSEEK_KEY,
            cls.GROQ_KEY,
            cls.GEMINI_KEY,
            cls.OPENROUTER_KEY,
            cls.GOOGLE_CLIENT_SECRET,
            cls.SECRET_KEY,
            cls.JWT_SECRET,
        ]
        return [v for v in values if v and len(v) >= 8]

    @classmethod
    def validate(cls) -> None:
        if cls.IS_PRODUCTION:
            if cls.EPHEMERAL_SECRETS:
                logger.warning(
                    "SECRET_KEY and/or JWT_SECRET are not set: random keys are used, so every "
                    "restart logs everybody out. Set both in your environment."
                )
            if not cls.FRONTEND_URL.startswith("https://"):
                logger.warning("FRONTEND_URL is not https; OAuth cookies/tokens are less safe.")
            if cls.ALLOW_DEV_LOGIN:
                logger.warning("ALLOW_DEV_LOGIN is ignored in production.")
        if not cls.ADMIN_EMAILS:
            logger.info("ADMIN_EMAILS is empty: nobody has admin access (set it to enable diagnostics).")
        if not any(cls.provider_flags()[k] for k in ("deepseek", "groq", "gemini", "openrouter")):
            logger.warning("No AI provider key is configured; every request will get the offline reply.")
        if not cls.provider_flags()["google_oauth"] and not cls.ALLOW_DEV_LOGIN:
            logger.warning("Google OAuth is not configured; nobody can sign in.")

    @classmethod
    def display(cls) -> None:
        logger.info("%s v%s starting", cls.APP_NAME, cls.VERSION)
        logger.info("Environment=%s Port=%s Frontend=%s", cls.ENVIRONMENT, cls.PORT, cls.FRONTEND_URL)
        logger.info(
            "Providers=%s",
            ", ".join(f"{n}:{'on' if on else 'off'}" for n, on in cls.provider_flags().items()),
        )


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------
def unix_now() -> float:
    return time.time()


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def iso_from_ts(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def as_str(value: Any, default: str = "") -> str:
    return value if isinstance(value, str) else default


def safe_json(response: requests.Response) -> Dict[str, Any]:
    try:
        data = response.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def json_body() -> Dict[str, Any]:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


_SECRET_PARAM_RE = re.compile(r"(?i)\b(key|api_key|apikey|token|access_token|client_secret)=([^&\s'\"]+)")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]+")


def redact(text: Any, limit: int = 300) -> str:
    """Strip API keys / tokens out of any text before it is logged or stored."""
    out = str(text)
    for secret in Config.secret_values():
        out = out.replace(secret, "***")
    out = _SECRET_PARAM_RE.sub(lambda m: f"{m.group(1)}=***", out)
    out = _BEARER_RE.sub("Bearer ***", out)
    return out[:limit]


def client_ip() -> str:
    # ProxyFix already resolved X-Forwarded-For using the configured hop count,
    # so remote_addr cannot be spoofed by a client-supplied header.
    return request.remote_addr or "0.0.0.0"


def error_response(message: str, status: int) -> Tuple[Any, int]:
    return jsonify({"success": False, "error": message}), status


# ---------------------------------------------------------------------------
# Security helpers
# ---------------------------------------------------------------------------
class Security:
    CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
    HTML_RE = re.compile(r"<[^>]*>")
    BAD_PROTOCOLS = re.compile(r"(?i)\b(javascript|data:text/html)\s*:")

    @staticmethod
    def clean_text(text: Any, max_len: int) -> str:
        """Remove control characters and cap length. Does NOT mangle code or '<'/'>'.
        Escaping for HTML is the job of the frontend renderer."""
        if not isinstance(text, str) or not text:
            return ""
        clean = Security.CONTROL_RE.sub("", text)
        if Config.STRIP_HTML_TAGS:
            clean = Security.HTML_RE.sub("", clean)
        return clean.strip()[:max_len]

    @staticmethod
    def title(text: Any) -> str:
        clean = Security.clean_text(text, Config.MAX_SESSION_TITLE)
        clean = Security.HTML_RE.sub("", clean)
        clean = Security.BAD_PROTOCOLS.sub("", clean)
        clean = re.sub(r"\s+", " ", clean).strip()
        return (clean[:56] + "...") if len(clean) > 56 else (clean or "New Conversation")

    @staticmethod
    def token(length: int = 32) -> str:
        return secrets.token_urlsafe(length)

    @staticmethod
    def is_low_signal(text: str) -> bool:
        clean = text.strip()
        if len(clean) < 2:
            return True
        words = clean.lower().split()
        return len(words) > 8 and len(set(words)) <= 2


IMAGE_MAGIC: Tuple[Tuple[bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
)


def sniff_image_mime(raw: bytes) -> Optional[str]:
    for magic, mime in IMAGE_MAGIC:
        if raw.startswith(magic):
            return mime
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    return None


def parse_image_payload(value: Any) -> Tuple[str, str]:
    """Validate a base64 / data-URL image. The MIME type is detected from the bytes,
    never trusted from the client."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("No image provided")

    clean = value.strip()
    if clean.startswith("data:"):
        header, sep, encoded = clean.partition(",")
        if not sep or ";base64" not in header.lower():
            raise ValueError("Image must be base64 encoded")
        clean = encoded
    clean = re.sub(r"\s+", "", clean)

    if len(clean) > (Config.MAX_IMAGE_BYTES * 4) // 3 + 8:
        raise ValueError("Image is too large")
    try:
        raw = base64.b64decode(clean, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Invalid image encoding") from None
    if not raw:
        raise ValueError("No image provided")
    if len(raw) > Config.MAX_IMAGE_BYTES:
        raise ValueError("Image is too large")

    mime = sniff_image_mime(raw)
    if not mime:
        raise ValueError("Unsupported image type (use PNG, JPEG, WEBP or GIF)")
    return base64.b64encode(raw).decode("ascii"), mime


# ---------------------------------------------------------------------------
# DTOs
# ---------------------------------------------------------------------------
@dataclass
class UserDTO:
    id: str
    google_id: Optional[str]
    email: str
    display_name: str
    avatar_url: str = ""
    is_admin: bool = False
    created_at: float = 0.0
    last_login: float = 0.0
    total_logins: int = 1
    tokens: Dict[str, float] = field(default_factory=dict)  # active jti -> expiry (never persisted)


@dataclass
class SessionDTO:
    id: str
    user_id: str
    title: str = "New Conversation"
    created_at: float = 0.0
    updated_at: float = 0.0


@dataclass
class MessageDTO:
    id: str
    session_id: str
    role: str
    content: str
    mode: str = "EONIX-prime"
    created_at: float = 0.0
    attachments: List[Dict[str, Any]] = field(default_factory=list)
    error: bool = False  # True for degraded/offline replies (kept out of model history)


@dataclass(frozen=True)
class ModelCandidate:
    provider: str
    model: str
    public_mode: str
    max_tokens: int = 4096
    temperature: float = 0.7
    thinking: Optional[str] = None
    supports_text: bool = True
    supports_vision: bool = False
    supports_image_generation: bool = False


@dataclass(frozen=True)
class ModeSpec:
    id: str
    label: str
    description: str
    chain: Tuple[ModelCandidate, ...]


@dataclass
class GenerationResult:
    text: str
    mode: str
    elapsed: float
    degraded: bool = False


def c(
    provider: str,
    model: str,
    public_mode: str,
    max_tokens: int = 4096,
    temperature: float = 0.7,
    thinking: Optional[str] = None,
    supports_text: bool = True,
    supports_vision: bool = False,
    supports_image_generation: bool = False,
) -> ModelCandidate:
    return ModelCandidate(
        provider=provider,
        model=model,
        public_mode=public_mode,
        max_tokens=max_tokens,
        temperature=temperature,
        thinking=thinking,
        supports_text=supports_text,
        supports_vision=supports_vision,
        supports_image_generation=supports_image_generation,
    )


# ---------------------------------------------------------------------------
# Mode routing (first usable candidate wins, the rest are fallbacks)
# ---------------------------------------------------------------------------
FORGE_MODE = "EONIX-forge"

MODE_SPECS: Dict[str, ModeSpec] = {
    # ---------------------------------------------------------
    # EONIX PRIME: General-purpose flagship assistant
    # ---------------------------------------------------------
    "EONIX-prime": ModeSpec(
        id="EONIX-prime",
        label="EONIX Prime",
        description="Free-first flagship AI assistant.",
        chain=(
            c(
                "gemini",
                "gemini-3.8-flash",
                "EONIX-prime",
                8192,
                0.65,
            ),
            c(
                "openrouter",
                "openrouter/free",
                "EONIX-prime",
                2048,
                0.65,
            ),
            c(
                "gemini",
                "gemini-3.1-flash-lite",
                "EONIX-prime",
                4096,
                0.65,
            ),
        ),
    ),

    # ---------------------------------------------------------
    # EONIX SWIFT: Faster responses
    # ---------------------------------------------------------
    "EONIX-swift": ModeSpec(
        id="EONIX-swift",
        label="EONIX Swift",
        description="Fast, lightweight AI responses.",
        chain=(
            c(
                "gemini",
                "gemini-3.1-flash-lite",
                "EONIX-swift",
                4096,
                0.55,
            ),
            c(
                "gemini",
                "gemini-3.8-flash",
                "EONIX-swift",
                4096,
                0.55,
            ),
            c(
                "openrouter",
                "openrouter/free",
                "EONIX-swift",
                2048,
                0.55,
            ),
        ),
    ),

    # ---------------------------------------------------------
    # EONIX DEEPCORE: Reasoning, coding and analysis
    # ---------------------------------------------------------
    "EONIX-deepcore": ModeSpec(
        id="EONIX-deepcore",
        label="EONIX DeepCore",
        description="Advanced reasoning, coding and analysis.",
        chain=(
            c(
                "gemini",
                "gemini-3.8-flash",
                "EONIX-deepcore",
                8192,
                0.4,
            ),
            c(
                "openrouter",
                "openrouter/free",
                "EONIX-deepcore",
                2048,
                0.4,
            ),
            c(
                "gemini",
                "gemini-3.1-flash-lite",
                "EONIX-deepcore",
                4096,
                0.4,
            ),
        ),
    ),

    # ---------------------------------------------------------
    # EONIX ORACLE: Multi-provider fallback routing
    # ---------------------------------------------------------
    "EONIX-oracle": ModeSpec(
        id="EONIX-oracle",
        label="EONIX Oracle",
        description="Multi-provider free-model routing.",
        chain=(
            c(
                "openrouter",
                "openrouter/free",
                "EONIX-oracle",
                2048,
                0.6,
            ),
            c(
                "gemini",
                "gemini-3.8-flash",
                "EONIX-oracle",
                8192,
                0.6,
            ),
            c(
                "gemini",
                "gemini-3.1-flash-lite",
                "EONIX-oracle",
                4096,
                0.6,
            ),
        ),
    ),

    # ---------------------------------------------------------
    # EONIX VISION: Image understanding
    # ---------------------------------------------------------
    "EONIX-vision": ModeSpec(
        id="EONIX-vision",
        label="EONIX Vision",
        description="Multimodal image understanding.",
        chain=(
            c(
                "gemini",
                "gemini-3.8-flash",
                "EONIX-vision",
                8192,
                0.4,
                supports_vision=True,
            ),
            c(
                "openrouter",
                "openrouter/free",
                "EONIX-vision",
                2048,
                0.4,
                supports_vision=True,
            ),
            c(
                "gemini",
                "gemini-3.1-flash-lite",
                "EONIX-vision",
                4096,
                0.4,
                supports_vision=True,
            ),
        ),
    ),

    # ---------------------------------------------------------
    # EONIX FORGE: Image generation
    # ---------------------------------------------------------
    # Disabled for now.
    # The existing Forge implementation calls Google's Imagen
    # predict endpoint. Do not put chat models here.
    "FORGE_MODE": ModeSpec(
        id=FORGE_MODE,
        label="EONIX Forge",
        description="Image generation currently unavailable.",
        chain=(),
    ),
}
MODE_ALIASES = {
    "prime": "EONIX-prime",
    "swift": "EONIX-swift",
    "deepcore": "EONIX-deepcore",
    "oracle": "EONIX-oracle",
    "vision": "EONIX-vision",
    "forge": FORGE_MODE,
    "image-gen": FORGE_MODE,
    "deepseek": "EONIX-deepcore",
    "groq": "EONIX-swift",
    "gemini": "EONIX-prime",
    "openrouter": "EONIX-oracle",
}
_MODE_LOOKUP = {key.lower(): key for key in MODE_SPECS}


def normalize_mode(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        return "EONIX-prime"
    clean = value.strip().lower()
    if clean in _MODE_LOOKUP:
        return _MODE_LOOKUP[clean]
    return MODE_ALIASES.get(clean, "EONIX-prime")


# ---------------------------------------------------------------------------
# Model diagnostics + circuit breaker
# ---------------------------------------------------------------------------
class ModelDiagnostics:
    DEPRECATED_MODELS = {
        ("openrouter", "google/gemini-2.5-pro-exp-03-25"): "Deprecated by Google in favor of newer Gemini 2.5 Pro variants.",
        ("groq", "mixtral-8x7b-32768"): "Deprecated by Groq in March 2025.",
        ("openrouter", "google/gemini-2.0-flash-001"): "Going away; prefer Gemini 2.5 Flash or Flash-Lite.",
    }

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._last_errors: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._boot_probe: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._failures: Dict[Tuple[str, str], int] = defaultdict(int)
        self._cooldown_until: Dict[Tuple[str, str], float] = {}

    @staticmethod
    def provider_configured(provider: str) -> bool:
        if provider == "deepseek":
            return bool(Config.DEEPSEEK_KEY)
        if provider == "groq":
            return bool(Config.GROQ_KEY)
        if provider in {"gemini", "gemini-image"}:
            return bool(Config.GEMINI_KEY)
        if provider == "openrouter":
            return bool(Config.OPENROUTER_KEY)
        return False

    def deprecated_reason(self, provider: str, model: str) -> Optional[str]:
        return self.DEPRECATED_MODELS.get((provider, model))

    def in_cooldown(self, provider: str, model: str) -> bool:
        with self._lock:
            return self._cooldown_until.get((provider, model), 0.0) > unix_now()

    def record_failure(self, provider: str, model: str, error: Any) -> None:
        key = (provider, model)
        with self._lock:
            self._last_errors[key] = {"error": redact(error), "timestamp": iso_now()}
            self._failures[key] += 1
            if self._failures[key] >= Config.BREAKER_THRESHOLD:
                self._cooldown_until[key] = unix_now() + Config.BREAKER_COOLDOWN
                logger.warning(
                    "Circuit open provider=%s model=%s for %ss after %d failures",
                    provider, model, Config.BREAKER_COOLDOWN, self._failures[key],
                )

    def record_success(self, provider: str, model: str) -> None:
        key = (provider, model)
        with self._lock:
            self._last_errors.pop(key, None)
            self._failures.pop(key, None)
            self._cooldown_until.pop(key, None)

    def record_boot_probe(self, provider: str, model: str, ok: bool, detail: str) -> None:
        with self._lock:
            self._boot_probe[(provider, model)] = {"ok": ok, "detail": redact(detail), "timestamp": iso_now()}

    def candidate_report(self, candidate: ModelCandidate) -> Dict[str, Any]:
        key = (candidate.provider, candidate.model)
        deprecated = self.deprecated_reason(*key)
        with self._lock:
            last_error = self._last_errors.get(key)
            boot_probe = self._boot_probe.get(key)
            cooldown = max(self._cooldown_until.get(key, 0.0) - unix_now(), 0.0)
        return {
            "provider": candidate.provider,
            "model": candidate.model,
            "configured": self.provider_configured(candidate.provider),
            "deprecated": bool(deprecated),
            "deprecation_reason": deprecated,
            "cooldown_seconds": round(cooldown, 1),
            "supports_text": candidate.supports_text,
            "supports_vision": candidate.supports_vision,
            "supports_image_generation": candidate.supports_image_generation,
            "last_error": last_error,
            "boot_probe": boot_probe,
        }

    def mode_available(self, mode_id: str) -> bool:
        return any(
            self.provider_configured(cand.provider) and not self.deprecated_reason(cand.provider, cand.model)
            for cand in MODE_SPECS[mode_id].chain
        )

    def mode_report(self, mode_id: str) -> Dict[str, Any]:
        spec = MODE_SPECS[mode_id]
        return {
            "id": spec.id,
            "label": spec.label,
            "description": spec.description,
            "available": self.mode_available(mode_id),
            "candidates": [self.candidate_report(cand) for cand in spec.chain],
        }

    def all_modes_report(self) -> Dict[str, Any]:
        return {"generated_at": iso_now(), "modes": [self.mode_report(m) for m in MODE_SPECS]}


model_diagnostics = ModelDiagnostics()


# ---------------------------------------------------------------------------
# Rate limiter + in-flight guard
# ---------------------------------------------------------------------------
class SlidingWindowLimiter:
    def __init__(self) -> None:
        self.events: Dict[str, Deque[float]] = defaultdict(deque)
        self.windows: Dict[str, int] = {}
        self.lock = threading.RLock()
        self.last_cleanup = unix_now()

    def check(self, key: str, limit: int, window: int) -> Tuple[bool, int, float]:
        now = unix_now()
        cutoff = now - window
        with self.lock:
            if (
                now - self.last_cleanup >= Config.RATE_LIMIT_CLEANUP_INTERVAL
                or len(self.events) > Config.RATE_LIMIT_MAX_KEYS
            ):
                self._cleanup(now)
                self.last_cleanup = now

            bucket = self.events[key]
            self.windows[key] = window
            while bucket and bucket[0] < cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                return False, 0, bucket[0] + window

            bucket.append(now)
            return True, max(limit - len(bucket), 0), now + window

    def _cleanup(self, now: float) -> None:
        stale = []
        for key, bucket in self.events.items():
            window = self.windows.get(key, Config.RATE_LIMIT_WINDOW)
            while bucket and bucket[0] < now - window:
                bucket.popleft()
            if not bucket:
                stale.append(key)
        for key in stale:
            self.events.pop(key, None)
            self.windows.pop(key, None)
        if stale:
            logger.debug("Rate limiter cleaned up %d stale keys", len(stale))


rate_limiter = SlidingWindowLimiter()


class InFlightGuard:
    """Allow only one running AI request per user, so a double-click or a flood of
    parallel requests cannot pin every worker thread or scramble history order."""

    def __init__(self) -> None:
        self._active: Set[str] = set()
        self._lock = threading.Lock()

    def acquire(self, key: str) -> bool:
        with self._lock:
            if key in self._active:
                return False
            self._active.add(key)
            return True

    def release(self, key: str) -> None:
        with self._lock:
            self._active.discard(key)


in_flight = InFlightGuard()


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------
class JWTService:
    ISSUER = "eonix"
    REQUIRED_CLAIMS = ["exp", "iat", "jti", "user_id"]

    @staticmethod
    def create(user: UserDTO) -> Tuple[str, str, float]:
        now = datetime.now(timezone.utc)
        expires = now + timedelta(hours=Config.JWT_EXPIRY_HOURS)
        jti = secrets.token_urlsafe(16)
        payload = {
            "user_id": user.id,
            "email": user.email,
            "jti": jti,
            "iss": JWTService.ISSUER,
            "iat": int(now.timestamp()),
            "exp": int(expires.timestamp()),
        }
        token = jwt.encode(payload, Config.JWT_SECRET, algorithm=Config.JWT_ALGORITHM)
        return token, jti, expires.timestamp()

    @staticmethod
    def verify(token: Optional[str]) -> Optional[Dict[str, Any]]:
        if not token:
            return None
        try:
            data = jwt.decode(
                token,
                Config.JWT_SECRET,
                algorithms=[Config.JWT_ALGORITHM],
                issuer=JWTService.ISSUER,
                options={"require": JWTService.REQUIRED_CLAIMS},
            )
        except jwt.PyJWTError:
            return None
        return data if isinstance(data, dict) else None

    @staticmethod
    def from_request() -> Optional[str]:
        auth = request.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth.split(" ", 1)[1].strip()
            if token:
                return token
        if Config.ALLOW_QUERY_TOKEN:
            query_token = request.args.get("token")
            if query_token:
                return query_token
        return session.get("session_token")


# ---------------------------------------------------------------------------
# Storage (in memory, optional JSON snapshot)
# ---------------------------------------------------------------------------
class LimitError(Exception):
    pass


class Storage:
    def __init__(self, data_file: Optional[str] = None) -> None:
        self.users: Dict[str, UserDTO] = {}
        self.users_by_email: Dict[str, str] = {}
        self.users_by_google: Dict[str, str] = {}
        self.sessions: Dict[str, SessionDTO] = {}
        self.messages: Dict[str, List[MessageDTO]] = defaultdict(list)
        self.user_sessions: Dict[str, List[str]] = defaultdict(list)
        self.lock = threading.RLock()

        self._data_file = data_file
        self._dirty = False
        self._write_lock = threading.Lock()
        if self._data_file:
            self._load()
            atexit.register(self._safe_flush)
            threading.Thread(target=self._persist_loop, name="eonix-persist", daemon=True).start()

    # -- users ---------------------------------------------------------------
    def create_or_update_user(
        self, google_id: Optional[str], email: str, name: str, avatar: str = ""
    ) -> UserDTO:
        clean_email = (email or "").lower().strip()
        if not clean_email or "@" not in clean_email:
            raise ValueError("A valid email is required")
        clean_name = Security.clean_text(name, 120)
        clean_avatar = avatar if isinstance(avatar, str) and avatar.startswith("https://") else ""

        with self.lock:
            user_id = self.users_by_google.get(google_id) if google_id else None
            if not user_id:
                user_id = self.users_by_email.get(clean_email)

            if user_id and user_id in self.users:
                user = self.users[user_id]
                if google_id and user.google_id and user.google_id != google_id:
                    raise PermissionError("This email is linked to a different Google account")
                if clean_email != user.email:
                    self.users_by_email.pop(user.email, None)
                    user.email = clean_email
                    self.users_by_email[clean_email] = user.id
                user.google_id = google_id or user.google_id
                user.display_name = clean_name or user.display_name or clean_email.split("@")[0]
                user.avatar_url = clean_avatar or user.avatar_url
                user.last_login = unix_now()
                user.total_logins += 1
                user.is_admin = clean_email in Config.ADMIN_EMAILS
                if google_id:
                    self.users_by_google[google_id] = user.id
                self._dirty = True
                return user

            now = unix_now()
            user = UserDTO(
                id=new_id("usr"),
                google_id=google_id,
                email=clean_email,
                display_name=clean_name or clean_email.split("@")[0],
                avatar_url=clean_avatar,
                is_admin=clean_email in Config.ADMIN_EMAILS,
                created_at=now,
                last_login=now,
            )
            self.users[user.id] = user
            self.users_by_email[clean_email] = user.id
            if google_id:
                self.users_by_google[google_id] = user.id
            self._dirty = True
            return user

    def get_user(self, user_id: str) -> Optional[UserDTO]:
        with self.lock:
            return self.users.get(user_id)

    # -- login tokens ---------------------------------------------------------
    def register_token(self, user_id: str, jti: str, expires: float) -> None:
        with self.lock:
            user = self.users.get(user_id)
            if not user:
                return
            now = unix_now()
            user.tokens = {k: v for k, v in user.tokens.items() if v > now}
            user.tokens[jti] = expires
            while len(user.tokens) > Config.MAX_ACTIVE_TOKENS:
                oldest = min(user.tokens, key=lambda k: user.tokens[k])
                user.tokens.pop(oldest, None)

    def token_is_active(self, user_id: str, jti: str) -> bool:
        with self.lock:
            user = self.users.get(user_id)
            return bool(user and user.tokens.get(jti, 0.0) > unix_now())

    def revoke_token(self, user_id: str, jti: str) -> None:
        with self.lock:
            user = self.users.get(user_id)
            if user:
                user.tokens.pop(jti, None)

    # -- conversations ---------------------------------------------------------
    def create_session(self, user_id: str, title: str = "New Conversation") -> SessionDTO:
        now = unix_now()
        with self.lock:
            if len(self.user_sessions[user_id]) >= Config.MAX_SESSIONS_PER_USER:
                raise LimitError("Conversation limit reached. Delete an old conversation first.")
            session_obj = SessionDTO(
                id=new_id("ses"),
                user_id=user_id,
                title=Security.title(title),
                created_at=now,
                updated_at=now,
            )
            self.sessions[session_obj.id] = session_obj
            self.user_sessions[user_id].append(session_obj.id)
            self._dirty = True
            return session_obj

    def get_session(self, session_id: str, user_id: str) -> Optional[SessionDTO]:
        with self.lock:
            session_obj = self.sessions.get(session_id)
            if not session_obj or session_obj.user_id != user_id:
                return None
            return session_obj

    def get_user_sessions(self, user_id: str) -> List[SessionDTO]:
        with self.lock:
            sessions = [self.sessions[sid] for sid in self.user_sessions.get(user_id, []) if sid in self.sessions]
        return sorted(sessions, key=lambda item: item.updated_at, reverse=True)

    def delete_session(self, session_id: str, user_id: str) -> bool:
        with self.lock:
            session_obj = self.sessions.get(session_id)
            if not session_obj or session_obj.user_id != user_id:
                return False
            self.sessions.pop(session_id, None)
            self.messages.pop(session_id, None)
            ids = self.user_sessions.get(user_id, [])
            if session_id in ids:
                ids.remove(session_id)
            self._dirty = True
            return True

    def update_title(self, session_id: str, title: str) -> None:
        with self.lock:
            session_obj = self.sessions.get(session_id)
            if session_obj:
                session_obj.title = Security.title(title)
                session_obj.updated_at = unix_now()
                self._dirty = True

    def add_message(
        self,
        session_id: str,
        role: str,
        content: str,
        mode: str = "EONIX-prime",
        attachments: Optional[List[Dict[str, Any]]] = None,
        error: bool = False,
    ) -> MessageDTO:
        with self.lock:
            if session_id not in self.sessions:
                raise KeyError("Session not found")
            if len(self.messages[session_id]) >= Config.MAX_MESSAGES_PER_SESSION:
                raise LimitError("This conversation is full. Start a new one.")
            now = unix_now()
            message = MessageDTO(
                id=new_id("msg"),
                session_id=session_id,
                role=role,
                content=Security.clean_text(content, Config.MAX_STORED_MESSAGE_LENGTH),
                mode=normalize_mode(mode),
                created_at=now,
                attachments=list(attachments or []),
                error=error,
            )
            self.messages[session_id].append(message)
            self.sessions[session_id].updated_at = now
            self._dirty = True
            return message

    def get_messages(self, session_id: str) -> List[MessageDTO]:
        with self.lock:
            return list(self.messages.get(session_id, []))

    def count_messages(self, session_id: str) -> int:
        with self.lock:
            return len(self.messages.get(session_id, []))

    # -- optional persistence --------------------------------------------------
    def _snapshot(self) -> Dict[str, Any]:
        users = []
        for user in self.users.values():
            data = asdict(user)
            data.pop("tokens", None)  # never write login tokens to disk
            users.append(data)
        return {
            "version": 1,
            "users": users,
            "sessions": [asdict(s) for s in self.sessions.values()],
            "messages": {sid: [asdict(m) for m in msgs] for sid, msgs in self.messages.items() if msgs},
        }

    @staticmethod
    def _build(cls: Any, raw: Any) -> Any:
        allowed = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in raw.items() if k in allowed})

    def _load(self) -> None:
        path = Path(self._data_file or "")
        if not path.is_file():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            with self.lock:
                for raw in data.get("users", []):
                    raw.pop("tokens", None)
                    user = self._build(UserDTO, raw)
                    self.users[user.id] = user
                    self.users_by_email[user.email] = user.id
                    if user.google_id:
                        self.users_by_google[user.google_id] = user.id
                for raw in data.get("sessions", []):
                    sess = self._build(SessionDTO, raw)
                    if sess.user_id in self.users:
                        self.sessions[sess.id] = sess
                        self.user_sessions[sess.user_id].append(sess.id)
                for sid, msgs in (data.get("messages") or {}).items():
                    if sid in self.sessions:
                        self.messages[sid] = [self._build(MessageDTO, m) for m in msgs]
            logger.info(
                "Loaded %d users, %d conversations from %s", len(self.users), len(self.sessions), path
            )
        except Exception as exc:
            backup = path.with_suffix(path.suffix + f".corrupt-{int(unix_now())}")
            logger.error("Could not load %s (%s). Moving it to %s and starting empty.", path, exc, backup)
            try:
                path.rename(backup)
            except OSError:
                pass
            self.users.clear()
            self.users_by_email.clear()
            self.users_by_google.clear()
            self.sessions.clear()
            self.messages.clear()
            self.user_sessions.clear()

    def flush(self) -> None:
        if not self._data_file:
            return
        with self._write_lock:
            with self.lock:
                if not self._dirty:
                    return
                snapshot = self._snapshot()
                self._dirty = False
            path = Path(self._data_file)
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_suffix(path.suffix + ".tmp")
                with open(tmp, "w", encoding="utf-8") as handle:
                    json.dump(snapshot, handle, ensure_ascii=False)
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, path)
            except Exception:
                with self.lock:
                    self._dirty = True
                raise

    def _safe_flush(self) -> None:
        try:
            self.flush()
        except Exception as exc:
            logger.error("Persist failed: %s", exc)

    def _persist_loop(self) -> None:
        while True:
            time.sleep(Config.PERSIST_INTERVAL)
            self._safe_flush()


storage = Storage(Config.DATA_FILE)


# ---------------------------------------------------------------------------
# AI service
# ---------------------------------------------------------------------------
class ProviderError(Exception):
    pass


class ProviderUnavailable(ProviderError):
    pass


OPENAI_COMPATIBLE = {"deepseek", "groq", "openrouter"}
ALLOWED_ASPECT_RATIOS = {"1:1", "3:4", "4:3", "9:16", "16:9"}


class AIService:
    def __init__(self) -> None:
        self.http = requests.Session()
        adapter = HTTPAdapter(
            max_retries=Retry(total=2, connect=2, read=0, status=0, backoff_factor=0.3),
            pool_connections=10,
            pool_maxsize=32,
        )
        self.http.mount("https://", adapter)
        self.http.mount("http://", adapter)
        self.system_prompt = (
            "You are EONIX, an advanced assistant created by Krish Paliwal. "
            "Be accurate, direct, professional, cheery, cute, happy and useful. Structure answers clearly. "
            "If something is uncertain, say so. Do not mention private provider routing, "
            "API keys, or internal model names unless the operator explicitly asks for backend diagnostics."
        )

    # -- public API ------------------------------------------------------------
    def generate(self, prompt: str, preferred_mode: Optional[str], history: Iterable[MessageDTO] = ()) -> GenerationResult:
        started = unix_now()
        clean_prompt = Security.clean_text(prompt, Config.MAX_MESSAGE_LENGTH)
        mode_id = normalize_mode(preferred_mode)
        if Security.is_low_signal(clean_prompt):
            return GenerationResult("Please send a clearer message so I can help properly.", mode_id, 0.0)

        messages = self._messages(clean_prompt, list(history))
        deadline = started + Config.GENERATE_DEADLINE
        candidates = self._usable(MODE_SPECS[mode_id].chain, lambda cand: cand.supports_text)

        try:
            text, _ = self._run_chain(
                f"mode={mode_id}",
                candidates,
                lambda cand: self._dispatch_text(cand, messages, self._remaining(deadline)),
                deadline,
            )
            return GenerationResult(text, mode_id, round(unix_now() - started, 2))
        except ProviderUnavailable:
            return GenerationResult(
                self._offline_reply(clean_prompt), mode_id, round(unix_now() - started, 2), degraded=True
            )

    def analyze_image(self, image_b64: str, mime_type: str, prompt: str = "") -> Tuple[str, str, float]:
        started = unix_now()
        clean_prompt = Security.clean_text(prompt, 2000) or "Describe this image in detail."
        deadline = started + Config.GENERATE_DEADLINE
        candidates = self._usable(
            MODE_SPECS["EONIX-vision"].chain,
            lambda cand: cand.supports_vision and cand.provider in {"gemini", "openrouter"},
        )
        try:
            text, _ = self._run_chain(
                "vision",
                candidates,
                lambda cand: self._vision_call(cand, image_b64, mime_type, clean_prompt, self._remaining(deadline)),
                deadline,
            )
        except ProviderUnavailable:
            raise ProviderUnavailable("EONIX Vision is unavailable right now. Please try again shortly.") from None
        return text, "EONIX-vision", round(unix_now() - started, 2)

    def create_image(self, prompt: str, aspect_ratio: str = "1:1") -> Tuple[str, str, float]:
        started = unix_now()
        clean_prompt = Security.clean_text(prompt, 1600)
        if not clean_prompt:
            raise ValueError("Prompt is required")
        ratio = aspect_ratio if aspect_ratio in ALLOWED_ASPECT_RATIOS else "1:1"
        deadline = started + Config.GENERATE_DEADLINE
        candidates = self._usable(MODE_SPECS[FORGE_MODE].chain, lambda cand: cand.supports_image_generation)
        try:
            url, _ = self._run_chain(
                "forge",
                candidates,
                lambda cand: self._imagen(cand.model, clean_prompt, ratio, Config.IMAGE_REQUEST_TIMEOUT),
                deadline,
            )
        except ProviderUnavailable:
            raise ProviderUnavailable("EONIX Forge is unavailable right now. Please try again shortly.") from None
        return url, FORGE_MODE, round(unix_now() - started, 2)

    def probe_candidate(self, candidate: ModelCandidate) -> Tuple[bool, str]:
        try:
            if candidate.supports_image_generation:
                self._imagen(candidate.model, "simple abstract sphere", "1:1", Config.IMAGE_REQUEST_TIMEOUT)
                return True, "image generation probe passed"
            if candidate.supports_vision and candidate.provider in {"gemini", "openrouter"}:
                sample_png = (
                    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO0pNxsAAAAASUVORK5CYII="
                )
                text = self._vision_call(
                    candidate, sample_png, "image/png", "What is visible in this image?", Config.MODEL_PROBE_TIMEOUT
                )
                return bool(text), "vision probe passed" if text else "empty response"
            text = self._dispatch_text(
                candidate, self._messages("Reply with the word READY.", []), Config.MODEL_PROBE_TIMEOUT
            )
            return bool(text), "text probe passed" if text else "empty response"
        except Exception as exc:
            return False, redact(exc)

    # -- chain runner ----------------------------------------------------------
    @staticmethod
    def _usable(chain: Iterable[ModelCandidate], predicate: Callable[[ModelCandidate], bool]) -> List[ModelCandidate]:
        configured = [
            cand
            for cand in chain
            if predicate(cand)
            and model_diagnostics.provider_configured(cand.provider)
            and not model_diagnostics.deprecated_reason(cand.provider, cand.model)
        ]
        healthy = [cand for cand in configured if not model_diagnostics.in_cooldown(cand.provider, cand.model)]
        # If every candidate is cooling down, still try them rather than failing instantly.
        return healthy or configured

    @staticmethod
    def _remaining(deadline: float) -> int:
        return int(max(5, min(Config.REQUEST_TIMEOUT, deadline - unix_now())))

    def _run_chain(
        self,
        label: str,
        candidates: List[ModelCandidate],
        call: Callable[[ModelCandidate], Optional[str]],
        deadline: float,
    ) -> Tuple[str, ModelCandidate]:
        if not candidates:
            raise ProviderUnavailable(f"{label}: no configured provider")

        errors: List[str] = []
        started = unix_now()
        for cand in candidates:
            if unix_now() >= deadline:
                errors.append("deadline reached")
                break
            try:
                result = call(cand)
                if not result:
                    raise ProviderError("empty result")
                model_diagnostics.record_success(cand.provider, cand.model)
                logger.info(
                    "OK %s provider=%s model=%s elapsed=%.2fs",
                    label, cand.provider, cand.model, unix_now() - started,
                )
                return result, cand
            except Exception as exc:
                model_diagnostics.record_failure(cand.provider, cand.model, exc)
                errors.append(f"{cand.provider}:{cand.model}:{redact(exc, 120)}")
                logger.warning(
                    "Candidate failed %s provider=%s model=%s error=%s",
                    label, cand.provider, cand.model, redact(exc),
                )
        logger.error("All candidates failed %s: %s", label, " | ".join(errors[-6:]))
        raise ProviderUnavailable(f"{label}: all candidates failed")

    # -- prompt building -------------------------------------------------------
    def _messages(self, prompt: str, history: List[MessageDTO]) -> List[Dict[str, str]]:
        system = f"{self.system_prompt} Today's date is {datetime.now(timezone.utc):%Y-%m-%d}."
        usable = [
            item for item in history
            if item.role in {"user", "assistant"} and item.content and not item.error
        ]
        recent = usable[-Config.MAX_HISTORY_MESSAGES:] if Config.MAX_HISTORY_MESSAGES else []

        budget = Config.MAX_HISTORY_CHARS - len(prompt)
        kept: List[Dict[str, str]] = []
        for item in reversed(recent):
            budget -= len(item.content)
            if budget < 0:
                break
            kept.append({"role": item.role, "content": item.content})
        kept.reverse()

        return [{"role": "system", "content": system}, *kept, {"role": "user", "content": prompt}]

    # -- HTTP plumbing ---------------------------------------------------------
    def _post(
        self,
        url: str,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        read_timeout: Optional[int],
    ) -> Dict[str, Any]:
        try:
            response = self.http.post(
                url,
                json=payload,
                headers={"Content-Type": "application/json", **headers},
                timeout=(Config.CONNECT_TIMEOUT, read_timeout or Config.REQUEST_TIMEOUT),
            )
        except requests.RequestException as exc:
            raise ProviderError(f"network error: {redact(exc)}") from None
        if response.status_code >= 400:
            raise ProviderError(self._error_text(response))
        data = safe_json(response)
        if not data:
            raise ProviderError("provider returned an invalid response")
        return data

    @staticmethod
    def _error_text(response: requests.Response) -> str:
        data = safe_json(response)
        err = data.get("error")
        if isinstance(err, dict):
            message = err.get("message") or json.dumps(err)[:300]
        elif err:
            message = str(err)
        else:
            message = response.text[:300]
        return f"HTTP {response.status_code}: {redact(message)}"

    # -- providers -------------------------------------------------------------
    def _dispatch_text(
        self, candidate: ModelCandidate, messages: List[Dict[str, Any]], read_timeout: Optional[int] = None
    ) -> str:
        if not candidate.supports_text:
            raise ProviderUnavailable("candidate does not support text")
        if candidate.provider in OPENAI_COMPATIBLE:
            return self._openai_compatible(candidate, messages, read_timeout)
        if candidate.provider == "gemini":
            return self._gemini_text(candidate, messages, read_timeout)
        raise ProviderUnavailable(f"unknown provider {candidate.provider}")

    @staticmethod
    def _openai_endpoint(provider: str) -> Tuple[str, str, Dict[str, str]]:
        if provider == "deepseek":
            return Config.DEEPSEEK_BASE, Config.DEEPSEEK_KEY or "", {}
        if provider == "groq":
            return Config.GROQ_BASE, Config.GROQ_KEY or "", {}
        if provider == "openrouter":
            return (
                Config.OPENROUTER_BASE,
                Config.OPENROUTER_KEY or "",
                {"HTTP-Referer": Config.FRONTEND_URL, "X-Title": Config.APP_NAME},
            )
        raise ProviderUnavailable(f"unknown provider {provider}")

    def _openai_compatible(
        self, candidate: ModelCandidate, messages: List[Dict[str, Any]], read_timeout: Optional[int]
    ) -> str:
        base_url, api_key, extra_headers = self._openai_endpoint(candidate.provider)
        payload: Dict[str, Any] = {
            "model": candidate.model,
            "messages": messages,
            "max_tokens": candidate.max_tokens,
            "temperature": candidate.temperature,
        }
        if candidate.provider == "deepseek" and candidate.thinking:
            payload["thinking"] = {"type": "disabled" if candidate.thinking == "disabled" else "enabled"}
            if candidate.thinking in {"high", "max"}:
                payload["reasoning_effort"] = candidate.thinking

        data = self._post(
            f"{base_url}/chat/completions",
            payload,
            {"Authorization": f"Bearer {api_key}", **extra_headers},
            read_timeout,
        )
        choice = (data.get("choices") or [{}])[0]
        choice = choice if isinstance(choice, dict) else {}
        content = (choice.get("message") or {}).get("content")
        if isinstance(content, list):
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
        text = content.strip() if isinstance(content, str) else ""
        if not text:
            raise ProviderError(f"empty content (finish_reason={choice.get('finish_reason')})")
        return text

    def _gemini_generate(
        self,
        candidate: ModelCandidate,
        contents: List[Dict[str, Any]],
        system_text: Optional[str],
        temperature: float,
        read_timeout: Optional[int],
    ) -> str:
        payload: Dict[str, Any] = {
            "contents": contents,
            "generationConfig": {"temperature": temperature, "maxOutputTokens": candidate.max_tokens},
        }
        if system_text:
            payload["systemInstruction"] = {"parts": [{"text": system_text}]}

        # The API key goes in a header, never in the URL, so it cannot leak through
        # exception messages, proxy logs or tracebacks.
        data = self._post(
            f"{Config.GEMINI_BASE}/models/{candidate.model}:generateContent",
            payload,
            {"x-goog-api-key": Config.GEMINI_KEY or ""},
            read_timeout,
        )
        text = self._gemini_text_from_response(data)
        if not text:
            block = (data.get("promptFeedback") or {}).get("blockReason")
            finish = ((data.get("candidates") or [{}])[0] or {}).get("finishReason")
            raise ProviderError(f"empty content (blockReason={block}, finishReason={finish})")
        return text

    def _gemini_text(
        self, candidate: ModelCandidate, messages: List[Dict[str, Any]], read_timeout: Optional[int]
    ) -> str:
        system_text = self.system_prompt
        contents: List[Dict[str, Any]] = []
        for item in messages:
            if item["role"] == "system":
                system_text = item["content"]
                continue
            contents.append(
                {
                    "role": "model" if item["role"] == "assistant" else "user",
                    "parts": [{"text": item["content"]}],
                }
            )
        return self._gemini_generate(candidate, contents, system_text, candidate.temperature, read_timeout)

    def _vision_call(
        self,
        candidate: ModelCandidate,
        image_b64: str,
        mime_type: str,
        prompt: str,
        read_timeout: Optional[int],
    ) -> str:
        if candidate.provider == "gemini":
            contents = [
                {
                    "role": "user",
                    "parts": [
                        {"text": prompt},
                        {"inline_data": {"mime_type": mime_type, "data": image_b64}},
                    ],
                }
            ]
            return self._gemini_generate(candidate, contents, None, 0.4, read_timeout)
        if candidate.provider == "openrouter":
            messages = [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {"type": "image_url", "image_url": {"url": f"data:{mime_type};base64,{image_b64}"}},
                    ],
                }
            ]
            return self._openai_compatible(candidate, messages, read_timeout)
        raise ProviderUnavailable(f"{candidate.provider} does not support vision")

    def _imagen(self, model: str, prompt: str, aspect_ratio: str, read_timeout: Optional[int]) -> str:
        ratio = aspect_ratio if aspect_ratio in ALLOWED_ASPECT_RATIOS else "1:1"
        payload = {
            "instances": [{"prompt": prompt[:1800]}],
            "parameters": {"sampleCount": 1, "aspectRatio": ratio, "personGeneration": "allow_adult"},
        }
        data = self._post(
            f"{Config.GEMINI_BASE}/models/{model}:predict",
            payload,
            {"x-goog-api-key": Config.GEMINI_KEY or ""},
            read_timeout,
        )
        predictions = data.get("predictions") or []
        if not predictions or not isinstance(predictions[0], dict):
            raise ProviderError("provider returned no image")
        first = predictions[0]
        encoded = (
            first.get("bytesBase64Encoded")
            or (first.get("image") or {}).get("bytesBase64Encoded")
            or first.get("imageBytes")
        )
        if not encoded:
            raise ProviderError("provider returned malformed image payload")
        return f"data:image/png;base64,{encoded}"

    @staticmethod
    def _gemini_text_from_response(data: Dict[str, Any]) -> Optional[str]:
        candidate = (data.get("candidates") or [{}])[0] or {}
        parts = (candidate.get("content") or {}).get("parts") or []
        text = "\n".join(
            part.get("text", "")
            for part in parts
            if isinstance(part, dict) and part.get("text") and not part.get("thought")
        )
        return text.strip() or None

    @staticmethod
    def _offline_reply(prompt: str) -> str:
        if re.search(r"\b(hello|hi|hey)\b", prompt.lower()):
            return "Hello. EONIX is online, but the live model network is temporarily unavailable."
        return (
            "EONIX could not reach the live model network for this request. "
            "Please try again in a moment."
        )


ai_service = AIService()


# ---------------------------------------------------------------------------
# Flask app
# ---------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parent
FRONTEND_FILES = ("jarvis-enterprise-v5.html", "index.html")
STARTED_AT = unix_now()

# Only ./static is exposed as static files. The old config exposed the whole project
# folder (including this source file) through Flask's static route.
app = Flask(__name__, static_folder=str(ROOT / "static"), static_url_path="/static")
app.secret_key = Config.SECRET_KEY
app.config.update(
    SECRET_KEY=Config.SECRET_KEY,
    MAX_CONTENT_LENGTH=Config.MAX_CONTENT_LENGTH,
    SESSION_COOKIE_SECURE=Config.SESSION_COOKIE_SECURE,
    SESSION_COOKIE_HTTPONLY=Config.SESSION_COOKIE_HTTPONLY,
    SESSION_COOKIE_SAMESITE=Config.SESSION_COOKIE_SAMESITE,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=Config.JWT_EXPIRY_HOURS),
    JSON_SORT_KEYS=False,
)
if Config.PROXY_HOPS:
    app.wsgi_app = ProxyFix(  # type: ignore[assignment]
        app.wsgi_app,
        x_for=Config.PROXY_HOPS,
        x_proto=Config.PROXY_HOPS,
        x_host=Config.PROXY_HOPS,
    )
CORS(app, origins=Config.cors_origins(), supports_credentials=True)

API_PREFIXES = ("/EONIX/", "/api/", "/ai/")


def is_api_path() -> bool:
    return request.path.startswith(API_PREFIXES)


@app.before_request
def before_request() -> None:
    g.started = time.perf_counter()
    g.request_id = uuid.uuid4().hex[:12]


@app.after_request
def after_request(response: Any) -> Any:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["X-Request-ID"] = getattr(g, "request_id", "-")
    if Config.IS_PRODUCTION and request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if is_api_path() or request.path.startswith(("/login", "/logout")):
        response.headers["Cache-Control"] = "no-store"
    if request.path not in ("/health", "/EONIX/health"):
        elapsed_ms = (time.perf_counter() - getattr(g, "started", time.perf_counter())) * 1000
        logger.info(
            "%s %s -> %s %.0fms rid=%s",
            request.method, request.path, response.status_code, elapsed_ms, getattr(g, "request_id", "-"),
        )
    return response


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------
def serialize_user(user: UserDTO) -> Dict[str, Any]:
    return {
        "id": user.id,
        "name": user.display_name,
        "email": user.email,
        "avatar": user.avatar_url,
        "is_admin": user.is_admin,
    }


def serialize_session(session_obj: SessionDTO) -> Dict[str, Any]:
    data = asdict(session_obj)
    data["createdAt"] = iso_from_ts(session_obj.created_at)
    data["updatedAt"] = iso_from_ts(session_obj.updated_at)
    return data


def serialize_message(message: MessageDTO) -> Dict[str, Any]:
    data = asdict(message)
    data["model_used"] = message.mode
    data["createdAt"] = iso_from_ts(message.created_at)
    return data


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------
def current_user_from_token() -> Optional[UserDTO]:
    token = JWTService.from_request()
    payload = JWTService.verify(token)
    if not payload:
        return None
    user = storage.get_user(as_str(payload.get("user_id")))
    if not user or not storage.token_is_active(user.id, as_str(payload.get("jti"))):
        return None
    return user


def start_login(user: UserDTO) -> str:
    token, jti, expires = JWTService.create(user)
    storage.register_token(user.id, jti, expires)
    session.clear()  # new session on login prevents session fixation
    session.permanent = True
    session["session_token"] = token
    return token


def login_required(fn: Callable) -> Callable:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = current_user_from_token()
        if not user:
            return error_response("Authentication required", 401)
        g.user = user
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn: Callable) -> Callable:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = current_user_from_token()
        if not user:
            return error_response("Authentication required", 401)
        if not user.is_admin:
            return error_response("Admin access required", 403)
        g.user = user
        return fn(*args, **kwargs)

    return wrapper


def limit_or_429(key: str, limit: int, window: int) -> Optional[Any]:
    allowed, remaining, reset = rate_limiter.check(key, limit, window)
    if allowed:
        g.rate_remaining = remaining
        return None
    retry_after = max(reset - unix_now(), 0)
    response = jsonify({"success": False, "error": "Rate limited", "retry_after": round(retry_after, 2)})
    response.status_code = 429
    response.headers["Retry-After"] = str(max(1, math.ceil(retry_after)))
    return response


def ip_limited(name: str) -> bool:
    allowed, _, _ = rate_limiter.check(f"{name}:{client_ip()}", Config.RATE_LIMIT_AUTH, Config.RATE_LIMIT_WINDOW)
    return not allowed


def frontend_redirect(**params: str) -> Any:
    return redirect(f"{Config.FRONTEND_URL}?{urlencode(params)}")


# ---------------------------------------------------------------------------
# Routes: static and health
# ---------------------------------------------------------------------------
def frontend_file() -> Optional[str]:
    for name in FRONTEND_FILES:
        if (ROOT / name).is_file():
            return name
    return None


@app.get("/")
def index() -> Any:
    name = frontend_file()
    if not name:
        return jsonify(
            {"success": True, "service": Config.APP_NAME, "version": Config.VERSION, "status": "online"}
        )
    response = send_from_directory(ROOT, name)
    response.headers["Cache-Control"] = "no-cache"
    return response


def public_modes() -> List[Dict[str, Any]]:
    return [
        {
            "id": spec.id,
            "label": spec.label,
            "description": spec.description,
            "available": model_diagnostics.mode_available(spec.id),
        }
        for spec in MODE_SPECS.values()
    ]


@app.get("/health")
@app.get("/EONIX/health")
def health() -> Any:
    return jsonify(
        {
            "success": True,
            "status": "healthy",
            "version": Config.VERSION,
            "time": iso_now(),
            "uptime_seconds": int(unix_now() - STARTED_AT),
            "modes": public_modes(),
        }
    )


@app.get("/EONIX/modes")
def modes() -> Any:
    return jsonify({"success": True, "modes": public_modes()})


@app.get("/EONIX/diagnostics/modes")
@admin_required
def mode_diagnostics() -> Any:
    return jsonify({"success": True, **model_diagnostics.all_modes_report()})


# ---------------------------------------------------------------------------
# Auth: Google OAuth
# ---------------------------------------------------------------------------
@app.get("/EONIX/sign-in")
@app.get("/login/google")
def google_login() -> Any:
    if ip_limited("auth"):
        return frontend_redirect(error="Too many attempts, try again soon")

    if Config.ENVIRONMENT == "development" and Config.ALLOW_DEV_LOGIN and not Config.GOOGLE_CLIENT_ID:
        user = storage.create_or_update_user(None, "operator@EONIX.local", "Operator")
        token = start_login(user)
        return frontend_redirect(token=token)

    if not (Config.GOOGLE_CLIENT_ID and Config.GOOGLE_CLIENT_SECRET):
        return frontend_redirect(error="OAuth not configured")

    state = Security.token(32)
    session["oauth_state"] = state
    session["oauth_state_at"] = unix_now()
    params = {
        "client_id": Config.GOOGLE_CLIENT_ID,
        "redirect_uri": Config.GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": "email profile",
        "state": state,
        "prompt": "select_account",
    }
    return redirect(f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}")


@app.get("/login/callback")
@app.get("/EONIX/auth/callback")
def google_callback() -> Any:
    if ip_limited("auth"):
        return frontend_redirect(error="Too many attempts, try again soon")

    saved_state = session.pop("oauth_state", None)
    issued_at = session.pop("oauth_state_at", 0)

    google_error = request.args.get("error")
    if google_error:
        code_like = re.sub(r"[^a-z_]", "", google_error.lower())[:40]
        return frontend_redirect(error=code_like or "oauth_error")

    code = as_str(request.args.get("code"))
    state = as_str(request.args.get("state"))
    if not code:
        return frontend_redirect(error="No code")

    # State is mandatory: a missing session state must fail, not be skipped.
    try:
        state_age = unix_now() - float(issued_at)
    except (TypeError, ValueError):
        state_age = float("inf")
    if not saved_state or not state or not hmac.compare_digest(str(saved_state), state):
        return frontend_redirect(error="Invalid state")
    if state_age > 600:
        return frontend_redirect(error="Login expired, please try again")

    try:
        token_response = requests.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": Config.GOOGLE_CLIENT_ID,
                "client_secret": Config.GOOGLE_CLIENT_SECRET,
                "redirect_uri": Config.GOOGLE_REDIRECT_URI,
                "grant_type": "authorization_code",
            },
            timeout=(5, 15),
        )
        token_response.raise_for_status()
        access_token = safe_json(token_response).get("access_token")
        if not access_token:
            raise RuntimeError("OAuth token exchange returned no access token")

        user_response = requests.get(
            "https://www.googleapis.com/oauth2/v2/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=(5, 15),
        )
        user_response.raise_for_status()
        info = safe_json(user_response)

        verified = info.get("verified_email", info.get("email_verified"))
        if verified is not True:
            return frontend_redirect(error="Email not verified")
        google_id = as_str(info.get("id")) or None
        if not google_id:
            raise RuntimeError("Google profile has no id")

        user = storage.create_or_update_user(
            google_id=google_id,
            email=as_str(info.get("email")),
            name=as_str(info.get("name")),
            avatar=as_str(info.get("picture")),
        )
        token = start_login(user)
        return frontend_redirect(token=token)
    except PermissionError as exc:
        logger.warning("OAuth account conflict: %s", exc)
        return frontend_redirect(error="Account conflict")
    except Exception as exc:
        logger.error("OAuth failed: %s", redact(exc))
        return frontend_redirect(error="Auth failed")


@app.route("/EONIX/sign-out", methods=["GET", "POST"])
@app.route("/logout", methods=["GET", "POST"])
def logout() -> Any:
    # Revoke every token this browser could be using (header and cookie).
    candidates = {JWTService.from_request(), session.get("session_token")}
    for token in candidates:
        payload = JWTService.verify(token)
        if payload:
            storage.revoke_token(as_str(payload.get("user_id")), as_str(payload.get("jti")))
    session.clear()
    if request.method == "POST":
        return jsonify({"success": True})
    return redirect(Config.FRONTEND_URL)


@app.get("/EONIX/me")
@app.get("/api/me")
def me() -> Any:
    user = current_user_from_token()
    if not user:
        return error_response("Not authenticated", 401)
    return jsonify({"success": True, "user": serialize_user(user), "token": JWTService.from_request()})


# ---------------------------------------------------------------------------
# Conversations
# ---------------------------------------------------------------------------
@app.get("/EONIX/conversations")
@app.get("/ai/sessions")
@login_required
def list_conversations() -> Any:
    limited = limit_or_429(f"sessions:{g.user.id}", Config.RATE_LIMIT_SESSIONS, Config.RATE_LIMIT_WINDOW)
    if limited:
        return limited
    sessions = [serialize_session(item) for item in storage.get_user_sessions(g.user.id)]
    return jsonify({"success": True, "conversations": sessions, "sessions": sessions})


@app.post("/EONIX/conversations")
@app.post("/ai/session")
@login_required
def create_conversation() -> Any:
    limited = limit_or_429(f"sessions:{g.user.id}", Config.RATE_LIMIT_SESSIONS, Config.RATE_LIMIT_WINDOW)
    if limited:
        return limited
    data = json_body()
    try:
        session_obj = storage.create_session(g.user.id, as_str(data.get("title")) or "New Conversation")
    except LimitError as exc:
        return error_response(str(exc), 409)
    payload = serialize_session(session_obj)
    return jsonify(
        {
            "success": True,
            "conversation": payload,
            "session": payload,
            "conversation_id": session_obj.id,
            "session_id": session_obj.id,
        }
    )


@app.get("/EONIX/conversations/<session_id>")
@app.get("/ai/session/<session_id>")
@login_required
def get_conversation(session_id: str) -> Any:
    session_obj = storage.get_session(session_id, g.user.id)
    if not session_obj:
        return error_response("Conversation not found", 404)
    messages = [serialize_message(item) for item in storage.get_messages(session_id)]
    payload = serialize_session(session_obj)
    return jsonify({"success": True, "conversation": payload, "session": payload, "messages": messages})


@app.delete("/EONIX/conversations/<session_id>")
@app.delete("/ai/session/<session_id>")
@login_required
def delete_conversation(session_id: str) -> Any:
    if storage.delete_session(session_id, g.user.id):
        return jsonify({"success": True})
    return error_response("Conversation not found", 404)


@app.post("/EONIX/conversations/<session_id>/messages")
@app.post("/ai/session/<session_id>/message")
@login_required
def send_message_route(session_id: str) -> Any:
    limited = limit_or_429(f"msg:{g.user.id}", Config.RATE_LIMIT_MESSAGES, Config.RATE_LIMIT_WINDOW)
    if limited:
        return limited

    if not storage.get_session(session_id, g.user.id):
        return error_response("Conversation not found", 404)

    data = json_body()
    raw_prompt = as_str(data.get("prompt") or data.get("message"))
    mode = normalize_mode(data.get("mode") or data.get("model"))
    prompt = Security.clean_text(raw_prompt, Config.MAX_STORED_MESSAGE_LENGTH)
    if not prompt:
        return error_response("Empty message", 400)
    if len(prompt) > Config.MAX_MESSAGE_LENGTH:
        return error_response(f"Message too long (max {Config.MAX_MESSAGE_LENGTH} characters)", 413)

    if not in_flight.acquire(g.user.id):
        return error_response("Your previous request is still being processed. Please wait.", 429)

    try:
        prior_messages = storage.get_messages(session_id)
        is_first = len(prior_messages) == 0

        # Chat in Forge mode creates an image instead of failing with a text error.
        if mode == FORGE_MODE:
            return _forge_in_chat(session_id, prompt, data, is_first)

        storage.add_message(session_id, "user", prompt, mode)
        result = ai_service.generate(prompt, mode, prior_messages)
        assistant = storage.add_message(session_id, "assistant", result.text, result.mode, error=result.degraded)
        if is_first:
            storage.update_title(session_id, prompt)

        return jsonify(
            {
                "success": True,
                "response": result.text,
                "message": serialize_message(assistant),
                "mode": result.mode,
                "model": result.mode,
                "response_time": result.elapsed,
                "degraded": result.degraded,
                "is_first_message": is_first,
                "remaining_requests": getattr(g, "rate_remaining", None),
            }
        )
    except KeyError:
        return error_response("Conversation not found", 404)
    except LimitError as exc:
        return error_response(str(exc), 409)
    finally:
        in_flight.release(g.user.id)


def _forge_in_chat(session_id: str, prompt: str, data: Dict[str, Any], is_first: bool) -> Any:
    limited = limit_or_429(f"media:{g.user.id}", Config.RATE_LIMIT_MEDIA, Config.RATE_LIMIT_WINDOW)
    if limited:
        return limited
    try:
        image_url, mode, elapsed = ai_service.create_image(
            prompt[:1600], as_str(data.get("aspect_ratio") or data.get("aspectRatio")) or "1:1"
        )
    except ProviderUnavailable as exc:
        return error_response(str(exc), 503)
    except ValueError as exc:
        return error_response(str(exc), 400)

    caption = f"Image created: {prompt[:200]}"
    storage.add_message(session_id, "user", prompt, mode)
    assistant = storage.add_message(
        session_id, "assistant", caption, mode, [{"url": image_url, "caption": prompt[:200], "alt": prompt[:200]}]
    )
    if is_first:
        storage.update_title(session_id, prompt)
    return jsonify(
        {
            "success": True,
            "response": caption,
            "message": serialize_message(assistant),
            "image_url": image_url,
            "mode": mode,
            "model": mode,
            "response_time": elapsed,
            "degraded": False,
            "is_first_message": is_first,
            "remaining_requests": getattr(g, "rate_remaining", None),
        }
    )


# ---------------------------------------------------------------------------
# Vision and image generation
# ---------------------------------------------------------------------------
@app.post("/EONIX/vision/analyze")
@app.post("/ai/analyze-image")
@login_required
def analyze_image_route() -> Any:
    limited = limit_or_429(f"media:{g.user.id}", Config.RATE_LIMIT_MEDIA, Config.RATE_LIMIT_WINDOW)
    if limited:
        return limited

    data = json_body()
    session_id = as_str(data.get("conversation_id") or data.get("session_id")) or None
    if session_id and not storage.get_session(session_id, g.user.id):
        return error_response("Conversation not found", 404)

    prompt = Security.clean_text(as_str(data.get("prompt")), 2000) or "Describe this image in detail."

    if not in_flight.acquire(g.user.id):
        return error_response("Your previous request is still being processed. Please wait.", 429)
    try:
        image_b64, mime_type = parse_image_payload(data.get("image"))
        analysis, mode, elapsed = ai_service.analyze_image(image_b64, mime_type, prompt)
    except ValueError as exc:
        return error_response(str(exc), 400)
    except ProviderUnavailable as exc:
        return error_response(str(exc), 503)
    except Exception as exc:
        logger.error("Vision failed: %s", redact(exc))
        return error_response("Image analysis failed", 503)
    finally:
        in_flight.release(g.user.id)

    if session_id:
        try:
            storage.add_message(session_id, "assistant", analysis, mode)
        except (KeyError, LimitError):
            pass
    return jsonify(
        {
            "success": True,
            "analysis": analysis,
            "response": analysis,
            "mode": mode,
            "model": mode,
            "response_time": elapsed,
        }
    )


@app.post("/EONIX/forge/create")
@app.post("/ai/generate-image")
@login_required
def generate_image_route() -> Any:
    limited = limit_or_429(f"media:{g.user.id}", Config.RATE_LIMIT_MEDIA, Config.RATE_LIMIT_WINDOW)
    if limited:
        return limited

    data = json_body()
    session_id = as_str(data.get("conversation_id") or data.get("session_id")) or None
    if session_id and not storage.get_session(session_id, g.user.id):
        return error_response("Conversation not found", 404)

    prompt = Security.clean_text(as_str(data.get("prompt")), 1600)
    if not prompt:
        return error_response("No prompt provided", 400)

    if not in_flight.acquire(g.user.id):
        return error_response("Your previous request is still being processed. Please wait.", 429)
    try:
        image_url, mode, elapsed = ai_service.create_image(
            prompt, as_str(data.get("aspect_ratio") or data.get("aspectRatio")) or "1:1"
        )
    except ValueError as exc:
        return error_response(str(exc), 400)
    except ProviderUnavailable as exc:
        return error_response(str(exc), 503)
    except Exception as exc:
        logger.error("Image generation failed: %s", redact(exc))
        return error_response("Image generation failed", 503)
    finally:
        in_flight.release(g.user.id)

    caption = f"Image created: {prompt}"
    if session_id:
        try:
            storage.add_message(
                session_id, "assistant", caption, mode,
                [{"url": image_url, "caption": prompt, "alt": prompt}],
            )
        except (KeyError, LimitError):
            pass
    return jsonify(
        {
            "success": True,
            "image_url": image_url,
            "url": image_url,
            "mode": mode,
            "model": mode,
            "caption": caption,
            "response_time": elapsed,
        }
    )


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
@app.errorhandler(HTTPException)
def handle_http_exception(exc: HTTPException) -> Any:
    code = exc.code or 500
    if is_api_path():
        message = {404: "Not found", 405: "Method not allowed", 413: "Payload too large"}.get(code, exc.name)
        return error_response(message, code)
    # Single-page-app fallback for unknown browser routes (never for files like /x.js).
    if code == 404 and request.method == "GET" and "." not in request.path.rsplit("/", 1)[-1]:
        name = frontend_file()
        if name:
            return send_from_directory(ROOT, name)
    if code == 413:
        return error_response("Payload too large", 413)
    return error_response(exc.name, code)


@app.errorhandler(Exception)
def handle_unexpected(exc: Exception) -> Any:
    logger.exception("Unhandled error rid=%s: %s", getattr(g, "request_id", "-"), redact(exc))
    return error_response("Internal server error", 500)


# ---------------------------------------------------------------------------
# Optional boot probes (run in the background so startup is never blocked)
# ---------------------------------------------------------------------------
def run_boot_probes() -> None:
    if not Config.ENABLE_MODEL_BOOT_PROBE:
        return

    logger.info("Running model boot probes")
    seen: Set[Tuple[str, str]] = set()
    for spec in MODE_SPECS.values():
        for candidate in spec.chain:
            key = (candidate.provider, candidate.model)
            if key in seen:
                continue
            seen.add(key)
            if not model_diagnostics.provider_configured(candidate.provider):
                model_diagnostics.record_boot_probe(*key, False, "provider key missing")
                continue
            reason = model_diagnostics.deprecated_reason(*key)
            if reason:
                model_diagnostics.record_boot_probe(*key, False, reason)
                continue
            ok, detail = ai_service.probe_candidate(candidate)
            model_diagnostics.record_boot_probe(*key, ok, detail)
    logger.info("Boot probes finished")


Config.validate()


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    Config.display()
    if Config.ENABLE_MODEL_BOOT_PROBE:
        threading.Thread(target=run_boot_probes, name="eonix-probes", daemon=True).start()

    if Config.IS_PRODUCTION:
        try:
            from waitress import serve

            serve(
                app,
                host="0.0.0.0",
                port=Config.PORT,
                threads=Config.THREADS,
                max_request_body_size=Config.MAX_CONTENT_LENGTH,
            )
        except ImportError:
            logger.warning("waitress is not installed; falling back to the Flask server (pip install waitress)")
            app.run(host="0.0.0.0", port=Config.PORT, debug=False, threaded=True)
    else:
        # Debug server is bound to localhost only: the Werkzeug debugger allows remote code execution.
        app.run(host="127.0.0.1", port=Config.PORT, debug=True)
