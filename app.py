"""
EONIX backend v3.0

Run:
    python app.py                      # uses waitress if installed
    gunicorn -w 1 --threads 16 app:app # single worker only (state is in memory)

requirements.txt:  flask  flask-cors  PyJWT  requests  waitress  itsdangerous

Required in production (environment variables):
    SECRET_KEY, JWT_SECRET            long random strings (else sessions die on restart)
    FRONTEND_URL                      e.g. https://your-app.onrender.com
    GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET
    GEMINI_API_KEY and/or OPENROUTER_API_KEY   (web search and PDFs need Gemini)

Optional:
    ADMIN_EMAILS=you@gmail.com        DATA_FILE=/var/data/eonix.json  (keeps chats across restarts)
    IMAGE_MODEL=<image model id>      switches on EONIX Forge (image creation)
    GROQ_API_KEY + GROQ_MODEL         extra fast model for Swift
    DEEPSEEK_API_KEY + DEEPSEEK_MODEL extra reasoning model for DeepCore
    ENABLE_WEB_SEARCH=false           turn the web search button off
    LANDING_URL + GATE_SECRET         only allow visitors from your landing page (needs eonix_gate.py)
    CORS_EXTRA_ORIGINS, CORS_ALLOW_LOCALHOST
"""
from __future__ import annotations

import atexit
import base64
import binascii
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import threading
import time
import uuid
from collections import OrderedDict, defaultdict, deque
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterable, Iterator, List, Optional, Set, Tuple
from urllib.parse import urlencode

import jwt
import requests
from flask import Flask, Response, g, jsonify, redirect, request, send_from_directory, session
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
    VERSION = "3.0"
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
    MAX_UPLOAD_BYTES = _env_int("MAX_UPLOAD_BYTES", 9 * 1024 * 1024, 1024)  # all files in one message
    MAX_FILES = _env_int("MAX_FILES", 4, 1, 10)
    MAX_FILE_TEXT = _env_int("MAX_FILE_TEXT", 40000, 1000)
    ATTACHMENT_CACHE_MB = _env_int("ATTACHMENT_CACHE_MB", 48, 8, 512)
    MAX_VARIANTS = _env_int("MAX_VARIANTS", 5, 2, 20)
    MAX_SESSIONS_PER_USER = _env_int("MAX_SESSIONS_PER_USER", 200, 1)
    MAX_MESSAGES_PER_SESSION = _env_int("MAX_MESSAGES_PER_SESSION", 1000, 2)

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

    ENABLE_WEB_SEARCH = _env_bool("ENABLE_WEB_SEARCH", True)
    IMAGE_MODEL = _env_str("IMAGE_MODEL")
    GROQ_MODEL = _env_str("GROQ_MODEL")
    DEEPSEEK_MODEL = _env_str("DEEPSEEK_MODEL")
    LANDING_URL = _env_str("LANDING_URL").rstrip("/")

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
        for name in ("GROQ", "DEEPSEEK"):
            if getattr(cls, f"{name}_KEY") and not getattr(cls, f"{name}_MODEL"):
                logger.warning("%s_API_KEY is set but unused until you also set %s_MODEL.", name, name)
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


def _valid_ip(value: str) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def client_ip() -> str:
    # Behind Render the server only sees an internal address, so prefer what the
    # edge network passes on. Cloudflare's header cannot be set by a visitor.
    edge = _valid_ip(request.headers.get("CF-Connecting-IP", ""))
    if edge:
        return str(edge)
    direct = request.remote_addr or "0.0.0.0"
    found = _valid_ip(direct)
    if found is None or found.is_private or found.is_loopback:
        for part in request.headers.get("X-Forwarded-For", "").split(","):
            candidate = _valid_ip(part)
            if candidate and candidate.is_global:
                return str(candidate)
    return direct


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
        return clean.strip()[:max_len]

    @staticmethod
    def title(text: Any) -> str:
        clean = Security.clean_text(text, Config.MAX_SESSION_TITLE)
        clean = Security.HTML_RE.sub("", clean)
        clean = Security.BAD_PROTOCOLS.sub("", clean)
        clean = re.sub(r"\s+", " ", clean).strip()
        return (clean[:56] + "...") if len(clean) > 56 else (clean or "New Conversation")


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


ALLOWED_ASPECT_RATIOS = {"1:1", "3:4", "4:3", "9:16", "16:9"}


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
    tokens: Dict[str, float] = field(default_factory=dict)  # active login id (jti) -> expiry


@dataclass
class SessionDTO:
    id: str
    user_id: str
    title: str = "New Conversation"
    created_at: float = 0.0
    updated_at: float = 0.0
    pinned: bool = False
    archived: bool = False


@dataclass
class MessageDTO:
    id: str
    session_id: str
    role: str
    content: str
    mode: str = "EONIX-prime"
    created_at: float = 0.0
    attachments: List[Dict[str, Any]] = field(default_factory=list)
    error: bool = False  # offline replies are kept out of the model's history
    sources: List[Dict[str, str]] = field(default_factory=list)
    thought: str = ""
    stopped: bool = False
    feedback: str = ""
    lens: str = ""  # set when the reply is a "Second Lens" re-examination
    variants: List[Dict[str, Any]] = field(default_factory=list)
    active: int = 0


# Fields that differ between two versions of the same reply
VARIANT_FIELDS = ("content", "mode", "attachments", "error", "sources", "thought", "stopped", "feedback")


@dataclass(frozen=True)
class ModelCandidate:
    provider: str
    model: str
    max_tokens: int = 4096


@dataclass(frozen=True)
class ModeSpec:
    id: str
    label: str
    description: str
    temperature: float
    style: str
    chain: Tuple[ModelCandidate, ...]


# ---------------------------------------------------------------------------
# Modes (first usable candidate wins, the rest are fallbacks)
# ---------------------------------------------------------------------------
FORGE_MODE = "EONIX-forge"

FLASH = ModelCandidate("gemini", "gemini-3.8-flash", 8192)
LITE = ModelCandidate("gemini", "gemini-3.1-flash-lite", 4096)
ROUTER = ModelCandidate("openrouter", "openrouter/free", 2048)


def _extra(provider: str, model: str) -> Tuple[ModelCandidate, ...]:
    """Optional Groq / DeepSeek model, used only when you name one in the environment."""
    return (ModelCandidate(provider, model, 4096),) if model else ()


def _mode(name: str, description: str, temperature: float, style: str, *chain: ModelCandidate) -> ModeSpec:
    return ModeSpec(f"EONIX-{name.lower()}", f"EONIX {name}", description, temperature, style, chain)


MODE_SPECS: Dict[str, ModeSpec] = {
    spec.id: spec
    for spec in (
        _mode("Prime", "Everyday assistant", 0.65,
              "Give clear, balanced, practical answers.",
              FLASH, ROUTER, LITE),
        _mode("Swift", "Fast and brief", 0.55,
              "Answer first and keep it short. Expand only when asked.",
              *_extra("groq", Config.GROQ_MODEL), LITE, FLASH, ROUTER),
        _mode("DeepCore", "Reasoning, code and analysis", 0.4,
              "Work carefully: test assumptions, show the key reasoning steps, and check code and "
              "arithmetic before answering.",
              *_extra("deepseek", Config.DEEPSEEK_MODEL), FLASH, ROUTER, LITE),
        _mode("Oracle", "Strategy and foresight", 0.6,
              "Look ahead: lay out likely scenarios, risks, signals to watch and a recommended path. "
              "State how uncertain each forecast is.",
              ROUTER, FLASH, LITE),
        _mode("Vision", "Images and documents", 0.4,
              "Examine attached images and documents closely and say what you can and cannot make out.",
              FLASH, ROUTER, LITE),
        _mode("Forge", "Image creation", 0.7, "",
              *((ModelCandidate("gemini", Config.IMAGE_MODEL),) if Config.IMAGE_MODEL else ())),
    )
}
_MODE_LOOKUP = {key.lower(): key for key in MODE_SPECS}

LENSES: Dict[str, str] = {
    "skeptic": "Re-examine your last answer as a sharp sceptic. Point out weak claims, hidden assumptions "
               "and what could be wrong, then give the corrected conclusion.",
    "simple": "Explain your last answer again for someone completely new to the topic, using plain words "
              "and one concrete example.",
    "expert": "Take your last answer deeper, for a specialist: trade-offs, edge cases and details it skipped.",
    "opposite": "Make the strongest fair case against your last answer, then say which view holds up better and why.",
}

LENGTH_STYLES = {
    "concise": "The user prefers concise answers.",
    "detailed": "The user prefers thorough, detailed answers.",
}


def normalize_mode(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        return "EONIX-prime"
    clean = value.strip().lower()
    return _MODE_LOOKUP.get(clean) or _MODE_LOOKUP.get(f"eonix-{clean}") or "EONIX-prime"


# ---------------------------------------------------------------------------
# Uploads
# ---------------------------------------------------------------------------
_THUMB_RE = re.compile(r"^data:image/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+$")


def parse_files(value: Any) -> Tuple[List[Dict[str, Any]], Dict[str, Tuple[str, str]]]:
    """Validate uploaded files. Types are detected from the bytes, never trusted from
    the client. Returns (attachment records, {id: (mime, base64)})."""
    if value in (None, []):
        return [], {}
    if not isinstance(value, list) or len(value) > Config.MAX_FILES:
        raise ValueError(f"Attach at most {Config.MAX_FILES} files")

    records: List[Dict[str, Any]] = []
    blobs: Dict[str, Tuple[str, str]] = {}
    total = 0
    for item in value:
        if not isinstance(item, dict) or not isinstance(item.get("data"), str):
            raise ValueError("Invalid file")
        name = Security.clean_text(item.get("name"), 120) or "file"
        encoded = item["data"]
        if encoded.startswith("data:"):
            encoded = encoded.partition(",")[2]
        if len(encoded) > (Config.MAX_UPLOAD_BYTES * 4) // 3 + 8:
            raise ValueError("Attachments are too large")
        try:
            raw = base64.b64decode(re.sub(r"\s+", "", encoded), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError(f"Could not read {name}") from None
        if not raw:
            raise ValueError(f"{name} is empty")
        total += len(raw)
        if total > Config.MAX_UPLOAD_BYTES:
            raise ValueError(f"Attachments are too large (limit {Config.MAX_UPLOAD_BYTES // 1048576} MB)")

        record: Dict[str, Any] = {"id": new_id("att"), "name": name, "size": len(raw)}
        mime = sniff_image_mime(raw)
        if mime:
            record["kind"] = "image"
            thumb = item.get("thumb")
            if isinstance(thumb, str) and len(thumb) <= 60000 and _THUMB_RE.match(thumb):
                record["thumb"] = thumb
        elif raw.startswith(b"%PDF-"):
            mime, record["kind"] = "application/pdf", "pdf"
        else:
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                text = "\x00"
            if "\x00" in text:
                raise ValueError(f"{name}: unsupported type (use images, PDF, or text/code files)")
            mime, record["kind"] = "text/plain", "text"
            record["text"] = text[: Config.MAX_FILE_TEXT]
        record["mime"] = mime
        records.append(record)
        if record["kind"] != "text":
            blobs[record["id"]] = (mime, base64.b64encode(raw).decode("ascii"))
    return records, blobs


class BlobCache:
    """Recent image/PDF bytes, kept so follow-up questions can see them. Bounded, in memory."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.size = 0
        self.items: "OrderedDict[str, Tuple[str, str]]" = OrderedDict()
        self.lock = threading.Lock()

    def put(self, blobs: Dict[str, Tuple[str, str]]) -> None:
        with self.lock:
            for key, value in blobs.items():
                self.items[key] = value
                self.size += len(value[1])
            while self.size > self.limit and self.items:
                _, old = self.items.popitem(last=False)
                self.size -= len(old[1])

    def get(self, key: str) -> Optional[Tuple[str, str]]:
        with self.lock:
            return self.items.get(key)


blob_cache = BlobCache(Config.ATTACHMENT_CACHE_MB * 1024 * 1024)


# ---------------------------------------------------------------------------
# Model diagnostics + circuit breaker
# ---------------------------------------------------------------------------
class ModelDiagnostics:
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
        if provider == "gemini":
            return bool(Config.GEMINI_KEY)
        if provider == "openrouter":
            return bool(Config.OPENROUTER_KEY)
        return False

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
        with self._lock:
            last_error = self._last_errors.get(key)
            boot_probe = self._boot_probe.get(key)
            cooldown = max(self._cooldown_until.get(key, 0.0) - unix_now(), 0.0)
        return {
            "provider": candidate.provider,
            "model": candidate.model,
            "configured": self.provider_configured(candidate.provider),
            "cooldown_seconds": round(cooldown, 1),
            "last_error": last_error,
            "boot_probe": boot_probe,
        }

    def mode_available(self, mode_id: str) -> bool:
        return any(self.provider_configured(cand.provider) for cand in MODE_SPECS[mode_id].chain)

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
    """One running AI request per user, with a switch the Stop button can flip."""

    def __init__(self) -> None:
        self._active: Dict[str, threading.Event] = {}
        self._lock = threading.Lock()

    def acquire(self, key: str) -> Optional[threading.Event]:
        with self._lock:
            if key in self._active:
                return None
            self._active[key] = threading.Event()
            return self._active[key]

    def release(self, key: str, event: Optional[threading.Event] = None) -> None:
        with self._lock:
            if event is None or self._active.get(key) is event:
                self._active.pop(key, None)

    def stop(self, key: str) -> None:
        with self._lock:
            if key in self._active:
                self._active[key].set()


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
                id=new_id("ses"), user_id=user_id, title=Security.title(title), created_at=now, updated_at=now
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
        return sorted(sessions, key=lambda item: (item.pinned, item.updated_at), reverse=True)

    def update_session(
        self,
        session_obj: SessionDTO,
        title: Optional[str] = None,
        pinned: Optional[bool] = None,
        archived: Optional[bool] = None,
    ) -> None:
        with self.lock:
            if title is not None:
                session_obj.title = Security.title(title)
            if pinned is not None:
                session_obj.pinned = pinned
            if archived is not None:
                session_obj.archived = archived
            self._dirty = True

    def delete_session(self, session_id: str, user_id: str) -> bool:
        with self.lock:
            if not self.get_session(session_id, user_id):
                return False
            self.sessions.pop(session_id, None)
            self.messages.pop(session_id, None)
            self.user_sessions[user_id].remove(session_id)
            self._dirty = True
            return True

    def delete_all_sessions(self, user_id: str) -> int:
        with self.lock:
            ids = list(self.user_sessions.get(user_id, []))
            for session_id in ids:
                self.delete_session(session_id, user_id)
            return len(ids)

    # -- messages ----------------------------------------------------------------
    def add_message(self, session_id: str, role: str, content: str, mode: str = "EONIX-prime",
                    **extra: Any) -> MessageDTO:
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
                **extra,
            )
            self.messages[session_id].append(message)
            self.sessions[session_id].updated_at = now
            self._dirty = True
            return message

    def get_messages(self, session_id: str) -> List[MessageDTO]:
        with self.lock:
            return list(self.messages.get(session_id, []))

    def get_message(self, session_id: str, message_id: str) -> Optional[MessageDTO]:
        return next((m for m in self.get_messages(session_id) if m.id == message_id), None)

    def truncate_from(self, session_id: str, message_id: str) -> None:
        """Remove a message and everything after it (used when a prompt is edited)."""
        with self.lock:
            messages = self.messages.get(session_id, [])
            for index, message in enumerate(messages):
                if message.id == message_id:
                    del messages[index:]
                    self._dirty = True
                    return

    def add_variant(self, message: MessageDTO, **values: Any) -> None:
        """Store a regenerated reply next to the earlier one(s) and make it active."""
        with self.lock:
            if not message.variants:
                message.variants = [{name: getattr(message, name) for name in VARIANT_FIELDS}]
            else:  # keep feedback given on the version being left
                message.variants[message.active]["feedback"] = message.feedback
            variant = {name: getattr(MessageDTO("", "", "", ""), name) for name in VARIANT_FIELDS}
            variant.update(values)
            message.variants.append(variant)
            del message.variants[: -Config.MAX_VARIANTS]
            self._activate(message, len(message.variants) - 1)
            session_obj = self.sessions.get(message.session_id)
            if session_obj:
                session_obj.updated_at = unix_now()

    def set_variant(self, message: MessageDTO, index: int) -> bool:
        with self.lock:
            if not 0 <= index < len(message.variants):
                return False
            message.variants[message.active]["feedback"] = message.feedback
            self._activate(message, index)
            return True

    def _activate(self, message: MessageDTO, index: int) -> None:
        message.active = index
        for name, value in message.variants[index].items():
            if name in VARIANT_FIELDS:
                setattr(message, name, value)
        self._dirty = True

    def set_feedback(self, message: MessageDTO, rating: str) -> None:
        with self.lock:
            message.feedback = rating
            self._dirty = True

    def feedback_totals(self) -> Dict[str, int]:
        with self.lock:
            totals = {"up": 0, "down": 0}
            for messages in self.messages.values():
                for message in messages:
                    if message.feedback in totals:
                        totals[message.feedback] += 1
            return totals

    def search(self, user_id: str, query: str, limit: int = 20) -> List[Dict[str, Any]]:
        needle = query.casefold()
        results: List[Dict[str, Any]] = []
        for session_obj in self.get_user_sessions(user_id):
            snippet = ""
            for message in self.get_messages(session_obj.id):
                at = message.content.casefold().find(needle)
                if at >= 0:
                    start = max(at - 40, 0)
                    snippet = ("…" if start else "") + message.content[start:at + len(needle) + 80]
                    break
            if snippet or needle in session_obj.title.casefold():
                results.append({"id": session_obj.id, "title": session_obj.title, "snippet": snippet})
                if len(results) >= limit:
                    break
        return results

    def import_sessions(self, user_id: str, conversations: List[Any]) -> int:
        """Restore conversations from an EONIX export. Only plain text is accepted."""
        imported = 0
        for raw in conversations[: Config.MAX_SESSIONS_PER_USER]:
            if not isinstance(raw, dict) or not isinstance(raw.get("messages"), list):
                continue
            rows = [
                m for m in raw["messages"][: Config.MAX_MESSAGES_PER_SESSION]
                if isinstance(m, dict) and m.get("role") in ("user", "assistant") and as_str(m.get("content")).strip()
            ]
            if not rows:
                continue
            try:
                session_obj = self.create_session(user_id, as_str(raw.get("title")))
            except LimitError:
                break
            for row in rows:
                self.add_message(session_obj.id, row["role"], row["content"], as_str(row.get("mode")))
            imported += 1
        return imported

    # -- optional persistence --------------------------------------------------
    def _snapshot(self) -> Dict[str, Any]:
        # tokens holds login ids and expiry times only (not usable tokens), so
        # people stay signed in after a restart.
        users = [asdict(user) for user in self.users.values()]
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
# AI service (every reply is streamed; fallbacks happen before the first word)
# ---------------------------------------------------------------------------
class ProviderError(Exception):
    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


class ProviderUnavailable(ProviderError):
    pass


Event = Tuple[str, Any]  # ("delta"|"thought"|"sources"|"notice"|"reset", payload)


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
            "Be accurate, direct, professional, cheery, cute, happy and useful. Structure answers clearly "
            "with Markdown when it helps, and put code in fenced blocks with a language tag. "
            "If something is uncertain, say so. Do not mention private provider routing, "
            "API keys, or internal model names unless the operator explicitly asks for backend diagnostics."
        )

    # -- prompt building -------------------------------------------------------
    def build_system(self, mode_id: str, profile: Any) -> str:
        parts = [
            self.system_prompt,
            MODE_SPECS[mode_id].style,
            f"Today's date is {datetime.now(timezone.utc):%Y-%m-%d}.",
        ]
        profile = profile if isinstance(profile, dict) else {}
        notes = []
        for label, key, limit in (("Call them", "name", 60), ("About them", "about", 800),
                                  ("How they want replies", "instructions", 1500)):
            value = Security.clean_text(profile.get(key), limit)
            if value:
                notes.append(f"{label}: {value}")
        memories = profile.get("memories")
        if isinstance(memories, list):
            for memory in memories[:40]:
                value = Security.clean_text(memory, 300)
                if value:
                    notes.append(f"Remember: {value}")
        length = LENGTH_STYLES.get(as_str(profile.get("length")))
        if length:
            notes.append(length)
        if notes:
            parts.append("Preferences the user saved (follow them unless unsafe):\n" + "\n".join(notes))
        return " ".join(p for p in parts if p)

    def build_turns(self, history: List[MessageDTO]) -> List[Dict[str, Any]]:
        """Recent messages as provider-neutral turns, newest kept within a size budget."""
        usable = [m for m in history if m.role in ("user", "assistant") and not m.error and not m.lens]
        usable = usable[-max(Config.MAX_HISTORY_MESSAGES, 1):]
        budget = Config.MAX_HISTORY_CHARS
        turns: List[Dict[str, Any]] = []
        files_left = Config.MAX_FILES
        for index, item in enumerate(reversed(usable)):
            text = item.content
            files = []
            for att in item.attachments if item.role == "user" else []:
                if att.get("kind") == "text":
                    text += f"\n\n--- File: {att.get('name')} ---\n{att.get('text', '')}"
                    continue
                blob = blob_cache.get(att.get("id", ""))
                if blob and files_left:
                    files_left -= 1
                    files.append({"mime": blob[0], "data": blob[1]})
                else:
                    text += f"\n[Earlier attachment {att.get('name')} is no longer available]"
            budget -= len(text)
            if budget < 0 and index:  # the newest turn is always sent
                break
            turns.append({"role": item.role, "text": text, "files": files})
        turns.reverse()
        return turns

    # -- public API ------------------------------------------------------------
    def stream(self, mode_id: str, system: str, turns: List[Dict[str, Any]], web: bool = False,
               reasoning: bool = False) -> Iterator[Event]:
        """Try each model of the mode in turn until one starts answering."""
        spec = MODE_SPECS[mode_id]
        has_pdf = any(f["mime"] == "application/pdf" for t in turns for f in t["files"])
        candidates = self.usable(spec.chain)
        if has_pdf:
            candidates = [c for c in candidates if c.provider == "gemini"]
        elif web:  # only Gemini can search, so try it first
            candidates = sorted(candidates, key=lambda c: c.provider != "gemini")
        deadline = unix_now() + Config.GENERATE_DEADLINE

        for cand in candidates:
            extras_options = [(web, reasoning)]
            if (web or reasoning) and cand.provider == "gemini":
                extras_options.append((False, False))  # retry plain if the extras are refused
            for use_web, use_reasoning in extras_options:
                if unix_now() >= deadline:
                    raise ProviderUnavailable("deadline reached")
                answered = False
                try:
                    if web and not (use_web and cand.provider == "gemini"):
                        yield "notice", "Web search is unavailable right now, so this answer uses model knowledge only."
                    call = self._gemini if cand.provider == "gemini" else self._openai
                    for event in call(cand, system, turns, spec.temperature, use_web, use_reasoning, deadline):
                        answered = answered or event[0] == "delta"
                        yield event
                    if not answered:
                        raise ProviderError("empty result")
                    model_diagnostics.record_success(cand.provider, cand.model)
                    return
                except (ProviderError, requests.RequestException, ValueError) as exc:
                    refused = (use_web or use_reasoning) and 400 <= getattr(exc, "status", 0) < 500
                    if not refused:
                        model_diagnostics.record_failure(cand.provider, cand.model, exc)
                    logger.warning("Candidate failed mode=%s model=%s error=%s", mode_id, cand.model, redact(exc))
                    if answered:
                        raise ProviderError("The reply was cut off. Regenerate to try again.") from None
                    yield "reset", None
                    if not refused:
                        break
        raise ProviderUnavailable("all candidates failed")

    @staticmethod
    def usable(chain: Iterable[ModelCandidate]) -> List[ModelCandidate]:
        configured = [c for c in chain if model_diagnostics.provider_configured(c.provider)]
        healthy = [c for c in configured if not model_diagnostics.in_cooldown(c.provider, c.model)]
        # If every candidate is cooling down, still try them rather than failing instantly.
        return healthy or configured

    def create_image(self, prompt: str, aspect_ratio: str = "1:1") -> str:
        ratio = aspect_ratio if aspect_ratio in ALLOWED_ASPECT_RATIOS else "1:1"
        for cand in self.usable(MODE_SPECS[FORGE_MODE].chain):
            try:
                url = self._image(cand.model, prompt[:1800], ratio)
                model_diagnostics.record_success(cand.provider, cand.model)
                return url
            except (ProviderError, requests.RequestException) as exc:
                model_diagnostics.record_failure(cand.provider, cand.model, exc)
                logger.warning("Image model failed model=%s error=%s", cand.model, redact(exc))
        raise ProviderUnavailable("EONIX Forge could not create that image right now.")

    def probe_candidate(self, candidate: ModelCandidate) -> Tuple[bool, str]:
        try:
            turns = [{"role": "user", "text": "Reply with the word READY.", "files": []}]
            call = self._gemini if candidate.provider == "gemini" else self._openai
            events = call(candidate, "", turns, 0.2, False, False, unix_now() + Config.MODEL_PROBE_TIMEOUT)
            return any(kind == "delta" for kind, _ in events), "text probe"
        except Exception as exc:
            return False, redact(exc)

    # -- HTTP plumbing ---------------------------------------------------------
    def _post(self, url: str, payload: Dict[str, Any], headers: Dict[str, str], timeout: float,
              stream: bool = False) -> requests.Response:
        try:
            response = self.http.post(
                url,
                json=payload,
                headers={"Content-Type": "application/json", **headers},
                timeout=(Config.CONNECT_TIMEOUT, timeout),
                stream=stream,
            )
        except requests.RequestException as exc:
            raise ProviderError(f"network error: {redact(exc)}") from None
        if response.status_code >= 400:
            data = safe_json(response)
            err = data.get("error")
            message = err.get("message") if isinstance(err, dict) else err
            response.close()
            raise ProviderError(f"HTTP {response.status_code}: {redact(message or 'request failed')}",
                                response.status_code)
        return response

    def _sse(self, response: requests.Response, deadline: float) -> Iterator[Dict[str, Any]]:
        with response:
            for line in response.iter_lines(chunk_size=None):
                if unix_now() > deadline:
                    raise ProviderError("deadline reached")
                if not line.startswith(b"data:"):
                    continue
                payload = line[5:].strip()
                if payload == b"[DONE]":
                    return
                data = json.loads(payload.decode("utf-8", "replace"))
                if not isinstance(data, dict):
                    continue
                if data.get("error"):
                    raise ProviderError(redact(data["error"]))
                yield data

    def _timeout(self, deadline: float) -> float:
        return max(5.0, min(Config.REQUEST_TIMEOUT, deadline - unix_now()))

    # -- providers -------------------------------------------------------------
    def _gemini(self, cand: ModelCandidate, system: str, turns: List[Dict[str, Any]], temperature: float,
                web: bool, reasoning: bool, deadline: float) -> Iterator[Event]:
        contents = []
        for turn in turns:
            parts: List[Dict[str, Any]] = [{"text": turn["text"]}]
            parts += [{"inline_data": {"mime_type": f["mime"], "data": f["data"]}} for f in turn["files"]]
            contents.append({"role": "model" if turn["role"] == "assistant" else "user", "parts": parts})
        payload: Dict[str, Any] = {
            "contents": contents,
            "generationConfig": {"temperature": temperature, "maxOutputTokens": cand.max_tokens},
        }
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        if web:
            payload["tools"] = [{"google_search": {}}]
        if reasoning:
            payload["generationConfig"]["thinkingConfig"] = {"includeThoughts": True}

        # The API key goes in a header, never in the URL, so it cannot leak through logs.
        response = self._post(
            f"{Config.GEMINI_BASE}/models/{cand.model}:streamGenerateContent?alt=sse",
            payload, {"x-goog-api-key": Config.GEMINI_KEY or ""}, self._timeout(deadline), stream=True,
        )
        seen: Set[str] = set()
        sources: List[Dict[str, str]] = []
        for data in self._sse(response, deadline):
            candidate = (data.get("candidates") or [{}])[0] or {}
            for part in (candidate.get("content") or {}).get("parts") or []:
                if isinstance(part, dict) and part.get("text"):
                    yield ("thought" if part.get("thought") else "delta"), part["text"]
            found = False
            for chunk in (candidate.get("groundingMetadata") or {}).get("groundingChunks") or []:
                web_ref = chunk.get("web") or {}
                uri = as_str(web_ref.get("uri"))
                if uri.startswith(("https://", "http://")) and uri not in seen and len(sources) < 10:
                    seen.add(uri)
                    sources.append({"url": uri, "title": as_str(web_ref.get("title"))[:160] or uri[:80]})
                    found = True
            if found:
                yield "sources", list(sources)

    def _openai(self, cand: ModelCandidate, system: str, turns: List[Dict[str, Any]], temperature: float,
                web: bool, reasoning: bool, deadline: float) -> Iterator[Event]:
        base, key, headers = {
            "deepseek": (Config.DEEPSEEK_BASE, Config.DEEPSEEK_KEY, {}),
            "groq": (Config.GROQ_BASE, Config.GROQ_KEY, {}),
            "openrouter": (Config.OPENROUTER_BASE, Config.OPENROUTER_KEY,
                           {"HTTP-Referer": Config.FRONTEND_URL, "X-Title": Config.APP_NAME}),
        }[cand.provider]
        messages: List[Dict[str, Any]] = [{"role": "system", "content": system}] if system else []
        for turn in turns:
            images = [f for f in turn["files"] if f["mime"].startswith("image/")]
            content: Any = turn["text"]
            if images:
                content = [{"type": "text", "text": turn["text"]}] + [
                    {"type": "image_url", "image_url": {"url": f"data:{f['mime']};base64,{f['data']}"}}
                    for f in images
                ]
            messages.append({"role": turn["role"], "content": content})
        response = self._post(
            f"{base}/chat/completions",
            {"model": cand.model, "messages": messages, "max_tokens": cand.max_tokens,
             "temperature": temperature, "stream": True},
            {"Authorization": f"Bearer {key}", **headers}, self._timeout(deadline), stream=True,
        )
        for data in self._sse(response, deadline):
            delta = ((data.get("choices") or [{}])[0] or {}).get("delta") or {}
            thought = delta.get("reasoning") or delta.get("reasoning_content")
            if reasoning and isinstance(thought, str) and thought:
                yield "thought", thought
            if isinstance(delta.get("content"), str) and delta["content"]:
                yield "delta", delta["content"]

    def _image(self, model: str, prompt: str, ratio: str) -> str:
        headers = {"x-goog-api-key": Config.GEMINI_KEY or ""}
        if model.startswith("imagen"):
            data = safe_json(self._post(
                f"{Config.GEMINI_BASE}/models/{model}:predict",
                {"instances": [{"prompt": prompt}],
                 "parameters": {"sampleCount": 1, "aspectRatio": ratio, "personGeneration": "allow_adult"}},
                headers, Config.IMAGE_REQUEST_TIMEOUT,
            ))
            first = (data.get("predictions") or [{}])[0] or {}
            encoded, mime = first.get("bytesBase64Encoded"), "image/png"
        else:
            data = safe_json(self._post(
                f"{Config.GEMINI_BASE}/models/{model}:generateContent",
                {"contents": [{"role": "user", "parts": [{"text": prompt}]}],
                 "generationConfig": {"responseModalities": ["TEXT", "IMAGE"],
                                      "imageConfig": {"aspectRatio": ratio}}},
                headers, Config.IMAGE_REQUEST_TIMEOUT,
            ))
            parts = (((data.get("candidates") or [{}])[0] or {}).get("content") or {}).get("parts") or []
            inline = next((p.get("inlineData") or p.get("inline_data") for p in parts
                           if isinstance(p, dict) and (p.get("inlineData") or p.get("inline_data"))), {})
            encoded = inline.get("data")
            mime = inline.get("mimeType") or inline.get("mime_type") or "image/png"
        if not encoded or mime not in ("image/png", "image/jpeg", "image/webp"):
            raise ProviderError("provider returned no image")
        return f"data:{mime};base64,{encoded}"


ai_service = AIService()


# ---------------------------------------------------------------------------
# Flask app
# ---------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parent
FRONTEND_FILES = ("index.html", "jarvis-enterprise-v5.html")
STARTED_AT = unix_now()

# Only ./static is exposed as static files, never the project folder itself.
app = Flask(__name__, static_folder=str(ROOT / "static"), static_url_path="/static")
app.secret_key = Config.SECRET_KEY
app.config.update(
    SECRET_KEY=Config.SECRET_KEY,
    MAX_CONTENT_LENGTH=Config.MAX_CONTENT_LENGTH,
    SESSION_COOKIE_SECURE=Config.SESSION_COOKIE_SECURE,
    SESSION_COOKIE_HTTPONLY=Config.SESSION_COOKIE_HTTPONLY,
    SESSION_COOKIE_SAMESITE=Config.SESSION_COOKIE_SAMESITE,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=Config.JWT_EXPIRY_HOURS),
)
if Config.PROXY_HOPS:
    app.wsgi_app = ProxyFix(  # type: ignore[assignment]
        app.wsgi_app, x_for=Config.PROXY_HOPS, x_proto=Config.PROXY_HOPS, x_host=Config.PROXY_HOPS
    )
CORS(app, origins=Config.cors_origins(), supports_credentials=True)

# Optional access gate: only visitors sent by the landing page get in (see eonix_gate.py)
if Config.LANDING_URL:
    try:
        from eonix_gate import init_gate

        init_gate(app)
        logger.info("Access gate on: visitors must come from %s", Config.LANDING_URL)
    except ImportError:
        raise RuntimeError("LANDING_URL is set but eonix_gate.py is missing next to app.py") from None

API_PREFIX = "/EONIX/"


@app.before_request
def before_request() -> Any:
    g.started = time.perf_counter()
    g.request_id = uuid.uuid4().hex[:12]
    # Cookie sign-in needs a same-origin check on anything that changes data.
    origin = request.headers.get("Origin")
    if (origin and request.method in ("POST", "PATCH", "DELETE") and request.path.startswith(API_PREFIX)
            and not request.headers.get("Authorization")
            and origin not in {request.host_url.rstrip("/"), *Config.cors_origins()}):
        return error_response("Cross-site request blocked", 403)
    return None


@app.after_request
def after_request(response: Any) -> Any:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(self), geolocation=()"
    response.headers["X-Request-ID"] = getattr(g, "request_id", "-")
    if Config.IS_PRODUCTION and request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.path.startswith((API_PREFIX, "/login")):
        response.headers.setdefault("Cache-Control", "no-store")
    if request.path != "/health":
        elapsed_ms = (time.perf_counter() - getattr(g, "started", time.perf_counter())) * 1000
        logger.info("%s %s -> %s %.0fms rid=%s", request.method, request.path, response.status_code,
                    elapsed_ms, getattr(g, "request_id", "-"))
    return response


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------
def serialize_user(user: UserDTO) -> Dict[str, Any]:
    return {"id": user.id, "name": user.display_name, "email": user.email, "avatar": user.avatar_url,
            "is_admin": user.is_admin}


def serialize_session(session_obj: SessionDTO) -> Dict[str, Any]:
    data = asdict(session_obj)
    data.pop("user_id")
    data["created_at"] = iso_from_ts(session_obj.created_at)
    data["updated_at"] = iso_from_ts(session_obj.updated_at)
    return data


def serialize_message(message: MessageDTO) -> Dict[str, Any]:
    data = asdict(message)
    data.pop("session_id")
    data["versions"] = len(data.pop("variants"))
    data["attachments"] = [{k: v for k, v in a.items() if k != "text"} for a in data["attachments"]]
    data["created_at"] = iso_from_ts(message.created_at)
    return data


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------
def current_user_from_token() -> Optional[UserDTO]:
    payload = JWTService.verify(JWTService.from_request())
    if not payload:
        return None
    user = storage.get_user(as_str(payload.get("user_id")))
    if not user or not storage.token_is_active(user.id, as_str(payload.get("jti"))):
        return None
    return user


def start_login(user: UserDTO) -> None:
    token, jti, expires = JWTService.create(user)
    storage.register_token(user.id, jti, expires)
    session.clear()  # new session on login prevents session fixation
    session.permanent = True
    session["session_token"] = token  # HttpOnly cookie; the token never appears in a URL
    log_activity("sign-in", user)


def login_required(fn: Callable) -> Callable:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = current_user_from_token()
        if not user:
            return error_response("Authentication required", 401)
        g.user = user
        return fn(*args, **kwargs)

    return wrapper


def conversation_required(fn: Callable) -> Callable:
    """Signed in *and* the conversation in the URL belongs to this user."""

    @wraps(fn)
    @login_required
    def wrapper(session_id: str, **kwargs: Any) -> Any:
        session_obj = storage.get_session(session_id, g.user.id)
        if not session_obj:
            return error_response("Conversation not found", 404)
        return fn(session_obj, **kwargs)

    return wrapper


def limit_or_429(key: str, limit: int, window: int) -> Optional[Any]:
    allowed, _, reset = rate_limiter.check(key, limit, window)
    if allowed:
        return None
    retry_after = max(reset - unix_now(), 0)
    response = jsonify({"success": False, "error": "Too many requests. Wait a moment and try again.",
                        "retry_after": round(retry_after, 2)})
    response.status_code = 429
    response.headers["Retry-After"] = str(max(1, math.ceil(retry_after)))
    return response


def ip_limited(name: str) -> bool:
    allowed, _, _ = rate_limiter.check(f"{name}:{client_ip()}", Config.RATE_LIMIT_AUTH, Config.RATE_LIMIT_WINDOW)
    return not allowed


def frontend_redirect(**params: str) -> Any:
    return redirect(f"{Config.FRONTEND_URL}?{urlencode(params)}" if params else Config.FRONTEND_URL)


# ---------------------------------------------------------------------------
# Routes: app shell and health
# ---------------------------------------------------------------------------
def frontend_file() -> Optional[str]:
    return next((name for name in FRONTEND_FILES if (ROOT / name).is_file()), None)


@app.get("/")
def index() -> Any:
    name = frontend_file()
    if not name:
        return jsonify({"success": True, "service": Config.APP_NAME, "version": Config.VERSION})
    response = send_from_directory(ROOT, name)
    response.headers["Cache-Control"] = "no-cache"
    return response


APP_ICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><rect width="40" height="40" rx="9" fill="#09090B"/>'
    '<path fill="#ff3350" d="M9 7H37L32 13H4Z"/><path fill="#fff" d="M8 17H29L25 23H4Z"/>'
    '<path fill="#C8102E" d="M8 27H36L31 33H3Z"/></svg>'
)


@app.get("/icon.svg")
def icon() -> Any:
    return Response(APP_ICON, mimetype="image/svg+xml")


@app.get("/manifest.webmanifest")
def manifest() -> Any:
    response = jsonify({
        "name": "EONIX", "short_name": "EONIX", "start_url": "/", "display": "standalone",
        "background_color": "#09090B", "theme_color": "#09090B",
        "icons": [{"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"}],
    })
    response.mimetype = "application/manifest+json"
    return response


@app.get("/health")
def health() -> Any:
    return jsonify({"success": True, "status": "healthy", "version": Config.VERSION,
                    "uptime_seconds": int(unix_now() - STARTED_AT)})


@app.get("/EONIX/capabilities")
def capabilities() -> Any:
    return jsonify({
        "success": True,
        "modes": [
            {"id": s.id, "description": s.description, "available": model_diagnostics.mode_available(s.id)}
            for s in MODE_SPECS.values()
        ],
        "web_search": bool(Config.GEMINI_KEY and Config.ENABLE_WEB_SEARCH),
        "max_files": Config.MAX_FILES,
        "max_upload_bytes": Config.MAX_UPLOAD_BYTES,
        "max_message_length": Config.MAX_MESSAGE_LENGTH,
    })


@app.get("/EONIX/diagnostics")
@login_required
def diagnostics() -> Any:
    if not g.user.is_admin:
        return error_response("Admin access required", 403)
    return jsonify({"success": True, **model_diagnostics.all_modes_report(), "feedback": storage.feedback_totals()})


# ---------------------------------------------------------------------------
# Auth: Google OAuth
# ---------------------------------------------------------------------------
@app.get("/EONIX/sign-in")
def google_login() -> Any:
    if ip_limited("auth"):
        return frontend_redirect(error="Too many attempts, try again soon")

    if Config.ENVIRONMENT == "development" and Config.ALLOW_DEV_LOGIN and not Config.GOOGLE_CLIENT_ID:
        start_login(storage.create_or_update_user(None, "operator@EONIX.local", "Operator"))
        return frontend_redirect()

    if not (Config.GOOGLE_CLIENT_ID and Config.GOOGLE_CLIENT_SECRET):
        return frontend_redirect(error="OAuth not configured")

    state = secrets.token_urlsafe(32)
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

# ---------------------------------------------------------------------------
# Activity log: who entered EONIX and when
# ---------------------------------------------------------------------------
# Recent entries stay in memory for the admin page. If LOG_ENDPOINT is set
# (the Google Apps Script link) every entry is also sent there, so the record
# survives Render restarts. LOG_KEY must match the key inside that script.
ACTIVITY: Deque[Dict[str, Any]] = deque(maxlen=500)
_last_open: Dict[str, float] = {}
_log_lock = threading.Lock()


def _send_log(entry: Dict[str, Any]) -> None:
    url = os.environ.get("LOG_ENDPOINT", "").strip()
    if not url:
        logger.warning("Activity log is not being sent to the sheet: LOG_ENDPOINT is not set in Render.")
        return
    body = dict(entry, key=os.environ.get("LOG_KEY", ""))
    try:
        reply = requests.post(url, data=body, timeout=20)
        if reply.status_code != 200:
            logger.warning("Activity log: the Google script answered HTTP %s. Check that it is deployed for Anyone.", reply.status_code)
        elif '"ok":true' not in reply.text.replace(" ", ""):
            logger.warning("Activity log: the sheet rejected the entry. LOG_KEY here must match LOG_KEY in the script, and the script needs a New version deployed.")
    except requests.RequestException as exc:
        logger.warning("Activity log could not be sent: %s", exc.__class__.__name__)


def log_activity(kind: str, user: Optional[UserDTO] = None) -> None:
    entry = {
        "kind": kind,
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "name": user.display_name if user else "",
        "email": user.email if user else "",
        "ip": client_ip(),
        "agent": (request.headers.get("User-Agent") or "")[:160],
    }
    with _log_lock:
        ACTIVITY.append(entry)
    logger.info("ACTIVITY %s %s %s", kind, entry["email"] or "-", entry["ip"])
    threading.Thread(target=_send_log, args=(entry,), daemon=True).start()


def log_open(user: UserDTO) -> None:
    """One 'open' entry per person per 30 minutes, so refreshes do not flood the log."""
    now = time.time()
    with _log_lock:
        if now - _last_open.get(user.id, 0) < 1800:
            return
        _last_open[user.id] = now
    log_activity("open", user)


@app.get("/EONIX/activity")
@login_required
def activity() -> Any:
    if not g.user.is_admin:
        return error_response("Admin only", 403)
    with _log_lock:
        rows = list(ACTIVITY)[::-1]
    return jsonify({"success": True, "activity": rows})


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
        start_login(user)
        return frontend_redirect()
    except PermissionError as exc:
        logger.warning("OAuth account conflict: %s", exc)
        return frontend_redirect(error="Account conflict")
    except Exception as exc:
        logger.error("OAuth failed: %s", redact(exc))
        return frontend_redirect(error="Auth failed")


@app.post("/EONIX/sign-out")
def logout() -> Any:
    for token in {JWTService.from_request(), session.get("session_token")}:
        payload = JWTService.verify(token)
        if payload:
            storage.revoke_token(as_str(payload.get("user_id")), as_str(payload.get("jti")))
    session.clear()
    return jsonify({"success": True})


@app.get("/EONIX/me")
def me() -> Any:
    user = current_user_from_token()
    if not user:
        return error_response("Not authenticated", 401)
    log_open(user)
    return jsonify({"success": True, "user": serialize_user(user)})


# ---------------------------------------------------------------------------
# Conversations
# ---------------------------------------------------------------------------
@app.get("/EONIX/conversations")
@login_required
def list_conversations() -> Any:
    limited = limit_or_429(f"sessions:{g.user.id}", Config.RATE_LIMIT_SESSIONS, Config.RATE_LIMIT_WINDOW)
    if limited:
        return limited
    sessions = [serialize_session(item) for item in storage.get_user_sessions(g.user.id)]
    return jsonify({"success": True, "conversations": sessions})


@app.post("/EONIX/conversations")
@login_required
def create_conversation() -> Any:
    limited = limit_or_429(f"sessions:{g.user.id}", Config.RATE_LIMIT_SESSIONS, Config.RATE_LIMIT_WINDOW)
    if limited:
        return limited
    try:
        session_obj = storage.create_session(g.user.id, as_str(json_body().get("title")) or "New Conversation")
    except LimitError as exc:
        return error_response(str(exc), 409)
    return jsonify({"success": True, "conversation": serialize_session(session_obj)})


@app.delete("/EONIX/conversations")
@login_required
def delete_all_conversations() -> Any:
    return jsonify({"success": True, "deleted": storage.delete_all_sessions(g.user.id)})


@app.get("/EONIX/conversations/<session_id>")
@conversation_required
def get_conversation(session_obj: SessionDTO) -> Any:
    messages = [serialize_message(item) for item in storage.get_messages(session_obj.id)]
    return jsonify({"success": True, "conversation": serialize_session(session_obj), "messages": messages})


@app.patch("/EONIX/conversations/<session_id>")
@conversation_required
def update_conversation(session_obj: SessionDTO) -> Any:
    data = json_body()
    storage.update_session(
        session_obj,
        title=as_str(data.get("title")) if as_str(data.get("title")).strip() else None,
        pinned=data["pinned"] if isinstance(data.get("pinned"), bool) else None,
        archived=data["archived"] if isinstance(data.get("archived"), bool) else None,
    )
    return jsonify({"success": True, "conversation": serialize_session(session_obj)})


@app.delete("/EONIX/conversations/<session_id>")
@conversation_required
def delete_conversation(session_obj: SessionDTO) -> Any:
    storage.delete_session(session_obj.id, session_obj.user_id)
    return jsonify({"success": True})


@app.post("/EONIX/conversations/<session_id>/messages/<message_id>/feedback")
@conversation_required
def message_feedback(session_obj: SessionDTO, message_id: str) -> Any:
    message = storage.get_message(session_obj.id, message_id)
    if not message or message.role != "assistant":
        return error_response("Message not found", 404)
    rating = as_str(json_body().get("rating"))
    storage.set_feedback(message, rating if rating in ("up", "down") else "")
    return jsonify({"success": True, "message": serialize_message(message)})


@app.post("/EONIX/conversations/<session_id>/messages/<message_id>/version")
@conversation_required
def message_version(session_obj: SessionDTO, message_id: str) -> Any:
    message = storage.get_message(session_obj.id, message_id)
    index = json_body().get("index")
    if not message or not isinstance(index, int) or not storage.set_variant(message, index):
        return error_response("Version not found", 404)
    return jsonify({"success": True, "message": serialize_message(message)})


@app.get("/EONIX/search")
@login_required
def search_conversations() -> Any:
    query = Security.clean_text(request.args.get("q"), 100)
    results = storage.search(g.user.id, query) if query else []
    return jsonify({"success": True, "results": results})


@app.get("/EONIX/export")
@login_required
def export_conversations() -> Any:
    conversations = [
        {**serialize_session(s), "messages": [serialize_message(m) for m in storage.get_messages(s.id)]}
        for s in storage.get_user_sessions(g.user.id)
    ]
    return jsonify({"success": True, "app": Config.APP_NAME, "exported_at": iso_now(), "conversations": conversations})


@app.post("/EONIX/import")
@login_required
def import_conversations() -> Any:
    limited = limit_or_429(f"import:{g.user.id}", 5, Config.RATE_LIMIT_WINDOW)
    if limited:
        return limited
    conversations = json_body().get("conversations")
    if not isinstance(conversations, list):
        return error_response("That file is not an EONIX export", 400)
    return jsonify({"success": True, "imported": storage.import_sessions(g.user.id, conversations)})


# ---------------------------------------------------------------------------
# Chat: one streaming endpoint for send, edit, regenerate and Second Lens
# ---------------------------------------------------------------------------
def sse(event: str, **data: Any) -> str:
    return f"data: {json.dumps({'type': event, **data}, ensure_ascii=False)}\n\n"


def offline_reply() -> str:
    return "EONIX could not reach the live model network for this request. Please try again in a moment."


def reply_events(cancel: threading.Event, mode: str, system: str, turns: List[Dict[str, Any]], web: bool,
                 reasoning: bool, result: Dict[str, Any]) -> Iterator[str]:
    """Stream one answer to the browser while collecting it into `result`."""
    events = ai_service.stream(mode, system, turns, web, reasoning)
    try:
        for kind, value in events:
            if cancel.is_set():
                result["stopped"] = True
                break
            if kind == "delta":
                result["content"] += value
                yield sse("delta", text=value)
            elif kind == "thought":
                result["thought"] = (result["thought"] + value)[:20000]
                yield sse("thought", text=value)
            elif kind == "sources":
                result["sources"] = value
                yield sse("sources", sources=value)
            elif kind == "notice":
                yield sse("notice", text=value)
            else:  # reset: a model failed before answering, so drop its partial thoughts
                result["thought"], result["sources"] = "", []
                yield sse("reset")
    finally:
        events.close()


@app.post("/EONIX/stop")
@login_required
def stop_reply() -> Any:
    in_flight.stop(g.user.id)
    return jsonify({"success": True})


@app.post("/EONIX/conversations/<session_id>/stream")
@login_required
def stream_route(session_id: str) -> Any:
    """Body: {action: send|edit|regenerate|lens, prompt, mode, message_id, lens, files,
    web_search, reasoning, aspect_ratio, profile, history (temporary chats only)}"""
    user_id = g.user.id
    temporary = session_id == "temporary"
    session_obj = None if temporary else storage.get_session(session_id, user_id)
    if not temporary and not session_obj:
        return error_response("Conversation not found", 404)

    data = json_body()
    action = as_str(data.get("action")) or "send"
    if action not in ("send", "edit", "regenerate", "lens") or (temporary and action != "send"):
        return error_response("Unknown action", 400)
    mode = normalize_mode(data.get("mode"))
    prompt = Security.clean_text(as_str(data.get("prompt")), Config.MAX_STORED_MESSAGE_LENGTH)
    if len(prompt) > Config.MAX_MESSAGE_LENGTH:
        return error_response(f"Message too long (max {Config.MAX_MESSAGE_LENGTH} characters)", 413)

    bucket, limit = ("media", Config.RATE_LIMIT_MEDIA) if mode == FORGE_MODE else ("msg", Config.RATE_LIMIT_MESSAGES)
    limited = limit_or_429(f"{bucket}:{user_id}", limit, Config.RATE_LIMIT_WINDOW)
    if limited:
        return limited

    history = [] if temporary else storage.get_messages(session_id)
    target: Optional[MessageDTO] = None
    records: List[Dict[str, Any]] = []
    blobs: Dict[str, Tuple[str, str]] = {}
    lens = ""

    if action in ("send", "edit"):
        try:
            records, blobs = parse_files(data.get("files"))
        except ValueError as exc:
            return error_response(str(exc), 400)
    if action == "edit":
        target = next((m for m in history if m.id == data.get("message_id") and m.role == "user"), None)
        if not target:
            return error_response("Message not found", 404)
        records = records or target.attachments  # keep the files the prompt already had
        history = history[: history.index(target)]
    elif action == "regenerate":
        main = [m for m in history if not m.lens]
        if not main:
            return error_response("Nothing to regenerate", 400)
        if main[-1].role == "assistant":
            target = main[-1]
            history = history[: history.index(target)]
        mode = normalize_mode(data.get("mode") or (target or main[-1]).mode)
    elif action == "lens":
        lens = as_str(data.get("lens"))
        target = next((m for m in history if m.id == data.get("message_id") and m.role == "assistant"), None)
        if lens not in LENSES or not target or target.error:
            return error_response("Message not found", 404)
        history = history[: history.index(target) + 1]
        if target.lens:  # looking again at a lens reply
            history[-1] = MessageDTO(**{**asdict(target), "lens": ""})

    if action in ("send", "edit"):
        if not prompt and not records:
            return error_response("Empty message", 400)
        if mode == FORGE_MODE and not prompt:
            return error_response("Describe the image you want", 400)
        prompt = prompt or "Please look at the attached file(s)."
    if mode == FORGE_MODE and (action == "lens" or not model_diagnostics.mode_available(FORGE_MODE)):
        return error_response("Image creation is not switched on yet." if action != "lens"
                              else "Second Lens works with text replies.", 400 if action == "lens" else 503)

    cancel = in_flight.acquire(user_id)
    if cancel is None:
        return error_response("Your previous request is still being processed. Please wait.", 429)

    try:
        blob_cache.put(blobs)
        user_message = None
        if temporary:
            for row in (data.get("history") or [])[-Config.MAX_HISTORY_MESSAGES:]:
                if isinstance(row, dict) and row.get("role") in ("user", "assistant"):
                    history.append(MessageDTO("", "", row["role"],
                                              Security.clean_text(row.get("content"), Config.MAX_HISTORY_CHARS)))
        if action in ("send", "edit"):
            is_first = not history
            if action == "edit":
                storage.truncate_from(session_id, target.id)
                target = None
            if temporary:
                user_message = MessageDTO(new_id("msg"), "", "user", prompt, mode, unix_now(), records)
            else:
                user_message = storage.add_message(session_id, "user", prompt, mode, attachments=records)
                if is_first:
                    storage.update_session(session_obj, title=prompt if data.get("prompt") else records[0]["name"])
            history.append(user_message)

        profile = data.get("profile")
        system = ai_service.build_system(mode, profile)
        turns = ai_service.build_turns(history)
        if lens:
            turns.append({"role": "user", "text": LENSES[lens], "files": []})
        web = data.get("web_search") is True and Config.ENABLE_WEB_SEARCH
        reasoning = data.get("reasoning") is True
        ratio = as_str(data.get("aspect_ratio")) or "1:1"
    except LimitError as exc:
        in_flight.release(user_id)
        return error_response(str(exc), 409)
    except Exception:
        in_flight.release(user_id)
        raise

    result: Dict[str, Any] = {"content": "", "thought": "", "sources": [], "stopped": False,
                              "error": False, "attachments": []}
    saved = {"done": False}

    def save() -> Optional[MessageDTO]:
        """Keep whatever was produced, even if the browser went away."""
        if saved["done"] or not (result["content"] or result["attachments"]):
            return None
        saved["done"] = True
        values = dict(result, content=Security.clean_text(result["content"], Config.MAX_STORED_MESSAGE_LENGTH))
        if temporary:
            return MessageDTO(new_id("msg"), "", "assistant", mode=mode, created_at=unix_now(), **values)
        if not storage.get_session(session_id, user_id):
            return None  # deleted while we were answering
        if action == "regenerate" and target:
            storage.add_variant(target, mode=mode, **values)
            return target
        content = values.pop("content")
        try:
            return storage.add_message(session_id, "assistant", content, mode, lens=lens, **values)
        except LimitError:
            return None

    def generate() -> Iterator[str]:
        try:
            yield sse("start", user_message=serialize_message(user_message) if user_message else None,
                      mode=mode)
            try:
                if mode == FORGE_MODE:
                    url = ai_service.create_image(prompt or history[-1].content, ratio)
                    result["content"] = "Here is your image."
                    result["attachments"] = [{"id": new_id("att"), "kind": "generated", "url": url,
                                              "name": "eonix-image", "mime": url[5:url.index(";")]}]
                else:
                    yield from reply_events(cancel, mode, system, turns, web, reasoning, result)
            except ProviderUnavailable as exc:
                if mode == FORGE_MODE or action in ("regenerate", "lens"):
                    yield sse("error", error=str(exc) if mode == FORGE_MODE else offline_reply())
                    return
                result.update(content=offline_reply(), error=True, thought="", sources=[])
            except ProviderError as exc:  # failed part way through: keep the partial text
                result["stopped"] = True
                yield sse("notice", text=str(exc))
            message = save()
            yield sse("done", message=serialize_message(message) if message else None,
                      conversation=None if temporary else serialize_session(session_obj))
        except GeneratorExit:
            result["stopped"] = True
            raise
        except Exception as exc:
            logger.exception("Stream failed: %s", redact(exc))
            yield sse("error", error="Something went wrong while answering.")
        finally:
            save()

    response = Response(generate(), mimetype="text/event-stream")
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Accel-Buffering"] = "no"  # tell proxies not to hold the stream back
    response.call_on_close(lambda: in_flight.release(user_id, cancel))
    return response


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
@app.errorhandler(HTTPException)
def handle_http_exception(exc: HTTPException) -> Any:
    code = exc.code or 500
    if request.path.startswith(API_PREFIX):
        message = {404: "Not found", 405: "Method not allowed", 413: "Payload too large"}.get(code, exc.name)
        return error_response(message, code)
    # Single-page-app fallback for unknown browser routes (never for files like /x.js).
    if code == 404 and request.method == "GET" and "." not in request.path.rsplit("/", 1)[-1]:
        name = frontend_file()
        if name:
            return send_from_directory(ROOT, name)
    return error_response("Payload too large" if code == 413 else exc.name, code)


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
