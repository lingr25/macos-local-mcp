"""OAuth-protected macOS Local MCP Server for Gemini App & remote MCP clients.

Capabilities (18 tools):
- Workspace & file system: `list_dir`, `glob`, `grep`, `read_file`, `write_file`, `edit_file`, `delete_path`
- Shell & background process pool: `run_command` (auto-backgrounds after 15s), `manage_task` (`list` / `status` / `send_input` / `kill`)
- macOS native integration: `clipboard` (`pbpaste` / `pbcopy`), `screenshot` (Retina smart framing + privacy/lock-screen filter + WebP), `osascript` (AppleScript / JXA), `system_status` (Accessibility & Screen Recording diagnostics)
- Browser automation (`@playwright/mcp` bridge): `browser_status`, `browser_snapshot`, `browser_navigate`, `browser_interact`, `browser_eval`

Transport & Security:
- Stateless Streamable HTTP (`/mcp`) + loopback-aware health check (`/health`)
- Built-in OAuth 2.0 (Authorization Code + PKCE + Dynamic Client Registration) with default pairing lock (`--pair` one-time PIN), `redirect_uri` host allowlist, and rate-limited login consent (`/oauth/login`)
- Optional static Bearer token (`LOCAL_BEARER_TOKEN`) for local scripts/automation
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import fnmatch
import glob as globmod
import hmac
import html
import json
import logging
import os
import platform
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from mcp.types import ImageContent, TextContent

from . import macos_capture
from .bg_tasks import (
    LocalBackgroundTaskPool,
    ManagedBgTask,
    build_augmented_posix_env,
    native_clipboard,
)
from .browser_bridge import LocalBrowserBridge
from .command_policy import classify_command

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("macos_local_mcp")

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        os.environ.setdefault(k, v)


for _cand_env in (Path.cwd() / ".env", _REPO_ROOT / ".env"):
    if _cand_env.is_file():
        _load_dotenv(_cand_env)
        break


def _env_int(name: str, default: int, *, min_val: int, max_val: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        logger.warning("环境变量 %s=%r 不是有效整数，已回退默认值 %d", name, raw, default)
        return default
    return max(min_val, min(val, max_val))


HOST = os.environ.get("HOST", "127.0.0.1").strip() or "127.0.0.1"
PORT = _env_int("PORT", 18765, min_val=1, max_val=65535)
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
DEFAULT_ROOT = Path(os.environ.get("DEFAULT_ROOT", str(Path.home()))).expanduser().resolve()
LOCAL_BEARER_TOKEN = os.environ.get("LOCAL_BEARER_TOKEN", "").strip()
OAUTH_ADMIN_PASSWORD = os.environ.get("OAUTH_ADMIN_PASSWORD", "").strip()
STATIC_CLIENT_ID = os.environ.get("OAUTH_CLIENT_ID", "").strip()
STATIC_CLIENT_SECRET = os.environ.get("OAUTH_CLIENT_SECRET", "").strip()
STATIC_CLIENT_REDIRECT_URIS_RAW = os.environ.get("OAUTH_CLIENT_REDIRECT_URIS", "").strip()
ALLOW_DANGEROUS_COMMANDS = os.environ.get("ALLOW_DANGEROUS_COMMANDS", "0").strip().lower() in ("1", "true", "yes")

ALLOW_NEW_OAUTH = os.environ.get("ALLOW_NEW_OAUTH", "0").strip().lower() in ("1", "true", "yes")
OAUTH_PAIR_MINUTES = _env_int("OAUTH_PAIR_MINUTES", 10, min_val=1, max_val=60)
OAUTH_LOGIN_MAX_ATTEMPTS = _env_int("OAUTH_LOGIN_MAX_ATTEMPTS", 5, min_val=2, max_val=20)
OAUTH_LOGIN_LOCKOUT_SEC = _env_int("OAUTH_LOGIN_LOCKOUT_SEC", 900, min_val=60, max_val=86400)
OAUTH_REQ_MAX_ATTEMPTS = _env_int("OAUTH_REQ_MAX_ATTEMPTS", 3, min_val=1, max_val=10)
OAUTH_MIN_PASSWORD_LEN = 12

_DEFAULT_REDIRECT_HOSTS = (
    "oauth-redirect.googleusercontent.com",
    "gemini.google.com",
    "claude.ai",
    "chatgpt.com",
    "chat.openai.com",
    "localhost",
    "127.0.0.1",
    "::1",
)


def _parse_allowed_redirect_hosts() -> tuple[str, ...]:
    extra_raw = os.environ.get("OAUTH_ALLOWED_REDIRECT_HOSTS", "").strip()
    hosts: list[str] = list(_DEFAULT_REDIRECT_HOSTS)
    if extra_raw:
        for item in extra_raw.split(","):
            h = item.strip().lower()
            if not h or h in (".", ".."):
                continue
            if h.startswith(".") and ("." not in h[1:] or h.endswith(".")):
                logger.warning("忽略无效的 OAUTH_ALLOWED_REDIRECT_HOSTS 通配项: %r", item)
                continue
            if h not in hosts:
                hosts.append(h)
    return tuple(hosts)


ALLOWED_REDIRECT_HOSTS = _parse_allowed_redirect_hosts()


def _local_base_url() -> str:
    eff_host = "127.0.0.1" if HOST in ("0.0.0.0", "::", "[::]") else HOST
    return PUBLIC_BASE_URL or f"http://{eff_host}:{PORT}"


def _is_redirect_uri_allowed(uri: str) -> tuple[bool, str]:
    parsed = urlparse(str(uri or "").strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "redirect_uri 缺少有效主机名"
    is_loopback = host in ("localhost", "127.0.0.1", "::1")
    if is_loopback:
        if scheme not in ("http", "https"):
            return False, f"本地回调仅允许 http/https，收到 {scheme!r}"
    elif scheme != "https":
        return False, f"远程 redirect_uri 必须使用 https，收到 {scheme!r}"

    for allowed in ALLOWED_REDIRECT_HOSTS:
        if allowed.startswith("."):
            if host == allowed[1:] or host.endswith(allowed):
                return True, ""
        elif host == allowed:
            return True, ""
    return False, f"redirect_uri 主机 {host!r} 不在允许白名单内（可通过 OAUTH_ALLOWED_REDIRECT_HOSTS 追加）"


def _resolve_default_state_dir() -> Path:
    explicit = os.environ.get("LOCAL_MCP_STATE_DIR", "").strip()
    if explicit:
        return Path(explicit).expanduser().resolve()
    if (Path.cwd() / ".env").is_file():
        return (Path.cwd() / ".state").resolve()
    if (_REPO_ROOT / "pyproject.toml").is_file():
        return (_REPO_ROOT / ".state").resolve()
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".local" / "state")
    return (base / "macos-local-mcp").resolve()


STATE_DIR = _resolve_default_state_dir()
STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
OAUTH_STATE_FILE = STATE_DIR / "oauth_state.json"
AUDIT_FILE = STATE_DIR / "audit.jsonl"
OUT_DIR = STATE_DIR / "command_out"
OUT_DIR.mkdir(parents=True, exist_ok=True)

MAX_READ_BYTES = 2 * 1024 * 1024
MAX_WRITE_BYTES = 4 * 1024 * 1024
MAX_LIST = 500
MAX_GLOB = 300
MAX_GREP_HITS = 100
MAX_GREP_FILE_BYTES = 4 * 1024 * 1024
MAX_COMMAND_OUT = 64 * 1024
DEFAULT_TIMEOUT = 120
MAX_TIMEOUT = 600
AUTO_BG_WAIT_SEC = _env_int("AUTO_BG_WAIT_SEC", 15, min_val=1, max_val=18)

SKIP_DIR_NAMES = {
    "__pycache__",
    ".git",
    "node_modules",
    ".venv",
    "venv",
    ".Trash",
}

_BG_POOL = LocalBackgroundTaskPool(max_tasks=32)


def _init_browser_bridge() -> LocalBrowserBridge:
    token = os.environ.get("PLAYWRIGHT_MCP_EXTENSION_TOKEN", "").strip()
    profile = os.environ.get("BROWSER_PROFILE_DIR", "").strip()
    explicit_mode = os.environ.get("BROWSER_MODE", "").strip()
    session_name = os.environ.get("BROWSER_SESSION_NAME", "LocalMCP").strip() or "LocalMCP"
    mode = explicit_mode if explicit_mode in ("extension", "persistent") else "extension"
    return LocalBrowserBridge(
        mode=mode,
        extension_token=token,
        profile_dir_name=profile,
        session_name=session_name,
    )


_BROWSER_BRIDGE = _init_browser_bridge()


def _pack_media_result(res: dict[str, Any]) -> Any:
    img_b64 = str(res.get("image_b64") or "").strip()
    if not img_b64:
        return _json(res)
    mime = str(res.get("mime") or "image/webp").strip() or "image/webp"
    meta = {k: v for k, v in res.items() if k != "image_b64"}
    return [
        TextContent(type="text", text=_json(meta)),
        ImageContent(type="image", data=img_b64, mimeType=mime),
    ]


def _json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False)


def _audit(tool: str, **details: Any) -> None:
    logger.info("TOOL %s %s", tool, json.dumps(details, ensure_ascii=False)[:240])
    try:
        with AUDIT_FILE.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps({"ts": time.time(), "tool": tool, **details}, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _resolve_path(raw: str, *, base: Path | None = None) -> Path:
    text = str(raw or "").strip() or "."
    p = Path(text).expanduser()
    if p.is_absolute():
        return p.resolve()
    return ((base or DEFAULT_ROOT) / p).resolve()


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fp:
            return b"\x00" in fp.read(8192)
    except OSError:
        return True


def _kill_tree(pid: int) -> None:
    try:
        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except Exception:
        try:
            os.kill(pid, signal.SIGKILL)
        except Exception:
            pass


# ── OAuth 2.0 Pairing Lock, Rate Limiting & Provider ──────────────────────────

_MAX_TRACKED_IPS = 512
_MAX_PENDING_AUTH = 64


def _generate_pairing_pin() -> str:
    return "-".join(secrets.token_hex(2).upper() for _ in range(4))


class _OAuthSecurityState:
    """Manage pairing window, one-time PIN, per-request attempt cap, and IP/global lockout."""

    def __init__(self) -> None:
        self.always_open: bool = ALLOW_NEW_OAUTH
        self.pair_expires_at: float = 0.0
        self.pair_single_use: bool = True
        self.pair_pin: str = ""
        self.login_lock = asyncio.Lock()
        self.req_attempts: dict[str, int] = {}
        self.global_failures: int = 0
        self.global_locked_until: float = 0.0
        self.ip_failures: dict[str, tuple[int, float, float]] = {}

    def enable_pairing_window(self, *, minutes: int = OAUTH_PAIR_MINUTES, multi: bool = False) -> str:
        self.always_open = False
        pin = _generate_pairing_pin()
        self.pair_pin = pin
        self.pair_single_use = not multi
        self.pair_expires_at = time.time() + max(1, int(minutes)) * 60
        self.global_failures = 0
        self.global_locked_until = 0.0
        self.ip_failures.clear()
        self.req_attempts.clear()
        return pin

    def is_pair_window_active(self) -> bool:
        if self.pair_expires_at <= 0:
            return False
        if time.time() > self.pair_expires_at:
            self.lock_pairing_window()
            return False
        return True

    def lock_pairing_window(self) -> None:
        self.pair_expires_at = 0.0
        self.pair_pin = ""

    def is_enrollment_open(self) -> bool:
        return self.always_open or self.is_pair_window_active()

    def expected_secret(self) -> tuple[str, bool]:
        if self.is_pair_window_active() and self.pair_pin:
            return self.pair_pin, True
        return OAUTH_ADMIN_PASSWORD, False

    def _prune_ip_failures(self, now: float) -> None:
        stale = [
            ip
            for ip, (_cnt, until, seen) in self.ip_failures.items()
            if (until > 0 and until <= now) or (until == 0 and now - seen > OAUTH_LOGIN_LOCKOUT_SEC)
        ]
        for ip in stale:
            self.ip_failures.pop(ip, None)
        if len(self.ip_failures) > _MAX_TRACKED_IPS:
            ordered = sorted(self.ip_failures.items(), key=lambda kv: (kv[1][1] > now, kv[1][2]))
            for ip, _ in ordered[: len(self.ip_failures) - _MAX_TRACKED_IPS]:
                self.ip_failures.pop(ip, None)

    def sync_active_req_ids(self, active_ids: set[str]) -> None:
        for k in [rk for rk in self.req_attempts if rk not in active_ids]:
            self.req_attempts.pop(k, None)

    def check_lockout(self, client_ip: str) -> int:
        now = time.time()
        rem = 0
        if not self.is_pair_window_active() and self.global_locked_until > now:
            rem = max(rem, int(self.global_locked_until - now))
        ip_rec = self.ip_failures.get(client_ip)
        if ip_rec and ip_rec[1] > now:
            rem = max(rem, int(ip_rec[1] - now))
        return rem

    def record_failure(self, client_ip: str, req_id: str) -> tuple[bool, bool, int]:
        now = time.time()
        self._prune_ip_failures(now)

        req_count = self.req_attempts.get(req_id, 0) + 1
        self.req_attempts[req_id] = req_count
        req_exhausted = req_count >= OAUTH_REQ_MAX_ATTEMPTS
        if req_exhausted:
            self.req_attempts.pop(req_id, None)

        ip_cnt, ip_until, _seen = self.ip_failures.get(client_ip, (0, 0.0, now))
        if ip_until and ip_until <= now:
            ip_cnt = 0
            ip_until = 0.0
        ip_cnt += 1

        locked = False
        if ip_cnt >= OAUTH_LOGIN_MAX_ATTEMPTS:
            ip_until = now + OAUTH_LOGIN_LOCKOUT_SEC
            locked = True
        self.ip_failures[client_ip] = (ip_cnt, ip_until, now)

        if not self.is_pair_window_active():
            self.global_failures += 1
            if self.global_failures >= OAUTH_LOGIN_MAX_ATTEMPTS:
                self.global_locked_until = now + OAUTH_LOGIN_LOCKOUT_SEC
                locked = True

        rem = self.check_lockout(client_ip)
        return req_exhausted, locked, rem

    def record_success(self, client_ip: str, req_id: str) -> None:
        self.req_attempts.pop(req_id, None)
        self.global_failures = 0
        self.global_locked_until = 0.0
        self.ip_failures.pop(client_ip, None)
        if self.is_pair_window_active() and self.pair_single_use:
            self.lock_pairing_window()
            logger.info("🔒 单次配对已完成，OAuth 新授权入口已自动重新上锁")


_OAUTH_SECURITY = _OAuthSecurityState()


def _parse_static_redirect_uris() -> list[AnyHttpUrl]:
    if not STATIC_CLIENT_REDIRECT_URIS_RAW:
        return [AnyHttpUrl("https://gemini.google.com/callback")]
    uris: list[AnyHttpUrl] = []
    for item in STATIC_CLIENT_REDIRECT_URIS_RAW.split(","):
        u = item.strip()
        if u:
            uris.append(AnyHttpUrl(u))
    return uris or [AnyHttpUrl("https://gemini.google.com/callback")]


class LocalOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    """Single-owner OAuth 2.0 authorization provider with persistent tokens & pairing lock."""

    def __init__(self, state_file: Path, *, bearer_token: str = "") -> None:
        self._state_file = state_file
        self._bearer_token = bearer_token
        self._clients: dict[str, OAuthClientInformationFull] = {}
        self._auth_codes: dict[str, AuthorizationCode] = {}
        self._access_tokens: dict[str, AccessToken] = {}
        self._refresh_tokens: dict[str, RefreshToken] = {}
        self._pending_auth: dict[str, tuple[OAuthClientInformationFull, AuthorizationParams, float]] = {}
        self._load_state()
        if STATIC_CLIENT_ID:
            self._clients[STATIC_CLIENT_ID] = OAuthClientInformationFull(
                client_id=STATIC_CLIENT_ID,
                client_secret=STATIC_CLIENT_SECRET or None,
                redirect_uris=_parse_static_redirect_uris(),
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                token_endpoint_auth_method="client_secret_post" if STATIC_CLIENT_SECRET else "none",
            )

    def _load_state(self) -> None:
        if not self._state_file.is_file():
            return
        try:
            data = json.loads(self._state_file.read_text(encoding="utf-8"))
            for cid, raw in (data.get("clients") or {}).items():
                self._clients[cid] = OAuthClientInformationFull.model_validate(raw)
            for tok, raw in (data.get("access_tokens") or {}).items():
                self._access_tokens[tok] = AccessToken.model_validate(raw)
            for tok, raw in (data.get("refresh_tokens") or {}).items():
                self._refresh_tokens[tok] = RefreshToken.model_validate(raw)
        except Exception as exc:
            logger.warning("加载 OAuth 持久化状态失败，将从空状态启动: %s", exc)

    def _save_state(self) -> None:
        payload = {
            "clients": {k: v.model_dump(mode="json") for k, v in self._clients.items()},
            "access_tokens": {k: v.model_dump(mode="json") for k, v in self._access_tokens.items()},
            "refresh_tokens": {k: v.model_dump(mode="json") for k, v in self._refresh_tokens.items()},
        }
        tmp = self._state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        tmp.replace(self._state_file)

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self._clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not _OAUTH_SECURITY.is_enrollment_open():
            _audit("oauth_register_blocked", reason="pairing_locked")
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description="OAuth pairing is locked. Restart the server with --pair to register a new client.",
            )
        if not client_info.client_id:
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description="Missing client_id.",
            )
        uris = list(client_info.redirect_uris or [])
        if not uris:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="At least one redirect_uri is required.",
            )
        for uri in uris:
            ok, reason = _is_redirect_uri_allowed(str(uri))
            if not ok:
                _audit("oauth_register_blocked", reason=reason, redirect_uri=str(uri)[:160])
                raise RegistrationError(error="invalid_redirect_uri", error_description=reason)
        self._clients[client_info.client_id] = client_info
        self._save_state()
        _audit("oauth_client_registered", client_id=client_info.client_id, redirect_uris=[str(u) for u in uris])

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if not _OAUTH_SECURITY.is_enrollment_open():
            _audit("oauth_authorize_blocked", client_id=client.client_id or "", reason="pairing_locked")
            raise AuthorizeError(
                error="access_denied",
                error_description="OAuth pairing is locked. Restart the server with --pair to authorize a new client.",
            )
        ok, reason = _is_redirect_uri_allowed(str(params.redirect_uri))
        if not ok:
            _audit("oauth_authorize_blocked", client_id=client.client_id or "", reason=reason)
            raise AuthorizeError(error="invalid_request", error_description=reason)
        req_id = secrets.token_urlsafe(24)
        now = time.time()
        self._pending_auth = {k: v for k, v in self._pending_auth.items() if now - v[2] < 600}
        if len(self._pending_auth) >= _MAX_PENDING_AUTH:
            oldest = sorted(self._pending_auth.items(), key=lambda kv: kv[1][2])[
                : len(self._pending_auth) - _MAX_PENDING_AUTH + 1
            ]
            for k, _ in oldest:
                self._pending_auth.pop(k, None)
        self._pending_auth[req_id] = (client, params, now)
        _OAUTH_SECURITY.sync_active_req_ids(set(self._pending_auth.keys()))
        return f"{_local_base_url()}/oauth/login?req={req_id}"

    def drop_pending_authorization(self, req_id: str) -> None:
        self._pending_auth.pop(req_id, None)

    def complete_pending_authorization(self, req_id: str) -> str | None:
        item = self._pending_auth.pop(req_id, None)
        if item is None:
            return None
        client, params, created = item
        if time.time() - created > 600:
            return None
        code = secrets.token_urlsafe(32)
        self._auth_codes[code] = AuthorizationCode(
            code=code,
            scopes=list(params.scopes or []),
            expires_at=time.time() + 300,
            client_id=client.client_id or "",
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,
            subject="owner",
        )
        return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        entry = self._auth_codes.get(authorization_code)
        if entry is None:
            return None
        if entry.client_id != client.client_id or entry.expires_at < time.time():
            self._auth_codes.pop(authorization_code, None)
            return None
        return entry

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        self._auth_codes.pop(authorization_code.code, None)
        access_tok = secrets.token_urlsafe(40)
        refresh_tok = secrets.token_urlsafe(40)
        expires_in = 30 * 24 * 3600
        exp = int(time.time()) + expires_in
        self._access_tokens[access_tok] = AccessToken(
            token=access_tok,
            client_id=client.client_id or "",
            scopes=list(authorization_code.scopes),
            expires_at=exp,
            resource=authorization_code.resource,
            subject=authorization_code.subject or "owner",
        )
        self._refresh_tokens[refresh_tok] = RefreshToken(
            token=refresh_tok,
            client_id=client.client_id or "",
            scopes=list(authorization_code.scopes),
            expires_at=int(time.time()) + 180 * 24 * 3600,
            resource=authorization_code.resource,
            subject=authorization_code.subject or "owner",
        )
        self._save_state()
        return OAuthToken(
            access_token=access_tok,
            token_type="Bearer",
            expires_in=expires_in,
            scope=" ".join(authorization_code.scopes) if authorization_code.scopes else None,
            refresh_token=refresh_tok,
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        entry = self._refresh_tokens.get(refresh_token)
        if entry is None or entry.client_id != client.client_id:
            return None
        if entry.expires_at and entry.expires_at < time.time():
            self._refresh_tokens.pop(refresh_token, None)
            self._save_state()
            return None
        return entry

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        self._refresh_tokens.pop(refresh_token.token, None)
        eff_scopes = list(scopes) if scopes else list(refresh_token.scopes)
        access_tok = secrets.token_urlsafe(40)
        new_refresh = secrets.token_urlsafe(40)
        expires_in = 30 * 24 * 3600
        self._access_tokens[access_tok] = AccessToken(
            token=access_tok,
            client_id=client.client_id or "",
            scopes=eff_scopes,
            expires_at=int(time.time()) + expires_in,
            resource=refresh_token.resource,
            subject=refresh_token.subject or "owner",
        )
        self._refresh_tokens[new_refresh] = RefreshToken(
            token=new_refresh,
            client_id=client.client_id or "",
            scopes=eff_scopes,
            expires_at=int(time.time()) + 180 * 24 * 3600,
            resource=refresh_token.resource,
            subject=refresh_token.subject or "owner",
        )
        self._save_state()
        return OAuthToken(
            access_token=access_tok,
            token_type="Bearer",
            expires_in=expires_in,
            scope=" ".join(eff_scopes) if eff_scopes else None,
            refresh_token=new_refresh,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        if self._bearer_token and hmac.compare_digest(token, self._bearer_token):
            return AccessToken(
                token=token,
                client_id="local-bearer",
                scopes=[],
                expires_at=None,
                resource=f"{_local_base_url()}/mcp",
                subject="local_bearer",
            )
        entry = self._access_tokens.get(token)
        if entry is None:
            return None
        if entry.expires_at and entry.expires_at < time.time():
            self._access_tokens.pop(token, None)
            self._save_state()
            return None
        return entry

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        if isinstance(token, AccessToken):
            self._access_tokens.pop(token.token, None)
        else:
            self._refresh_tokens.pop(token.token, None)
        self._save_state()


def _build_transport_security() -> TransportSecuritySettings:
    allowed_hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    allowed_origins = ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]
    if PUBLIC_BASE_URL:
        parsed = urlparse(PUBLIC_BASE_URL)
        if parsed.netloc:
            allowed_hosts.append(parsed.netloc)
            if ":" not in parsed.netloc:
                allowed_hosts.append(f"{parsed.netloc}:*")
            allowed_origins.append(f"{parsed.scheme}://{parsed.netloc}")
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


_BASE_URL = _local_base_url()
_OAUTH_PROVIDER = LocalOAuthProvider(OAUTH_STATE_FILE, bearer_token=LOCAL_BEARER_TOKEN)

mcp = FastMCP(
    "macos-local-mcp",
    instructions="macOS local workspace, shell, background task, screenshot, AppleScript, and browser MCP server.",
    auth_server_provider=_OAUTH_PROVIDER,
    host=HOST,
    port=PORT,
    streamable_http_path="/mcp",
    stateless_http=True,
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(_BASE_URL),
        resource_server_url=AnyHttpUrl(f"{_BASE_URL}/mcp"),
        validate_token_resource=False,
        client_registration_options=ClientRegistrationOptions(enabled=True),
        revocation_options=RevocationOptions(enabled=True),
    ),
    transport_security=_build_transport_security(),
)


# ── Custom HTTP Routes: Health Check & OAuth Consent Page ─────────────────────

_TRUSTED_PROXY_IPS = frozenset({"127.0.0.1", "::1", "localhost"})
_OAUTH_PAGE_HEADERS = {
    "Cache-Control": "no-store, max-age=0",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


def _is_direct_loopback(request: Request) -> bool:
    peer = (request.client.host if request.client else "").strip().lower()
    has_proxy_hdr = bool(request.headers.get("cf-connecting-ip") or request.headers.get("x-forwarded-for"))
    return peer in _TRUSTED_PROXY_IPS and not has_proxy_hdr


@mcp.custom_route("/health", methods=["GET"])
async def health_check(request: Request) -> Response:
    if not _is_direct_loopback(request):
        return JSONResponse({"status": "ok", "service": "macos-local-mcp"})
    return JSONResponse(
        {
            "status": "ok",
            "service": "macos-local-mcp",
            "platform": sys.platform,
            "host": HOST,
            "port": PORT,
            "public_url": PUBLIC_BASE_URL,
            "default_root": str(DEFAULT_ROOT),
            "oauth_enrollment_open": _OAUTH_SECURITY.is_enrollment_open(),
        }
    )


def _client_ip(request: Request) -> str:
    peer = (request.client.host if request.client else "").strip() or "unknown"
    if peer.lower() in _TRUSTED_PROXY_IPS:
        cf_ip = (request.headers.get("cf-connecting-ip") or "").strip()
        if cf_ip:
            return cf_ip
        xff = (request.headers.get("x-forwarded-for") or "").strip()
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            if parts:
                return parts[-1]
    return peer


def _oauth_html(body: str, *, status_code: int = 200, extra_headers: dict[str, str] | None = None) -> HTMLResponse:
    hdrs = dict(_OAUTH_PAGE_HEADERS)
    if extra_headers:
        hdrs.update(extra_headers)
    return HTMLResponse(body, status_code=status_code, headers=hdrs)


def _render_login_html(req_id: str, error: str = "", *, is_pin_mode: bool = False) -> str:
    err_block = f'<p style="color:#d93025;margin:0 0 12px;">{html.escape(error)}</p>' if error else ""
    if is_pin_mode:
        prompt_text = "请输入本机终端打印的一次性配对码（<code>--pair</code>）以授权接入。"
        placeholder = "一次性配对码（如 A1B2-C3D4-E5F6-7890）"
    else:
        prompt_text = "请输入 <code>OAUTH_ADMIN_PASSWORD</code> 以允许客户端访问本机文件、终端与工具。"
        placeholder = "授权密码"
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>授权接入 macOS Local MCP</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; background:#0f1115; color:#e6edf3;
           display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }}
    .card {{ background:#161b22; border:1px solid #30363d; border-radius:12px; padding:24px; width:360px; }}
    h1 {{ font-size:18px; margin:0 0 8px; }}
    p {{ font-size:13px; color:#8b949e; line-height:1.5; }}
    input {{ width:100%; box-sizing:border-box; padding:10px 12px; border-radius:8px; border:1px solid #30363d;
             background:#0d1117; color:#e6edf3; margin:12px 0; font-size:14px; }}
    button {{ width:100%; padding:10px; border:0; border-radius:8px; background:#2f81f7; color:#fff;
              font-size:14px; font-weight:600; cursor:pointer; }}
  </style>
</head>
<body>
  <form class="card" method="post" action="/oauth/login">
    <h1>授权访问 macOS Local MCP</h1>
    <p>{prompt_text}</p>
    {err_block}
    <input type="hidden" name="req" value="{html.escape(req_id)}" />
    <input type="password" name="password" placeholder="{placeholder}" autofocus required />
    <button type="submit">确认授权</button>
  </form>
</body>
</html>"""


@mcp.custom_route("/oauth/login", methods=["GET", "POST"])
async def oauth_login(request: Request) -> Response:
    if not _OAUTH_SECURITY.is_enrollment_open():
        return _oauth_html(
            "<h3>当前处于配对锁定状态，新授权已关闭。如需配对新设备，请在本机使用 <code>./run.sh --pair</code> 启动服务。</h3>",
            status_code=403,
        )

    ip = _client_ip(request)
    if request.method == "GET":
        lock_rem = _OAUTH_SECURITY.check_lockout(ip)
        if lock_rem > 0:
            return _oauth_html(
                f"<h3>连续尝试失败次数过多，授权入口已暂时锁定（约 {lock_rem} 秒后自动恢复）。</h3>",
                status_code=429,
                extra_headers={"Retry-After": str(lock_rem)},
            )
        _expected, is_pin_mode = _OAUTH_SECURITY.expected_secret()
        req_id = request.query_params.get("req", "").strip()
        if not req_id or req_id not in _OAUTH_PROVIDER._pending_auth:
            return _oauth_html("<h3>授权请求无效或已过期，请重新发起连接。</h3>", status_code=400)
        return _oauth_html(_render_login_html(req_id, is_pin_mode=is_pin_mode))

    raw_body = await request.body()
    if len(raw_body) > 4096:
        return _oauth_html("<h3>请求体过大。</h3>", status_code=413)
    parsed_form = parse_qs(raw_body.decode("utf-8", errors="replace"), keep_blank_values=True)
    req_id = (parsed_form.get("req", [""])[0] or "").strip()
    password = (parsed_form.get("password", [""])[0] or "").strip()

    async with _OAUTH_SECURITY.login_lock:
        if not _OAUTH_SECURITY.is_enrollment_open():
            return _oauth_html("<h3>当前处于配对锁定状态，新授权已关闭。</h3>", status_code=403)
        lock_rem = _OAUTH_SECURITY.check_lockout(ip)
        if lock_rem > 0:
            return _oauth_html(
                f"<h3>连续尝试失败次数过多，授权入口已暂时锁定（约 {lock_rem} 秒后自动恢复）。</h3>",
                status_code=429,
                extra_headers={"Retry-After": str(lock_rem)},
            )
        if not req_id or req_id not in _OAUTH_PROVIDER._pending_auth:
            return _oauth_html("<h3>授权请求无效或已过期，请重新发起连接。</h3>", status_code=400)

        expected, is_pin_mode = _OAUTH_SECURITY.expected_secret()
        matched = bool(expected) and (
            hmac.compare_digest(password.upper(), expected.upper())
            if is_pin_mode
            else hmac.compare_digest(password, expected)
        )
        if not matched:
            req_exhausted, locked_out, rem = _OAUTH_SECURITY.record_failure(ip, req_id)
            if req_exhausted:
                _OAUTH_PROVIDER.drop_pending_authorization(req_id)
            _audit("oauth_login_failed", ip=ip, req_exhausted=req_exhausted, locked_out=locked_out)
            await asyncio.sleep(1.5)
            if locked_out:
                return _oauth_html(
                    f"<h3>连续尝试失败次数过多，授权入口已锁定 {rem} 秒。</h3>",
                    status_code=429,
                    extra_headers={"Retry-After": str(rem)},
                )
            if req_exhausted:
                return _oauth_html("<h3>当前授权请求失败次数过多，已作废，请重新发起连接。</h3>", status_code=403)
            return _oauth_html(
                _render_login_html(req_id, error="配对码或密码错误，请重试。", is_pin_mode=is_pin_mode),
                status_code=403,
            )

        redirect_url = _OAUTH_PROVIDER.complete_pending_authorization(req_id)
        if not redirect_url:
            return _oauth_html("<h3>授权请求已过期，请重新发起连接。</h3>", status_code=400)
        _OAUTH_SECURITY.record_success(ip, req_id)
        _audit("oauth_login_success", ip=ip, pin_mode=is_pin_mode)
        return RedirectResponse(url=redirect_url, status_code=302, headers=_OAUTH_PAGE_HEADERS)


# ── MCP Tools (18 Tools) ──────────────────────────────────────────────────────


@mcp.tool()
def list_dir(path: str = "~", tree: bool = False, max_depth: int = 3) -> str:
    """列出任意目录内容（支持 ~ 与绝对路径，tree=True 输出目录树）。"""
    try:
        target = _resolve_path(path)
        if not target.exists():
            return _json({"ok": False, "error": f"不存在: {target}"})
        if not target.is_dir():
            return _json({"ok": False, "error": f"不是目录: {target}"})
        if tree:
            depth_cap = max(1, min(int(max_depth), 6))
            lines = [str(target)]
            count = 0
            truncated = False

            def _walk(cur: Path, prefix: str, depth: int) -> None:
                nonlocal count, truncated
                if depth > depth_cap or truncated:
                    return
                try:
                    children = sorted(cur.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
                except OSError:
                    return
                visible = [c for c in children if c.name not in SKIP_DIR_NAMES]
                for idx, child in enumerate(visible):
                    if count >= MAX_LIST:
                        truncated = True
                        return
                    is_last = idx == len(visible) - 1
                    lines.append(f"{prefix}{'`-- ' if is_last else '|-- '}{child.name}{'/' if child.is_dir() else ''}")
                    count += 1
                    if child.is_dir() and depth < depth_cap:
                        _walk(child, prefix + ("    " if is_last else "|   "), depth + 1)

            _walk(target, "", 1)
            _audit("list_dir", path=str(target), tree=True, count=count)
            return _json({"ok": True, "path": str(target), "count": count, "truncated": truncated, "tree": "\n".join(lines)})

        items = []
        for child in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            entry: dict[str, Any] = {"name": child.name, "type": "dir" if child.is_dir() else "file"}
            try:
                if child.is_file():
                    entry["size"] = child.stat().st_size
            except OSError:
                pass
            items.append(entry)
            if len(items) >= MAX_LIST:
                break
        _audit("list_dir", path=str(target), count=len(items))
        return _json({"ok": True, "path": str(target), "count": len(items), "truncated": len(items) >= MAX_LIST, "items": items})
    except Exception as exc:
        return _json({"ok": False, "error": str(exc)})


@mcp.tool()
def glob(pattern: str, under: str = "~", max_results: int = MAX_GLOB) -> str:
    """按 glob 模式搜索任意目录下的文件路径。"""
    try:
        base = _resolve_path(under)
        if not base.is_dir():
            return _json({"ok": False, "error": f"不是目录: {base}"})
        cap = max(1, min(int(max_results), 1000))
        matches: list[str] = []
        for p in globmod.iglob(pattern, root_dir=str(base), recursive=True):
            full = (base / p).resolve()
            if any(part in SKIP_DIR_NAMES for part in full.parts):
                continue
            if full.is_file():
                matches.append(str(full))
            if len(matches) >= cap:
                break
        _audit("glob", pattern=pattern, under=str(base), count=len(matches))
        return _json({"ok": True, "base": str(base), "count": len(matches), "truncated": len(matches) >= cap, "paths": matches})
    except Exception as exc:
        return _json({"ok": False, "error": str(exc)})


@mcp.tool()
def grep(
    query: str,
    under: str = ".",
    glob_pattern: str = "*",
    case_sensitive: bool = True,
    max_hits: int = MAX_GREP_HITS,
) -> str:
    """在指定目录内按子字符串搜索文本文件内容。"""
    if not query:
        return _json({"ok": False, "error": "query 不能为空"})
    try:
        base = _resolve_path(under)
        cap = max(1, min(int(max_hits), 500))
        needle = query if case_sensitive else query.lower()
        hits: list[dict[str, Any]] = []
        files_scanned = 0
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
            for name in filenames:
                if glob_pattern not in ("*", ""):
                    rel = Path(dirpath, name).relative_to(base).as_posix()
                    if not (fnmatch.fnmatch(name, glob_pattern) or fnmatch.fnmatch(rel, glob_pattern)):
                        continue
                path = Path(dirpath) / name
                try:
                    if path.stat().st_size > MAX_GREP_FILE_BYTES or _is_binary(path):
                        continue
                    text = path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                files_scanned += 1
                for idx, line in enumerate(text.splitlines(), 1):
                    hay = line if case_sensitive else line.lower()
                    if needle in hay:
                        hits.append({"path": str(path), "line": idx, "text": line[:300]})
                        if len(hits) >= cap:
                            _audit("grep", query=query[:80], under=str(base), hits=len(hits))
                            return _json({"ok": True, "count": len(hits), "truncated": True, "files_scanned": files_scanned, "hits": hits})
        _audit("grep", query=query[:80], under=str(base), hits=len(hits))
        return _json({"ok": True, "count": len(hits), "truncated": False, "files_scanned": files_scanned, "hits": hits})
    except Exception as exc:
        return _json({"ok": False, "error": str(exc)})


@mcp.tool()
def read_file(path: str, start_line: int = 1, max_lines: int = 300) -> str:
    """读取任意文本文件（带行号、可分页）。"""
    try:
        target = _resolve_path(path)
        if not target.is_file():
            return _json({"ok": False, "error": f"不是文件: {target}"})
        size = target.stat().st_size
        if size > MAX_READ_BYTES:
            return _json({"ok": False, "error": f"文件过大 ({size} > {MAX_READ_BYTES})，请用 run_command 或 grep 分段查看"})
        if _is_binary(target):
            return _json({"ok": False, "error": f"二进制文件拒绝按文本读取: {target}"})
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, int(start_line))
        limit = max(1, min(int(max_lines), 2000))
        chunk = lines[start - 1 : start - 1 + limit]
        numbered = [f"{i}|{line}" for i, line in enumerate(chunk, start)]
        _audit("read_file", path=str(target), start=start, lines=len(chunk))
        return _json(
            {
                "ok": True,
                "path": str(target),
                "total_lines": len(lines),
                "start_line": start,
                "returned_lines": len(chunk),
                "content": "\n".join(numbered),
            }
        )
    except Exception as exc:
        return _json({"ok": False, "error": str(exc)})


@mcp.tool()
def write_file(path: str, content: str, mode: str = "overwrite") -> str:
    """创建、覆盖或追加写入文件（自动创建父目录）。"""
    try:
        if len(content.encode("utf-8")) > MAX_WRITE_BYTES:
            return _json({"ok": False, "error": f"内容超过上限 ({MAX_WRITE_BYTES} bytes)"})
        target = _resolve_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        existed = target.exists()
        if str(mode or "overwrite").lower() == "append":
            with target.open("a", encoding="utf-8") as fp:
                fp.write(content)
        else:
            target.write_text(content, encoding="utf-8")
        _audit("write_file", path=str(target), bytes=len(content.encode("utf-8")), mode=mode)
        return _json({"ok": True, "path": str(target), "bytes": len(content.encode("utf-8")), "created": not existed})
    except Exception as exc:
        return _json({"ok": False, "error": str(exc)})


@mcp.tool()
def edit_file(path: str, old_text: str, new_text: str, replace_all: bool = False) -> str:
    """精确替换文件中的唯一一段文本（或 replace_all=True 全部替换）。"""
    try:
        if not old_text:
            return _json({"ok": False, "error": "old_text 不能为空"})
        target = _resolve_path(path)
        if not target.is_file():
            return _json({"ok": False, "error": f"不是文件: {target}"})
        text = target.read_text(encoding="utf-8")
        count = text.count(old_text)
        if count == 0:
            return _json({"ok": False, "error": f"old_text 未找到: {target}"})
        if count > 1 and not replace_all:
            return _json({"ok": False, "error": f"old_text 出现 {count} 次，请提供更长上下文或设 replace_all=True"})
        updated = text.replace(old_text, new_text) if replace_all else text.replace(old_text, new_text, 1)
        target.write_text(updated, encoding="utf-8")
        _audit("edit_file", path=str(target), replacements=count if replace_all else 1)
        return _json({"ok": True, "path": str(target), "replacements": count if replace_all else 1})
    except Exception as exc:
        return _json({"ok": False, "error": str(exc)})


@mcp.tool()
def delete_path(path: str) -> str:
    """删除文件或目录（禁止删除根目录 `/` 或用户主目录本身）。"""
    try:
        target = _resolve_path(path)
        if target in (Path("/"), Path.home().resolve()):
            return _json({"ok": False, "error": f"安全护栏禁止删除根目录或主目录: {target}"})
        if not target.exists():
            return _json({"ok": False, "error": f"不存在: {target}"})
        if target.is_dir():
            shutil.rmtree(target)
            kind = "dir"
        else:
            target.unlink()
            kind = "file"
        _audit("delete_path", path=str(target), kind=kind)
        return _json({"ok": True, "path": str(target), "kind": kind})
    except Exception as exc:
        return _json({"ok": False, "error": str(exc)})


@mcp.tool()
def run_command(
    command: str,
    cwd: str = "",
    timeout_sec: int = DEFAULT_TIMEOUT,
    shell: str = "zsh",
    background: bool = False,
    interactive: bool = False,
) -> str:
    """在 macOS 本机执行任意终端命令（支持 zsh/bash/sh；background=True 立即后台运行，否则前台等待最多 15s，超时自动转后台并返回 task_id 供 manage_task 轮询；需要后续 send_input 时可设 interactive=True）。"""
    cmd = str(command or "").strip()
    if not cmd:
        return _json({"ok": False, "error": "command 不能为空"})
    if not ALLOW_DANGEROUS_COMMANDS:
        action, reason = classify_command(cmd)
        if action == "deny":
            _audit("run_command", command=cmd[:200], denied=reason)
            return _json({"ok": False, "error": f"命中防毁机黑名单（如需放行可在 .env 设 ALLOW_DANGEROUS_COMMANDS=1）: {reason}"})

    try:
        run_cwd = _resolve_path(cwd) if cwd else DEFAULT_ROOT
        if not run_cwd.is_dir():
            return _json({"ok": False, "error": f"工作目录不存在: {run_cwd}"})
        if background:
            res = _BG_POOL.start_task(cmd, cwd=run_cwd, shell=shell)
            _audit("run_command", command=cmd[:200], background=True, task_id=res.get("task_id"))
            return _json(res)

        timeout = max(1, min(int(timeout_sec), MAX_TIMEOUT))
        sh = str(shell or "zsh").strip().lower()
        if sh == "bash" and Path("/bin/bash").is_file():
            argv = ["/bin/bash", "--noprofile", "--norc", "-c", cmd]
        elif sh == "sh":
            argv = ["/bin/sh", "-c", cmd]
        else:
            argv = ["/bin/zsh", "-c", cmd]

        started = time.time()
        wait_limit = min(timeout, AUTO_BG_WAIT_SEC)
        proc = subprocess.Popen(
            argv,
            cwd=str(run_cwd),
            env=build_augmented_posix_env(),
            stdin=subprocess.PIPE if interactive else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        task_id = f"bg_{secrets.token_hex(4)}"
        task = ManagedBgTask(
            task_id=task_id,
            command=cmd,
            cwd=str(run_cwd),
            proc=proc,
            max_lines=5000,
        )
        deadline = started + wait_limit
        while task.running and time.time() < deadline:
            time.sleep(0.05)

        if task.running:
            if timeout <= AUTO_BG_WAIT_SEC:
                _kill_tree(proc.pid)
                task._pump.join(timeout=2.0)
                task._close_pipes()
                partial = "\n".join(task.tail(5000))
                _audit("run_command", command=cmd[:200], timeout=True)
                return _json({"ok": False, "error": f"命令超时（{timeout}s），已终止进程树", "output": partial[:MAX_COMMAND_OUT]})
            _BG_POOL.adopt_task(task)
            partial = "\n".join(task.tail(100))
            _audit("run_command", command=cmd[:200], auto_backgrounded=True, task_id=task_id)
            return _json(
                {
                    "ok": True,
                    "background": True,
                    "auto_backgrounded": True,
                    **task.summary(),
                    "output": partial,
                    "hint": f"命令超过 {wait_limit}s 仍在运行，已自动转入后台，请使用 manage_task(action='status', task_id='{task_id}') 轮询",
                }
            )

        task._pump.join(timeout=2.0)
        code = proc.returncode if proc.returncode is not None else 0
        elapsed = round(time.time() - started, 3)
        out = "\n".join(task.tail(5000))
        truncated = False
        saved = ""
        if len(out.encode("utf-8", errors="replace")) > MAX_COMMAND_OUT:
            truncated = True
            saved_path = OUT_DIR / f"{int(time.time())}_{proc.pid}.log"
            saved_path.write_text(out, encoding="utf-8", errors="replace")
            saved = str(saved_path)
            out = out[:MAX_COMMAND_OUT]
        _audit("run_command", command=cmd[:200], code=code, elapsed=elapsed)
        return _json(
            {
                "ok": code == 0,
                "exit_code": code,
                "elapsed_sec": elapsed,
                "cwd": str(run_cwd),
                "truncated": truncated,
                "full_output_path": saved,
                "output": out,
            }
        )
    except Exception as exc:
        return _json({"ok": False, "error": str(exc)})


@mcp.tool()
def manage_task(
    action: str = "list",
    task_id: str = "",
    tail_lines: int = 100,
    input_text: str = "",
    eof: bool = False,
) -> str:
    """管理 run_command(background=True) 启动的后台任务（action: list / status / send_input / kill）。"""
    res = _BG_POOL.manage(
        action=action,
        task_id=task_id,
        tail_lines=tail_lines,
        input_text=input_text,
        eof=eof,
    )
    _audit("manage_task", action=action, task_id=task_id)
    return _json(res)


@mcp.tool()
def clipboard(action: str = "get", text: str = "") -> str:
    """读写 macOS 系统剪贴板（action: get / set）。"""
    res = native_clipboard(action=action, text=text)
    _audit("clipboard", action=action, length=res.get("length", 0))
    return _json(res)


@mcp.tool()
def screenshot(scope: str = "smart", max_edge: int = 1440, quality: int = 80) -> Any:
    """截取 macOS 屏幕画面并返回图片（scope: smart / active_window / full_screen，自动避让隐私/锁屏窗口）。"""
    res = macos_capture.capture_screen_snapshot(
        scope=scope,
        max_edge=max(480, min(int(max_edge or 1440), 2560)),
        quality=max(40, min(int(quality or 80), 95)),
    )
    _audit("screenshot", scope=scope, ok=bool(res.get("ok")), size=res.get("size_bytes", 0))
    return _pack_media_result(res)


@mcp.tool()
async def browser_status(connect: bool = False) -> str:
    """查看本机 Playwright 浏览器桥接状态（mode/npx/扩展令牌/标签页，connect=True 时尝试懒连接）。"""
    res = await _BROWSER_BRIDGE.execute_browser_tool("browser_status", {"connect": connect})
    _audit("browser_status", connect=connect, ok=bool(res.get("ok")))
    return _json(res)


@mcp.tool()
async def browser_snapshot(with_screenshot: bool = False, full_page: bool = False) -> Any:
    """获取当前浏览器标签页的无障碍控件树快照（含可交互元素 ref，可选附带页面截图）。"""
    res = await _BROWSER_BRIDGE.execute_browser_tool(
        "browser_snapshot",
        {"with_screenshot": with_screenshot, "full_page": full_page},
    )
    _audit("browser_snapshot", with_screenshot=with_screenshot, ok=bool(res.get("ok")))
    return _pack_media_result(res)


@mcp.tool()
async def browser_navigate(url: str = "", action: str = "goto") -> str:
    """控制浏览器导航（action: goto / back / reload；自动拦截支付与密码库敏感页面）。"""
    res = await _BROWSER_BRIDGE.execute_browser_tool("browser_navigate", {"url": url, "action": action})
    _audit("browser_navigate", action=action, url=url[:120], ok=bool(res.get("ok")))
    return _json(res)


@mcp.tool()
async def browser_interact(
    action: str,
    ref: str = "",
    element: str = "",
    text: str = "",
    key: str = "",
    button: str = "left",
    submit: bool = False,
    fields: list[dict[str, Any]] | None = None,
    values: list[str] | None = None,
    delta_y: int = 600,
    delta_x: int = 0,
    tab_index: int | None = None,
    time_sec: float | None = None,
    full_page: bool = False,
) -> Any:
    """与当前网页交互（支持 click/double_click/type/fill_form/press_key/hover/select_option/wait/scroll/tabs_list/tabs_select/tabs_new/tabs_close/console/network/screenshot）。"""
    payload: dict[str, Any] = {
        "action": action,
        "ref": ref,
        "element": element,
        "text": text,
        "key": key,
        "button": button,
        "submit": submit,
        "delta_y": delta_y,
        "delta_x": delta_x,
        "full_page": full_page,
    }
    if fields is not None:
        payload["fields"] = fields
    if values is not None:
        payload["values"] = values
    if tab_index is not None:
        payload["tab_index"] = tab_index
    if time_sec is not None:
        payload["time_sec"] = time_sec
    res = await _BROWSER_BRIDGE.execute_browser_tool("browser_interact", payload)
    _audit("browser_interact", action=action, ref=ref, ok=bool(res.get("ok")))
    return _pack_media_result(res)


@mcp.tool()
async def browser_eval(function: str, ref: str = "", element: str = "") -> str:
    """在当前网页上下文执行 JS 函数表达式（如 `() => document.title`）。"""
    res = await _BROWSER_BRIDGE.execute_browser_tool(
        "browser_eval",
        {"function": function, "ref": ref, "element": element},
    )
    _audit("browser_eval", ok=bool(res.get("ok")))
    return _json(res)


def _check_macos_permissions(*, prompt_accessibility: bool = False) -> dict[str, Any]:
    if sys.platform != "darwin":
        return {"supported": False}
    acc_ok: bool | None = None
    scr_ok: bool | None = None
    try:
        app_svc = ctypes.CDLL("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices")
        if prompt_accessibility:
            cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
            cf.CFDictionaryCreate.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.c_long,
                ctypes.c_void_p,
                ctypes.c_void_p,
            ]
            cf.CFDictionaryCreate.restype = ctypes.c_void_p
            cf.CFRelease.argtypes = [ctypes.c_void_p]
            key = ctypes.c_void_p.in_dll(app_svc, "kAXTrustedCheckOptionPrompt")
            val = ctypes.c_void_p.in_dll(cf, "kCFBooleanTrue")
            keys = (ctypes.c_void_p * 1)(key.value)
            vals = (ctypes.c_void_p * 1)(val.value)
            opts = cf.CFDictionaryCreate(None, keys, vals, 1, None, None)
            try:
                app_svc.AXIsProcessTrustedWithOptions.argtypes = [ctypes.c_void_p]
                app_svc.AXIsProcessTrustedWithOptions.restype = ctypes.c_bool
                acc_ok = bool(app_svc.AXIsProcessTrustedWithOptions(opts))
            finally:
                if opts:
                    cf.CFRelease(opts)
        else:
            app_svc.AXIsProcessTrusted.restype = ctypes.c_bool
            acc_ok = bool(app_svc.AXIsProcessTrusted())
    except Exception as exc:
        logger.debug("检测 Accessibility 权限异常: %s", exc)

    try:
        cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
        cg.CGPreflightScreenCaptureAccess.restype = ctypes.c_bool
        scr_ok = bool(cg.CGPreflightScreenCaptureAccess())
    except Exception as exc:
        logger.debug("检测 ScreenCapture 权限异常: %s", exc)

    return {
        "accessibility_trusted": acc_ok,
        "screen_recording_granted": scr_ok,
        "prompted_accessibility": bool(prompt_accessibility),
    }


def _get_frontmost_app() -> str:
    if sys.platform != "darwin":
        return ""
    try:
        res = subprocess.run(
            [
                "/usr/bin/osascript",
                "-e",
                'tell application "System Events" to get name of first application process whose frontmost is true',
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
        )
        return (res.stdout or "").strip() if res.returncode == 0 else ""
    except Exception:
        return ""


@mcp.tool()
def osascript(script: str, language: str = "AppleScript", timeout_sec: int = 30) -> str:
    """在 macOS 上执行 AppleScript 或 JavaScript (JXA) 脚本以控制原生应用、窗口或系统通知。"""
    src = str(script or "").strip()
    if not src:
        return _json({"ok": False, "error": "script 不能为空"})
    if sys.platform != "darwin":
        return _json({"ok": False, "error": "osascript 仅支持 macOS"})
    lang_raw = str(language or "AppleScript").strip().lower()
    lang = "JavaScript" if lang_raw in ("javascript", "js", "jxa") else "AppleScript"
    timeout = max(1, min(int(timeout_sec or 30), 120))
    started = time.time()
    try:
        res = subprocess.run(
            ["/usr/bin/osascript", "-l", lang, "-"],
            input=src,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        elapsed = round(time.time() - started, 3)
        _audit("osascript", lang=lang, code=res.returncode, elapsed=elapsed)
        return _json(
            {
                "ok": res.returncode == 0,
                "language": lang,
                "exit_code": res.returncode,
                "elapsed_sec": elapsed,
                "stdout": (res.stdout or "").strip()[:MAX_COMMAND_OUT],
                "stderr": (res.stderr or "").strip()[:MAX_COMMAND_OUT],
            }
        )
    except subprocess.TimeoutExpired:
        _audit("osascript", lang=lang, timeout=True)
        return _json({"ok": False, "language": lang, "error": f"osascript 执行超时（{timeout}s）"})
    except Exception as exc:
        return _json({"ok": False, "language": lang, "error": str(exc)})


@mcp.tool()
async def system_status(check_browser: bool = False, prompt_accessibility: bool = False) -> str:
    """一键自检本机 Mac 状态：系统版本/负载、当前前台应用、辅助功能与录屏权限、后台任务与 Chrome 桥接状态。"""
    perms = _check_macos_permissions(prompt_accessibility=prompt_accessibility)
    bg = _BG_POOL.list_tasks()
    tasks = bg.get("tasks") or []
    running_count = sum(1 for t in tasks if t.get("running"))
    browser = await _BROWSER_BRIDGE.execute_browser_tool("browser_status", {"connect": bool(check_browser)})
    load_avg = list(os.getloadavg()) if hasattr(os, "getloadavg") else []
    info = {
        "ok": True,
        "hostname": socket.gethostname(),
        "platform": sys.platform,
        "macos_version": platform.mac_ver()[0] if sys.platform == "darwin" else "",
        "arch": platform.machine(),
        "load_avg_1_5_15": [round(x, 2) for x in load_avg],
        "frontmost_app": _get_frontmost_app(),
        "permissions": perms,
        "background_tasks": {
            "running": running_count,
            "total": len(tasks),
            "tasks": tasks[:10],
        },
        "browser": browser,
    }
    _audit("system_status", check_browser=check_browser, prompt_accessibility=prompt_accessibility)
    return _json(info)


def _parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="macOS Local MCP Server")
    parser.add_argument(
        "--pair",
        "--unlock-auth",
        dest="pair",
        action="store_true",
        help="临时开放 OAuth 注册与授权窗口，并在终端打印一次性配对码",
    )
    parser.add_argument(
        "--pair-minutes",
        type=int,
        default=OAUTH_PAIR_MINUTES,
        help=f"配对窗口开放分钟数（默认 {OAUTH_PAIR_MINUTES}）",
    )
    parser.add_argument(
        "--pair-multi",
        action="store_true",
        help="允许在配对窗口内连续授权多个客户端（默认成功 1 次后自动重新上锁）",
    )
    return parser.parse_args(argv)


def _configure_startup_auth(args: argparse.Namespace) -> None:
    global OAUTH_ADMIN_PASSWORD
    if args.pair:
        had_always_open = _OAUTH_SECURITY.always_open
        mins = max(1, min(int(args.pair_minutes or OAUTH_PAIR_MINUTES), 60))
        pin = _OAUTH_SECURITY.enable_pairing_window(minutes=mins, multi=bool(args.pair_multi))
        mode_desc = "窗口内多次配对" if args.pair_multi else "单次配对后自动上锁"
        if had_always_open:
            logger.warning("ℹ️ 检测到 --pair 参数，本次启动已自动忽略 ALLOW_NEW_OAUTH=1，配对窗口结束后将严格上锁")
        logger.warning(
            "🔓 已开启 OAuth 配对模式（%d 分钟有效，%s）\n"
            "   一次性配对码 (PIN): %s\n"
            "   请在浏览器授权页输入此配对码，切勿泄露给他人。",
            mins,
            mode_desc,
            pin,
        )
        return

    if _OAUTH_SECURITY.always_open:
        if not OAUTH_ADMIN_PASSWORD:
            OAUTH_ADMIN_PASSWORD = secrets.token_urlsafe(16)
            logger.warning(
                "⚠️ ALLOW_NEW_OAUTH=1 且未配置 OAUTH_ADMIN_PASSWORD，已生成本次启动随机密码: %s",
                OAUTH_ADMIN_PASSWORD,
            )
        elif len(OAUTH_ADMIN_PASSWORD) < OAUTH_MIN_PASSWORD_LEN or OAUTH_ADMIN_PASSWORD.lower().startswith("change-me"):
            raise SystemExit(
                f"❌ ALLOW_NEW_OAUTH=1 时 OAUTH_ADMIN_PASSWORD 必须至少 {OAUTH_MIN_PASSWORD_LEN} 位且不能使用示例弱密码；"
                "推荐改为 ALLOW_NEW_OAUTH=0 并使用 `./run.sh --pair` 配对。"
            )
        logger.warning("⚠️ ALLOW_NEW_OAUTH=1：OAuth 新授权入口常开（已启用防爆破限流与 redirect_uri 白名单）")
    else:
        logger.info("🔒 OAuth 新授权入口已默认锁定（已配对 Token 照常可用；配对新设备请使用 `./run.sh --pair`）")


def main(argv: list[str] | None = None) -> None:
    args = _parse_cli_args(argv)
    _configure_startup_auth(args)
    logger.info(
        "🚀 启动 macOS Local MCP: http://%s:%s/mcp (public=%s, browser_mode=%s, oauth_open=%s)",
        HOST,
        PORT,
        PUBLIC_BASE_URL or "未配置",
        _BROWSER_BRIDGE.mode,
        _OAUTH_SECURITY.is_enrollment_open(),
    )
    try:
        mcp.run(transport="streamable-http")
    finally:
        _BG_POOL.close_all()
        if _BROWSER_BRIDGE.is_running:
            try:
                asyncio.run(_BROWSER_BRIDGE.close())
            except Exception:
                pass


if __name__ == "__main__":
    main()
