"""Managed `@playwright/mcp` browser bridge (`LocalBrowserBridge`) for macOS Chrome/Edge."""

from __future__ import annotations

import asyncio
import base64
from contextlib import AsyncExitStack
import io
import logging
import os
from pathlib import Path
import re
import shutil
import sys
from typing import Any
from urllib.parse import unquote, urlparse

logger = logging.getLogger("macos_local_mcp.browser_bridge")

DEFAULT_BROWSER_MODE = "extension"  # "extension" | "persistent"
DEFAULT_BROWSER_CHANNEL = "chrome"
DEFAULT_SESSION_NAME = "LocalMCP"
DEFAULT_SESSION_COLOR = "blue"
DEFAULT_REDACT_PARAMS = "access_token,token,code,secret,password,key,api_key"
DEFAULT_SNAPSHOT_MAX_CHARS = 24000
PLAYWRIGHT_EXTENSION_ID = "mmlmfjhmonkocbjadbfplnigmagldckm"

_BLOCKED_URL_SCHEMES = frozenset({"file", "chrome", "edge", "about", "javascript", "data"})

_SENSITIVE_URL_RE = re.compile(
    r"(?:alipay\.com|pay\.weixin\.qq\.com|paypal\.com/checkout|checkout\.stripe\.com|"
    r"chase\.com|bankofamerica\.com|wellsfargo\.com|citibank\.com|"
    r"1password|bitwarden|lastpass|keepass|settings/passwords|"
    r"(?:^|[./])(?:ebank|onlinebank)(?:[./]|$)|icbc\.com\.cn|cmbchina\.com|ccb\.com|boc\.cn|abchina\.com)",
    re.I,
)

_SENSITIVE_PAGE_TITLE_RE = re.compile(
    r"(?:密码管理|password\s*manager|1password|bitwarden|keepass|网上银行|付款确认|收银台)",
    re.I,
)


def normalize_extension_token(raw: str) -> str:
    """Normalize copied `PLAYWRIGHT_MCP_EXTENSION_TOKEN=...` strings."""
    val = str(raw or "").strip()
    if not val:
        return ""
    if val.lower().startswith("export "):
        val = val[7:].strip()
    if "=" in val:
        head, tail = val.split("=", 1)
        if head.strip().upper() == "PLAYWRIGHT_MCP_EXTENSION_TOKEN":
            val = tail.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        val = val[1:-1].strip()
    return val


def check_browser_url_safety(url: str) -> str | None:
    """Validate URL against scheme & banking/password-vault guardrails (best-effort defense-in-depth)."""
    raw = re.sub(r"[\x00-\x1f\x7f]+", "", str(url or "")).strip()
    if not raw:
        return "目标 URL 不能为空"
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme in _BLOCKED_URL_SCHEMES:
        return f"安全护栏拦截：禁止浏览器工具直接打开 `{scheme}://` 协议地址"
    if scheme not in ("http", "https") or not parsed.netloc:
        return f"安全护栏拦截：仅允许完整 http/https 网址，收到 `{scheme or 'missing-scheme'}://`"
    decoded = unquote(raw)
    if _SENSITIVE_URL_RE.search(raw) or _SENSITIVE_URL_RE.search(decoded):
        return "安全护栏拦截：检测到银行、支付收银台或密码库地址，请手动在浏览器中操作"
    return None


def compress_image_to_webp_b64(
    raw_b64: str,
    *,
    max_edge: int = 1280,
    quality: int = 76,
) -> tuple[str, int, int]:
    """Resize and compress PNG/JPEG base64 from Playwright into compact WebP base64."""
    raw_bytes = base64.b64decode(raw_b64)
    try:
        from PIL import Image

        with Image.open(io.BytesIO(raw_bytes)) as img:
            rgb = img.convert("RGB")
            w, h = rgb.size
            if max(w, h) > max_edge:
                scale = max_edge / float(max(w, h))
                w = max(1, int(round(w * scale)))
                h = max(1, int(round(h * scale)))
                rgb = rgb.resize((w, h), Image.Resampling.LANCZOS)
            buf = io.BytesIO()
            rgb.save(buf, format="WEBP", quality=quality, method=4)
            return base64.b64encode(buf.getvalue()).decode("ascii"), w, h
    except Exception as exc:
        logger.debug("浏览器截图 WebP 压缩回退原图: %s", exc)
        return raw_b64, 0, 0


def resolve_npx_executable() -> str | None:
    """Resolve `npx` across Homebrew, nvm, fnm, Volta, and standard PATH on macOS."""
    found = shutil.which("npx")
    if found:
        return found
    if sys.platform == "darwin":
        home = Path.home()
        candidates = [
            Path("/opt/homebrew/bin/npx"),
            Path("/usr/local/bin/npx"),
            home / ".local" / "bin" / "npx",
            home / ".local" / "node" / "bin" / "npx",
            home / ".volta" / "bin" / "npx",
        ]
        nvm_dir = home / ".nvm" / "versions" / "node"
        if nvm_dir.is_dir():
            candidates.extend(sorted(nvm_dir.glob("*/bin/npx"), reverse=True))
        fnm_dir = home / ".fnm" / "node-versions"
        if fnm_dir.is_dir():
            candidates.extend(sorted(fnm_dir.glob("*/installation/bin/npx"), reverse=True))
        for cand in candidates:
            if cand.is_file():
                return str(cand)
    return None


def detect_extension_profile_dir(
    browser_channel: str = DEFAULT_BROWSER_CHANNEL,
    *,
    app_support_dir: Path | None = None,
) -> str:
    """Auto-detect which Chrome/Edge profile has the Microsoft Playwright MCP Extension installed."""
    ch = str(browser_channel or DEFAULT_BROWSER_CHANNEL).strip().lower()
    base_dir = Path(app_support_dir) if app_support_dir is not None else (Path.home() / "Library" / "Application Support")
    user_data = (
        base_dir / "Microsoft Edge"
        if ch in ("msedge", "edge")
        else base_dir / "Google" / "Chrome"
    )
    if not user_data.is_dir():
        return ""

    default_ext = user_data / "Default" / "Extensions" / PLAYWRIGHT_EXTENSION_ID
    if default_ext.is_dir():
        return ""

    matches: list[tuple[float, str]] = []
    try:
        for child in user_data.iterdir():
            if not child.is_dir():
                continue
            ext_dir = child / "Extensions" / PLAYWRIGHT_EXTENSION_ID
            if ext_dir.is_dir():
                try:
                    mtime = ext_dir.stat().st_mtime
                except OSError:
                    mtime = 0.0
                matches.append((mtime, child.name))
    except OSError:
        return ""
    if not matches:
        return ""
    matches.sort(reverse=True)
    return matches[0][1]


class LocalBrowserBridge:
    """Lazy-started `@playwright/mcp` stdio subprocess bridge."""

    def __init__(
        self,
        *,
        mode: str = DEFAULT_BROWSER_MODE,
        extension_token: str = "",
        browser_channel: str = DEFAULT_BROWSER_CHANNEL,
        profile_dir_name: str = "",
        user_data_dir: Path | None = None,
        session_name: str = DEFAULT_SESSION_NAME,
        session_color: str = DEFAULT_SESSION_COLOR,
        npx_command: str | None = None,
    ) -> None:
        norm_mode = str(mode or DEFAULT_BROWSER_MODE).strip().lower()
        self.mode: str = norm_mode if norm_mode in ("extension", "persistent") else DEFAULT_BROWSER_MODE
        self.extension_token: str = normalize_extension_token(extension_token)
        self.browser_channel: str = str(browser_channel or DEFAULT_BROWSER_CHANNEL).strip() or DEFAULT_BROWSER_CHANNEL
        self.profile_dir_name: str = str(profile_dir_name or "").strip()
        self.user_data_dir: Path = (
            Path(user_data_dir)
            if user_data_dir is not None
            else (Path.home() / ".cache" / "macos-local-mcp" / "browser-profile")
        )
        self.session_name: str = str(session_name or DEFAULT_SESSION_NAME).strip() or DEFAULT_SESSION_NAME
        self.session_color: str = str(session_color or DEFAULT_SESSION_COLOR).strip() or DEFAULT_SESSION_COLOR
        self._npx_override: str | None = npx_command

        self._lock = asyncio.Lock()
        self._owner_task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None
        self._session: Any = None
        self._available_tools: set[str] = set()
        self._tool_schemas: dict[str, dict[str, Any]] = {}
        self._last_error: str = ""

    @property
    def is_running(self) -> bool:
        return (
            self._session is not None
            and self._owner_task is not None
            and not self._owner_task.done()
        )

    def effective_extension_token(self) -> str:
        return self.extension_token or normalize_extension_token(
            os.environ.get("PLAYWRIGHT_MCP_EXTENSION_TOKEN", "")
        )

    def build_launch_spec(self) -> tuple[str, list[str], dict[str, str]]:
        npx = self._npx_override or resolve_npx_executable()
        if not npx:
            raise RuntimeError("未检测到 Node.js / npx，请先在本机安装 Node.js 18+ 以启用 Playwright MCP 浏览器桥接")

        args: list[str] = [
            "-y",
            "@playwright/mcp@latest",
            "--browser",
            self.browser_channel,
            "--ignore-roots",
            "--image-responses",
            "allow",
            "--redact-url-params",
            DEFAULT_REDACT_PARAMS,
        ]
        if self.mode == "extension":
            args.extend(
                [
                    "--extension",
                    "--session-name",
                    self.session_name,
                    "--session-color",
                    self.session_color,
                ]
            )
            eff_profile = self.profile_dir_name or detect_extension_profile_dir(self.browser_channel)
            if eff_profile:
                args.extend(["--profile-dir-name", eff_profile])
        else:
            self.user_data_dir.mkdir(parents=True, exist_ok=True)
            args.extend(["--user-data-dir", str(self.user_data_dir)])

        env = dict(os.environ)
        token = self.effective_extension_token()
        if token:
            env["PLAYWRIGHT_MCP_EXTENSION_TOKEN"] = token
        return npx, args, env

    async def ensure_connected(self, *, timeout: float = 45.0) -> Any:
        async with self._lock:
            if self.is_running:
                return self._session
            if self._owner_task is not None:
                await self._stop_owner_locked()
            return await self._connect_locked(timeout=timeout)

    async def _session_owner_loop(
        self,
        *,
        timeout: float,
        ready_fut: asyncio.Future[Any],
        stop_event: asyncio.Event,
    ) -> None:
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        try:
            cmd, args, env = self.build_launch_spec()
            params = StdioServerParameters(command=cmd, args=args, env=env)
            async with AsyncExitStack() as stack:
                errlog: Any = sys.stderr
                if errlog is None or getattr(errlog, "closed", False):
                    errlog = stack.enter_context(open(os.devnull, "w", encoding="utf-8"))
                read_stream, write_stream = await asyncio.wait_for(
                    stack.enter_async_context(stdio_client(params, errlog=errlog)),
                    timeout=timeout,
                )
                session = await stack.enter_async_context(ClientSession(read_stream, write_stream))
                await asyncio.wait_for(session.initialize(), timeout=25.0)
                tools_resp = await asyncio.wait_for(session.list_tools(), timeout=15.0)
                tools_list = getattr(tools_resp, "tools", None) or []
                self._available_tools = {
                    str(t.name)
                    for t in tools_list
                    if getattr(t, "name", None)
                }
                self._tool_schemas = {
                    str(t.name): (getattr(t, "inputSchema", None) or {})
                    for t in tools_list
                    if getattr(t, "name", None)
                }
                self._session = session
                self._last_error = ""
                logger.info(
                    "🌐 已启动本地 @playwright/mcp (%s 模式)，发现 %d 个底层工具",
                    self.mode,
                    len(self._available_tools),
                )
                if not ready_fut.done():
                    ready_fut.set_result(session)
                await stop_event.wait()
        except asyncio.CancelledError:
            if not ready_fut.done():
                ready_fut.cancel()
            raise
        except BaseException as exc:
            self._last_error = str(exc).strip() or type(exc).__name__
            if not ready_fut.done():
                ready_fut.set_exception(exc)
        finally:
            if self._stop_event is stop_event:
                self._session = None
                self._available_tools.clear()
                self._tool_schemas.clear()
                self._stop_event = None
                self._owner_task = None

    async def _connect_locked(self, *, timeout: float = 45.0) -> Any:
        loop = asyncio.get_running_loop()
        ready_fut: asyncio.Future[Any] = loop.create_future()
        stop_event = asyncio.Event()
        task = asyncio.create_task(
            self._session_owner_loop(timeout=timeout, ready_fut=ready_fut, stop_event=stop_event),
            name="macos-local-mcp-playwright-owner",
        )
        self._stop_event = stop_event
        self._owner_task = task
        try:
            return await asyncio.wait_for(asyncio.shield(ready_fut), timeout=timeout + 45.0)
        except BaseException:
            await self._stop_owner_locked()
            raise

    async def _stop_owner_locked(self) -> None:
        task = self._owner_task
        stop_event = self._stop_event
        self._session = None
        self._available_tools.clear()
        self._tool_schemas.clear()
        self._owner_task = None
        self._stop_event = None
        if stop_event is not None:
            stop_event.set()
        if task is not None and not task.done():
            try:
                await asyncio.wait_for(task, timeout=5.0)
            except asyncio.TimeoutError:
                task.cancel()
                try:
                    await asyncio.wait_for(task, timeout=3.0)
                except Exception:
                    pass
            except BaseException as exc:
                logger.debug("关闭本地 Playwright MCP 子进程异常: %s", exc)

    async def close(self) -> None:
        async with self._lock:
            await self._stop_owner_locked()

    def _pick_tool(self, *candidates: str) -> str:
        for name in candidates:
            if name in self._available_tools:
                return name
        return candidates[0]

    def _adapt_tool_arguments(self, mcp_tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        schema = self._tool_schemas.get(mcp_tool)
        if not isinstance(schema, dict):
            return dict(arguments)
        props = schema.get("properties")
        if not isinstance(props, dict):
            return dict(arguments)

        adapted = dict(arguments)
        if "target" in props and "ref" not in props and "ref" in adapted:
            ref_val = adapted.pop("ref")
            if not adapted.get("target") and ref_val:
                adapted["target"] = ref_val
        elif "ref" in props and "target" not in props and "target" in adapted:
            target_val = adapted.pop("target")
            if not adapted.get("ref") and target_val:
                adapted["ref"] = target_val

        if "fields" in adapted and isinstance(adapted["fields"], list):
            item_props = (
                (props.get("fields") or {}).get("items", {}).get("properties", {})
                if isinstance(props.get("fields"), dict)
                else {}
            )
            if isinstance(item_props, dict):
                new_fields: list[Any] = []
                for item in adapted["fields"]:
                    if not isinstance(item, dict):
                        new_fields.append(item)
                        continue
                    fcopy = dict(item)
                    if "target" in item_props and "ref" not in item_props and "ref" in fcopy:
                        val = fcopy.pop("ref")
                        if not fcopy.get("target") and val:
                            fcopy["target"] = val
                    elif "ref" in item_props and "target" not in item_props and "target" in fcopy:
                        val = fcopy.pop("target")
                        if not fcopy.get("ref") and val:
                            fcopy["ref"] = val
                    new_fields.append(fcopy)
                adapted["fields"] = new_fields

        required = schema.get("required")
        if isinstance(required, list):
            for key in required:
                if key not in adapted and isinstance(props.get(key), dict) and "default" in props[key]:
                    adapted[key] = props[key]["default"]
        return adapted

    async def _call_mcp(
        self,
        mcp_tool: str,
        arguments: dict[str, Any],
        *,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        last_err_msg = ""
        res: Any = None
        for attempt in range(2):
            session = await self.ensure_connected()
            call_args = self._adapt_tool_arguments(mcp_tool, arguments)
            try:
                res = await asyncio.wait_for(session.call_tool(mcp_tool, call_args), timeout=timeout)
                break
            except asyncio.TimeoutError:
                last_err_msg = f"操作超时（超过 {int(timeout)}s 未收到 Chrome 扩展响应）"
                self._last_error = last_err_msg
                break
            except Exception as exc:
                err_name = type(exc).__name__
                err_detail = str(exc).strip()
                last_err_msg = f"{err_name}: {err_detail}" if err_detail else err_name
                self._last_error = last_err_msg
                err_lower = last_err_msg.lower()
                if any(k in err_lower for k in ("closed", "broken pipe", "eof", "connection", "stream")):
                    await self.close()
                    if attempt == 0:
                        logger.info("🔄 检测到 Playwright MCP 管道中断 (%s)，正在自动重连重试一次...", last_err_msg)
                        continue
                break

        if res is None:
            hint = ""
            if self.mode == "extension":
                hint = (
                    "（请确认本机 Chrome 已打开且已安装「Playwright MCP Bridge」扩展；"
                    "可在 .env 配置 PLAYWRIGHT_MCP_EXTENSION_TOKEN 以免重复弹窗）"
                )
            return {"ok": False, "error": f"Playwright MCP 调用 `{mcp_tool}` 失败: {last_err_msg}{hint}"}

        text_parts: list[str] = []
        image_b64 = ""
        img_w = 0
        img_h = 0
        for block in getattr(res, "content", None) or []:
            btype = str(getattr(block, "type", "") or "")
            if btype == "text" or hasattr(block, "text"):
                txt = str(getattr(block, "text", "") or "")
                if txt:
                    text_parts.append(txt)
            elif btype == "image" or hasattr(block, "data"):
                raw_b64 = str(getattr(block, "data", "") or "").strip()
                if raw_b64 and not image_b64:
                    image_b64, img_w, img_h = await asyncio.to_thread(compress_image_to_webp_b64, raw_b64)

        combined = "\n".join(text_parts).strip()
        is_error = bool(getattr(res, "isError", False))

        if not is_error and combined and _SENSITIVE_PAGE_TITLE_RE.search(combined[:1200]):
            return {
                "ok": False,
                "code": "sensitive_page",
                "error": "安全护栏拦截：检测到当前网页属于密码库、网银或支付收银台页面，已隐藏内容并中止自动交互",
            }

        if len(combined) > DEFAULT_SNAPSHOT_MAX_CHARS:
            combined = (
                combined[:DEFAULT_SNAPSHOT_MAX_CHARS]
                + f"\n... [快照已截断，原始长度 {len(combined)} 字符]"
            )

        out: dict[str, Any] = {
            "ok": not is_error,
            "mcp_tool": mcp_tool,
            "output": combined or "ok",
        }
        if is_error:
            out["error"] = combined or f"Playwright MCP 工具 `{mcp_tool}` 返回错误"
        if image_b64:
            out["image_b64"] = image_b64
            out["mime"] = "image/webp"
            if img_w and img_h:
                out["screenshot_size"] = [img_w, img_h]
        return out

    async def execute_browser_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        args = dict(arguments or {})
        if tool_name == "browser_status":
            return await self._tool_status(args)
        if tool_name == "browser_snapshot":
            return await self._tool_snapshot(args)
        if tool_name == "browser_navigate":
            return await self._tool_navigate(args)
        if tool_name == "browser_interact":
            return await self._tool_interact(args)
        if tool_name == "browser_eval":
            return await self._tool_eval(args)
        return {"ok": False, "error": f"不支持的浏览器工具: {tool_name}"}

    async def _tool_status(self, args: dict[str, Any]) -> dict[str, Any]:
        npx = self._npx_override or resolve_npx_executable()
        token_configured = bool(self.effective_extension_token())
        info: dict[str, Any] = {
            "ok": True,
            "mode": self.mode,
            "browser_channel": self.browser_channel,
            "session_name": self.session_name,
            "npx_available": bool(npx),
            "extension_token_configured": token_configured,
            "running": self.is_running,
            "available_mcp_tools": sorted(self._available_tools),
        }
        if self._last_error:
            info["last_error"] = self._last_error
        if bool(args.get("connect")) or self.is_running:
            if not npx:
                info["ok"] = False
                info["error"] = "本机未找到 npx，无法启动 @playwright/mcp"
                return info
            tab_tool = self._pick_tool("browser_tabs", "browser_tab_list")
            tab_args = {"action": "list"} if tab_tool == "browser_tabs" else {}
            res = await self._call_mcp(tab_tool, tab_args, timeout=30.0)
            info["running"] = self.is_running
            info["available_mcp_tools"] = sorted(self._available_tools)
            if res.get("ok"):
                info["tabs"] = res.get("output", "")
            else:
                info["connect_error"] = res.get("error", "")
        return info

    async def _tool_snapshot(self, args: dict[str, Any]) -> dict[str, Any]:
        snap_tool = self._pick_tool("browser_snapshot")
        res = await self._call_mcp(snap_tool, {}, timeout=45.0)
        if not res.get("ok"):
            return res
        if bool(args.get("with_screenshot")):
            shot_tool = self._pick_tool("browser_take_screenshot")
            shot_args: dict[str, Any] = {"fullPage": True} if args.get("full_page") else {}
            shot_res = await self._call_mcp(shot_tool, shot_args, timeout=30.0)
            if shot_res.get("image_b64"):
                res["image_b64"] = shot_res["image_b64"]
                res["mime"] = shot_res.get("mime", "image/webp")
                if shot_res.get("screenshot_size"):
                    res["screenshot_size"] = shot_res["screenshot_size"]
            elif not shot_res.get("ok"):
                res["screenshot_warning"] = shot_res.get("error", "网页截图失败")
        return res

    async def _tool_navigate(self, args: dict[str, Any]) -> dict[str, Any]:
        action = str(args.get("action") or "goto").strip().lower()
        if action == "back":
            return await self._call_mcp(self._pick_tool("browser_navigate_back"), {}, timeout=45.0)
        if action == "reload":
            return await self._call_mcp(
                self._pick_tool("browser_evaluate"),
                {"function": "() => { location.reload(); return location.href; }"},
                timeout=45.0,
            )

        url = str(args.get("url") or "").strip()
        if url and "://" not in url:
            url = f"https://{url}"
        err = check_browser_url_safety(url)
        if err:
            return {"ok": False, "code": "blocked_url", "error": err}
        return await self._call_mcp(self._pick_tool("browser_navigate"), {"url": url}, timeout=60.0)

    async def _tool_interact(self, args: dict[str, Any]) -> dict[str, Any]:
        action = str(args.get("action") or "").strip().lower()
        ref = str(args.get("ref") or args.get("target") or "").strip()
        element = str(args.get("element") or ref or "target element").strip()

        if action in ("click", "double_click"):
            if not ref:
                return {"ok": False, "error": f"browser_interact({action}) 必须提供来自 browser_snapshot 的元素 `ref`"}
            payload: dict[str, Any] = {"ref": ref, "element": element}
            if action == "double_click":
                payload["doubleClick"] = True
            if args.get("button") in ("left", "right", "middle"):
                payload["button"] = args["button"]
            return await self._call_mcp(self._pick_tool("browser_click"), payload)

        if action == "type":
            if not ref:
                return {"ok": False, "error": "browser_interact(type) 必须提供输入框的 `ref`"}
            payload = {"ref": ref, "element": element, "text": str(args.get("text") or "")}
            if args.get("submit") is not None:
                payload["submit"] = bool(args["submit"])
            if args.get("slowly") is not None:
                payload["slowly"] = bool(args["slowly"])
            return await self._call_mcp(self._pick_tool("browser_type"), payload)

        if action == "fill_form":
            fields = args.get("fields")
            if not isinstance(fields, list) or not fields:
                return {"ok": False, "error": "browser_interact(fill_form) 需要非空数组 `fields`"}
            return await self._call_mcp(self._pick_tool("browser_fill_form"), {"fields": fields})

        if action == "press_key":
            key = str(args.get("key") or "").strip()
            if not key:
                return {"ok": False, "error": "browser_interact(press_key) 必须提供 `key`（如 Enter、Escape、ArrowDown）"}
            return await self._call_mcp(self._pick_tool("browser_press_key"), {"key": key})

        if action == "hover":
            if not ref:
                return {"ok": False, "error": "browser_interact(hover) 必须提供元素 `ref`"}
            return await self._call_mcp(self._pick_tool("browser_hover"), {"ref": ref, "element": element})

        if action == "select_option":
            if not ref:
                return {"ok": False, "error": "browser_interact(select_option) 必须提供下拉框 `ref`"}
            vals = args.get("values")
            if isinstance(vals, str):
                vals = [vals]
            if not isinstance(vals, list) or not vals:
                return {"ok": False, "error": "browser_interact(select_option) 必须提供 `values` 数组"}
            return await self._call_mcp(
                self._pick_tool("browser_select_option"),
                {"ref": ref, "element": element, "values": [str(v) for v in vals]},
            )

        if action == "wait":
            payload = {}
            if args.get("text"):
                payload["text"] = str(args["text"])
            if args.get("text_gone"):
                payload["textGone"] = str(args["text_gone"])
            if args.get("time_sec") is not None:
                payload["time"] = max(0.2, min(30.0, float(args["time_sec"])))
            if not payload:
                payload["time"] = 1.5
            return await self._call_mcp(self._pick_tool("browser_wait_for"), payload, timeout=45.0)

        if action == "handle_dialog":
            payload = {"accept": bool(args.get("accept", True))}
            if args.get("prompt_text"):
                payload["promptText"] = str(args["prompt_text"])
            return await self._call_mcp(self._pick_tool("browser_handle_dialog"), payload)

        if action in ("tabs_list", "tabs_select", "tabs_new", "tabs_close"):
            sub = action.split("_", 1)[1]
            tool = self._pick_tool("browser_tabs", f"browser_tab_{sub}")
            if tool == "browser_tabs":
                payload = {"action": sub}
                if args.get("tab_index") is not None:
                    payload["index"] = int(args["tab_index"])
                return await self._call_mcp(tool, payload)
            payload = {"index": int(args["tab_index"])} if args.get("tab_index") is not None else {}
            return await self._call_mcp(tool, payload)

        if action == "scroll":
            dy = int(args.get("delta_y") if args.get("delta_y") is not None else 600)
            dx = int(args.get("delta_x") or 0)
            return await self._call_mcp(
                self._pick_tool("browser_evaluate"),
                {"function": f"() => {{ window.scrollBy({dx}, {dy}); return {{x: window.scrollX, y: window.scrollY}}; }}"},
            )

        if action == "console":
            return await self._call_mcp(self._pick_tool("browser_console_messages"), {})

        if action == "network":
            return await self._call_mcp(self._pick_tool("browser_network_requests"), {})

        if action == "screenshot":
            shot_args = {"fullPage": True} if args.get("full_page") else {}
            return await self._call_mcp(self._pick_tool("browser_take_screenshot"), shot_args, timeout=30.0)

        return {
            "ok": False,
            "error": (
                f"不支持的 browser_interact 动作: {action!r}。"
                "支持: click/double_click/type/fill_form/press_key/hover/select_option/"
                "wait/handle_dialog/tabs_list/tabs_select/tabs_new/tabs_close/scroll/console/network/screenshot"
            ),
        }

    async def _tool_eval(self, args: dict[str, Any]) -> dict[str, Any]:
        fn_src = str(args.get("function") or "").strip()
        if not fn_src:
            return {"ok": False, "error": "browser_eval 必须提供 JS 函数表达式 `function`（如 `() => document.title`）"}
        decoded_src = unquote(fn_src)
        if re.search(r"\b(?:file|chrome|edge)://", decoded_src, re.I) or _SENSITIVE_URL_RE.search(decoded_src):
            return {"ok": False, "code": "blocked_eval", "error": "安全护栏拦截：browser_eval 脚本中包含受保护协议或敏感支付/密码库域名"}
        payload: dict[str, Any] = {"function": fn_src}
        ref = str(args.get("ref") or args.get("target") or "").strip()
        if ref:
            payload["ref"] = ref
            payload["element"] = str(args.get("element") or ref)
        return await self._call_mcp(self._pick_tool("browser_evaluate"), payload)
