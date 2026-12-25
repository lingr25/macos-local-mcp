"""Self-contained macOS smart screenshot tool with Retina framing, lock-screen & privacy window guardrails."""

from __future__ import annotations

import base64
import ctypes
import io
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

logger = logging.getLogger("macos_local_mcp.macos_capture")

CAPTURE_SCOPES = ("smart", "active_window", "full_screen")

_SENSITIVE_WINDOW_KEYWORDS = (
    "1password",
    "bitwarden",
    "keepass",
    "lastpass",
    "enpass",
    "authenticator",
    "inprivate",
    "incognito",
    "无痕",
    "隐私浏览",
    "private browsing",
    ".env",
    "id_rsa",
    "id_ed25519",
    "私钥",
    "密码管理器",
    "支付宝",
    "网银",
    "收银台",
)

_CODING_PROCESSES = frozenset(
    {
        "code",
        "cursor",
        "windsurf",
        "antigravity",
        "xcode",
        "pycharm",
        "idea",
        "intellij idea",
        "goland",
        "clion",
        "webstorm",
        "rider",
        "terminal",
        "iterm2",
        "warp",
        "wezterm-gui",
        "wezterm",
        "alacritty",
        "ghostty",
        "kitty",
        "nvim",
        "zed",
        "sublime text",
        "trae",
        "qoder",
    }
)

_CHAT_PROCESSES = frozenset(
    {
        "qq",
        "tim",
        "wechat",
        "weixin",
        "telegram",
        "discord",
        "feishu",
        "lark",
        "dingtalk",
        "slack",
        "messages",
    }
)

_DESKTOP_SHELL_PROCESSES = frozenset(
    {
        "",
        "finder",
        "dock",
        "windowserver",
        "controlcenter",
        "control center",
        "notificationcenter",
        "notification center",
        "spotlight",
        "systemuiserver",
    }
)

_LOCK_SCREEN_PROCESSES = frozenset({"loginwindow", "screensaverengine", "lockscreen"})

_PROBE_CACHE_DIR = Path.home() / ".cache" / "macos-local-mcp"
_PROBE_BIN = _PROBE_CACHE_DIR / "mac-window-probe"
_PROBE_SWIFT = _PROBE_CACHE_DIR / "mac_window_probe.swift"
_PROBE_VER_FILE = _PROBE_CACHE_DIR / "probe_version.txt"
_PROBE_VERSION = "v1.0"
_BUILD_LOCK = threading.Lock()
_CG_LIB: Any = None
_CG_INIT_DONE = False
_CLT_AVAILABLE: bool | None = None


def _has_command_line_tools() -> bool:
    """Check `xcode-select -p` first so `/usr/bin/swiftc` shim never triggers a blocking macOS GUI install popup."""
    global _CLT_AVAILABLE
    if _CLT_AVAILABLE is not None:
        return _CLT_AVAILABLE
    if sys.platform != "darwin":
        _CLT_AVAILABLE = False
        return False
    try:
        res = subprocess.run(
            ["/usr/bin/xcode-select", "-p"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3.0,
        )
        dev_dir = (res.stdout or "").strip()
        _CLT_AVAILABLE = bool(res.returncode == 0 and dev_dir and Path(dev_dir).is_dir())
    except Exception:
        _CLT_AVAILABLE = False
    return _CLT_AVAILABLE

_SWIFT_WINDOW_PROBE_SOURCE = r"""
import Foundation
import AppKit
import CoreGraphics
import ApplicationServices

func primaryScreenHeight() -> Double {
    if let first = NSScreen.screens.first {
        return Double(first.frame.height)
    }
    return Double(CGDisplayBounds(CGMainDisplayID()).height)
}

func collectScreens() -> [[String: Any]] {
    let primaryH = primaryScreenHeight()
    var out: [[String: Any]] = []
    for (idx, scr) in NSScreen.screens.enumerated() {
        let f = scr.frame
        let cgLeft = Int(round(f.origin.x))
        let cgTop = Int(round(primaryH - (f.origin.y + f.size.height)))
        let cgRight = cgLeft + Int(round(f.size.width))
        let cgBottom = cgTop + Int(round(f.size.height))
        out.append([
            "index": idx,
            "is_primary": idx == 0,
            "scale": Double(scr.backingScaleFactor),
            "rect": [cgLeft, cgTop, cgRight, cgBottom],
        ])
    }
    if out.isEmpty {
        let b = CGDisplayBounds(CGMainDisplayID())
        out.append([
            "index": 0,
            "is_primary": true,
            "scale": 2.0,
            "rect": [Int(b.origin.x), Int(b.origin.y), Int(b.origin.x + b.size.width), Int(b.origin.y + b.size.height)],
        ])
    }
    return out
}

func isSessionLocked() -> Bool {
    if let raw = CGSessionCopyCurrentDictionary() as? [String: Any] {
        if let locked = raw["CGSSessionScreenIsLocked"] as? Bool, locked { return true }
        if let lockedNum = raw["CGSSessionScreenIsLocked"] as? NSNumber, lockedNum.intValue != 0 { return true }
        if let onConsole = raw["kCGSSessionOnConsoleKey"] as? Bool, !onConsole { return true }
    }
    if let front = NSWorkspace.shared.frontmostApplication {
        let name = (front.localizedName ?? "").lowercased()
        let bid = (front.bundleIdentifier ?? "").lowercased()
        if name == "loginwindow" || name == "screensaverengine" || bid == "com.apple.loginwindow" || bid == "com.apple.screensaver.engine" {
            return true
        }
    }
    return false
}

func getAXWindowTitle(pid: pid_t) -> String {
    guard AXIsProcessTrusted() else { return "" }
    let app = AXUIElementCreateApplication(pid)
    var focused: CFTypeRef?
    if AXUIElementCopyAttributeValue(app, kAXFocusedWindowAttribute as CFString, &focused) == .success,
       let winRef = focused {
        let winEl = winRef as! AXUIElement
        var titleRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(winEl, kAXTitleAttribute as CFString, &titleRef) == .success,
           let t = titleRef as? String, !t.isEmpty {
            return t
        }
    }
    return ""
}

let locked = isSessionLocked()
let screens = collectScreens()
let frontApp = NSWorkspace.shared.frontmostApplication
let frontPid = Int(frontApp?.processIdentifier ?? 0)
let frontProc = frontApp?.localizedName ?? ""

var rawList: [[String: Any]] = []
if let cfArr = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] {
    rawList = cfArr
}

var windows: [[String: Any]] = []
for item in rawList {
    let layer = (item[kCGWindowLayer as String] as? NSNumber)?.intValue ?? 0
    if layer != 0 { continue }
    let alpha = (item[kCGWindowAlpha as String] as? NSNumber)?.doubleValue ?? 1.0
    if alpha <= 0.01 { continue }
    guard let boundsDict = item[kCGWindowBounds as String] as? [String: Any] else { continue }
    let x = (boundsDict["X"] as? NSNumber)?.doubleValue ?? 0
    let y = (boundsDict["Y"] as? NSNumber)?.doubleValue ?? 0
    let w = (boundsDict["Width"] as? NSNumber)?.doubleValue ?? 0
    let h = (boundsDict["Height"] as? NSNumber)?.doubleValue ?? 0
    if w < 60 || h < 40 { continue }
    let wid = (item[kCGWindowNumber as String] as? NSNumber)?.intValue ?? 0
    let pid = (item[kCGWindowOwnerPID as String] as? NSNumber)?.intValue ?? 0
    let owner = (item[kCGWindowOwnerName as String] as? String) ?? ""
    let title = (item[kCGWindowName as String] as? String) ?? ""
    let rect = [Int(round(x)), Int(round(y)), Int(round(x + w)), Int(round(y + h))]
    windows.append([
        "hwnd": wid,
        "pid": pid,
        "process": owner,
        "title": title,
        "rect": rect,
    ])
}

var frontTitle = ""
if frontPid > 0 {
    if let firstFront = windows.first(where: { ($0["pid"] as? Int) == frontPid && !((($0["title"] as? String) ?? "").isEmpty) }) {
        frontTitle = (firstFront["title"] as? String) ?? ""
    }
    if frontTitle.isEmpty {
        frontTitle = getAXWindowTitle(pid: pid_t(frontPid))
    }
}

let payload: [String: Any] = [
    "ok": true,
    "locked": locked,
    "screens": screens,
    "frontmost": ["pid": frontPid, "process": frontProc, "title": frontTitle],
    "windows": windows,
]
if let data = try? JSONSerialization.data(withJSONObject: payload, options: []),
   let text = String(data: data, encoding: .utf8) {
    print(text)
} else {
    print("{\"ok\":false}")
}
"""


def get_user_idle_seconds() -> float:
    global _CG_LIB, _CG_INIT_DONE
    if sys.platform != "darwin":
        return 0.0
    if not _CG_INIT_DONE:
        _CG_INIT_DONE = True
        try:
            lib = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
            lib.CGEventSourceSecondsSinceLastEventType.argtypes = [ctypes.c_int32, ctypes.c_uint32]
            lib.CGEventSourceSecondsSinceLastEventType.restype = ctypes.c_double
            _CG_LIB = lib
        except Exception:
            _CG_LIB = None
    if _CG_LIB is None:
        return 0.0
    try:
        sec = float(_CG_LIB.CGEventSourceSecondsSinceLastEventType(0, 0xFFFFFFFF))
        return 0.0 if (sec != sec or sec < 0.0) else sec
    except Exception:
        return 0.0


def _ensure_probe_bin() -> Path | None:
    if sys.platform != "darwin" or not _has_command_line_tools():
        return None
    import fcntl

    with _BUILD_LOCK:
        _PROBE_CACHE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock_file = _PROBE_CACHE_DIR / ".build.lock"
        with lock_file.open("a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            tmp_out = _PROBE_CACHE_DIR / f"mac-window-probe.tmp.{os.getpid()}"
            try:
                if (
                    _PROBE_BIN.is_file()
                    and _PROBE_VER_FILE.is_file()
                    and _PROBE_VER_FILE.read_text(encoding="utf-8", errors="ignore").strip() == _PROBE_VERSION
                ):
                    return _PROBE_BIN
                swiftc = shutil.which("swiftc") or ("/usr/bin/swiftc" if Path("/usr/bin/swiftc").is_file() else None)
                if not swiftc:
                    return None
                _PROBE_SWIFT.write_text(_SWIFT_WINDOW_PROBE_SOURCE.strip() + "\n", encoding="utf-8")
                res = subprocess.run(
                    [
                        swiftc,
                        "-O",
                        "-framework",
                        "AppKit",
                        "-framework",
                        "CoreGraphics",
                        "-framework",
                        "ApplicationServices",
                        str(_PROBE_SWIFT),
                        "-o",
                        str(tmp_out),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
                if res.returncode != 0 or not tmp_out.is_file():
                    return None
                tmp_out.chmod(0o755)
                tmp_out.replace(_PROBE_BIN)
                _PROBE_VER_FILE.write_text(_PROBE_VERSION, encoding="utf-8")
                return _PROBE_BIN
            except Exception as exc:
                logger.debug("编译 macOS 窗口采样辅助工具跳过，将回退 osascript: %s", exc)
                return None
            finally:
                tmp_out.unlink(missing_ok=True)
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def _query_window_state() -> dict[str, Any] | None:
    bin_path = _ensure_probe_bin()
    if bin_path is None:
        return None
    try:
        res = subprocess.run([str(bin_path)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3.0)
        for line in reversed((res.stdout or "").strip().splitlines()):
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                data = json.loads(s)
                if isinstance(data, dict) and data.get("ok"):
                    return data
    except Exception:
        pass
    return None


def _fallback_osascript_frontmost() -> tuple[str, str]:
    if sys.platform != "darwin":
        return "", ""
    script = (
        'tell application "System Events"\n'
        "set p to first application process whose frontmost is true\n"
        "set pname to name of p\n"
        'set wtitle to ""\n'
        "try\n"
        "set wtitle to name of front window of p\n"
        "end try\n"
        'return pname & "\t" & wtitle\n'
        "end tell"
    )
    try:
        res = subprocess.run(
            ["/usr/bin/osascript", "-e", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
        )
        if res.returncode == 0 and res.stdout:
            parts = res.stdout.strip().split("\t", 1)
            return (parts[0].strip() if parts else ""), (parts[1].strip() if len(parts) > 1 else "")
    except Exception:
        pass
    return "", ""


def is_sensitive_window(process_name: str, window_title: str) -> tuple[bool, str]:
    combined = f"{process_name} {window_title}".lower()
    for kw in _SENSITIVE_WINDOW_KEYWORDS:
        if kw in combined:
            return True, f"命中隐私保护关键词 ({kw})"
    return False, ""


def _classify_activity(process_name: str, window_title: str) -> str:
    proc = (process_name or "").strip().lower()
    title = (window_title or "").strip().lower()
    if proc in _CODING_PROCESSES or any(k in title for k in ("visual studio code", "github -", "gitlab")):
        return "coding"
    if proc in _CHAT_PROCESSES:
        return "chat"
    return "general"


def _compute_image_ahash(rgb_img: Any) -> str:
    try:
        from PIL import Image

        small = rgb_img.convert("L").resize((8, 8), Image.Resampling.BILINEAR)
        pixels = list(small.tobytes())
        if len(pixels) != 64:
            return ""
        avg = sum(pixels) / 64.0
        bits = 0
        for p in pixels:
            bits = (bits << 1) | (1 if p >= avg else 0)
        return f"{bits:016x}"
    except Exception:
        return ""


def inspect_foreground_window() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Return `(window_info, screens_list)` for the active macOS window."""
    idle_sec = round(get_user_idle_seconds(), 1)
    state = _query_window_state()
    if state is None:
        proc_name, raw_title = _fallback_osascript_frontmost()
        sensitive, sens_reason = is_sensitive_window(proc_name, raw_title)
        if sensitive:
            return (
                {
                    "title": "[隐私窗口已隐藏]",
                    "process": proc_name or "PrivateApp",
                    "category": "private",
                    "sensitive": True,
                    "sensitive_reason": sens_reason,
                    "any_sensitive_visible": True,
                    "any_sensitive_reason": sens_reason,
                    "locked": False,
                    "idle_sec": idle_sec,
                    "rect": None,
                },
                [],
            )
        return (
            {
                "title": raw_title[:160],
                "process": proc_name[:64],
                "category": _classify_activity(proc_name, raw_title),
                "sensitive": False,
                "sensitive_reason": "",
                "any_sensitive_visible": False,
                "any_sensitive_reason": "",
                "locked": False,
                "idle_sec": idle_sec,
                "rect": None,
            },
            [],
        )

    screens = state.get("screens") if isinstance(state.get("screens"), list) else []
    if state.get("locked"):
        return (
            {
                "title": "屏幕已锁定",
                "process": "loginwindow",
                "category": "locked",
                "sensitive": False,
                "sensitive_reason": "",
                "any_sensitive_visible": False,
                "any_sensitive_reason": "",
                "locked": True,
                "idle_sec": idle_sec,
                "rect": None,
            },
            screens,
        )

    front = state.get("frontmost") if isinstance(state.get("frontmost"), dict) else {}
    front_pid = int(front.get("pid") or 0)
    proc_name = str(front.get("process") or "").strip()
    raw_title = str(front.get("title") or "").strip()
    if proc_name.lower() in _LOCK_SCREEN_PROCESSES:
        return (
            {
                "title": "屏幕已锁定",
                "process": proc_name or "loginwindow",
                "category": "locked",
                "sensitive": False,
                "sensitive_reason": "",
                "any_sensitive_visible": False,
                "any_sensitive_reason": "",
                "locked": True,
                "idle_sec": idle_sec,
                "rect": None,
            },
            screens,
        )

    windows = state.get("windows") if isinstance(state.get("windows"), list) else []
    fg_entry = next((w for w in windows if isinstance(w, dict) and int(w.get("pid") or 0) == front_pid), None)
    rect_list: list[int] | None = (
        [int(x) for x in fg_entry["rect"]]
        if fg_entry and isinstance(fg_entry.get("rect"), list) and len(fg_entry["rect"]) == 4
        else None
    )
    if not raw_title and fg_entry:
        raw_title = str(fg_entry.get("title") or "").strip()

    any_sens = False
    any_sens_reason = ""
    for w in windows:
        if not isinstance(w, dict):
            continue
        matched, reason = is_sensitive_window(str(w.get("process") or ""), str(w.get("title") or ""))
        if matched:
            any_sens = True
            any_sens_reason = reason
            break

    sensitive, sens_reason = is_sensitive_window(proc_name, raw_title)
    if sensitive:
        return (
            {
                "title": "[隐私窗口已隐藏]",
                "process": proc_name or "PrivateApp",
                "category": "private",
                "sensitive": True,
                "sensitive_reason": sens_reason,
                "any_sensitive_visible": True,
                "any_sensitive_reason": sens_reason,
                "locked": False,
                "idle_sec": idle_sec,
                "rect": rect_list,
            },
            screens,
        )

    return (
        {
            "title": raw_title[:160],
            "process": proc_name[:64],
            "category": _classify_activity(proc_name, raw_title),
            "sensitive": False,
            "sensitive_reason": "",
            "any_sensitive_visible": any_sens,
            "any_sensitive_reason": any_sens_reason,
            "locked": False,
            "idle_sec": idle_sec,
            "rect": rect_list,
        },
        screens,
    )


def _pick_target_screen(screens: list[dict[str, Any]], rect: list[int] | None) -> tuple[int, list[int]]:
    if not screens:
        return 1, [0, 0, 1440, 900]
    if isinstance(rect, list) and len(rect) == 4:
        cx = (int(rect[0]) + int(rect[2])) / 2.0
        cy = (int(rect[1]) + int(rect[3])) / 2.0
        for idx, scr in enumerate(screens):
            sr = scr.get("rect")
            if isinstance(sr, list) and len(sr) == 4 and sr[0] <= cx < sr[2] and sr[1] <= cy < sr[3]:
                return idx + 1, [int(x) for x in sr]
    first = screens[0]
    sr = first.get("rect") if isinstance(first.get("rect"), list) else [0, 0, 1440, 900]
    return 1, [int(x) for x in sr]


def _grab_display_png(display_idx_1based: int) -> Any:
    from PIL import Image

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix="mcp_scr_", suffix=".png", delete=False) as tf:
            tmp_path = Path(tf.name)
        cmd = ["/usr/sbin/screencapture", "-x", "-D", str(max(1, int(display_idx_1based))), "-t", "png", str(tmp_path)]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=6.0)
        if res.returncode != 0 or not tmp_path.is_file() or tmp_path.stat().st_size == 0:
            stderr = (res.stderr or "").strip()
            if "could not create image" in stderr.lower() or "not permitted" in stderr.lower():
                raise PermissionError(
                    "macOS 未授予「屏幕录制 (Screen Recording)」权限，请在 系统设置 -> 隐私与安全性 -> 屏幕录制 中勾选当前终端应用后重启。"
                )
            raise RuntimeError(stderr or f"screencapture 退出码 {res.returncode}")
        with Image.open(tmp_path) as im:
            return im.convert("RGB")
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def capture_screen_snapshot(
    scope: str = "smart",
    *,
    max_edge: int = 1440,
    quality: int = 80,
) -> dict[str, Any]:
    """Capture macOS screen or active window into compressed WebP with privacy & lock-screen checks."""
    if sys.platform != "darwin":
        return {"ok": False, "error": "screenshot 工具仅支持 macOS"}

    win, screens = inspect_foreground_window()
    if win.get("locked"):
        return {
            "ok": False,
            "locked": True,
            "error": "检测到当前屏幕已锁定，已暂停截图。",
            "window": win,
        }
    if win.get("sensitive"):
        return {
            "ok": False,
            "sensitive_blocked": True,
            "error": "检测到当前处于隐私、密码管理或无痕浏览窗口，安全护栏已拒绝截图。",
            "window": win,
        }

    any_sens = bool(win.get("any_sensitive_visible"))
    rect = win.get("rect")
    has_valid_rect = isinstance(rect, list) and len(rect) == 4
    if any_sens and not has_valid_rect:
        return {
            "ok": False,
            "sensitive_blocked": True,
            "error": "检测到屏幕上有可见的隐私/密码窗口且无法单独裁剪当前活动窗口，已拒绝全屏截图。",
            "window": win,
        }

    try:
        from PIL import Image

        req_scope = (scope or "smart").strip().lower()
        if req_scope not in CAPTURE_SCOPES:
            req_scope = "smart"

        privacy_downgraded = False
        if any_sens:
            privacy_downgraded = req_scope != "active_window"
            eff_req_scope = "active_window"
        else:
            eff_req_scope = req_scope

        disp_idx, scr_rect_pts = _pick_target_screen(screens, rect if has_valid_rect else None)
        on_secondary_screen = disp_idx > 1
        img = _grab_display_png(disp_idx)

        scr_x0, scr_y0, scr_x1, scr_y1 = scr_rect_pts
        scale_x = img.width / float(max(1, scr_x1 - scr_x0))
        scale_y = img.height / float(max(1, scr_y1 - scr_y0))

        left = top = right = bottom = 0
        crop_w = crop_h = 0
        can_crop = False
        if has_valid_rect:
            px_rect = [
                int(round((int(rect[0]) - scr_x0) * scale_x)),
                int(round((int(rect[1]) - scr_y0) * scale_y)),
                int(round((int(rect[2]) - scr_x0) * scale_x)),
                int(round((int(rect[3]) - scr_y0) * scale_y)),
            ]
            left = max(0, min(img.width - 1, px_rect[0]))
            top = max(0, min(img.height - 1, px_rect[1]))
            right = max(left + 1, min(img.width, px_rect[2]))
            bottom = max(top + 1, min(img.height, px_rect[3]))
            crop_w = right - left
            crop_h = bottom - top
            can_crop = crop_w >= 160 and crop_h >= 120

        if any_sens and not can_crop:
            return {
                "ok": False,
                "sensitive_blocked": True,
                "error": "检测到屏幕上有可见的隐私/密码窗口且当前窗口过小无法安全隔离，已拒绝截图。",
                "window": win,
            }

        do_crop = False
        if eff_req_scope == "active_window":
            if can_crop:
                do_crop = True
                norm_scope = "active_window"
            else:
                norm_scope = "full_screen"
        elif eff_req_scope == "full_screen":
            norm_scope = "full_screen"
        else:
            proc_lower = str(win.get("process") or "").strip().lower()
            title_lower = str(win.get("title") or "").strip().lower()
            cat = str(win.get("category") or "general").strip().lower()
            is_shell = proc_lower in _DESKTOP_SHELL_PROCESSES and title_lower in ("", "桌面", "desktop")
            coverage = (crop_w * crop_h) / float(max(1, img.width * img.height)) if can_crop else 1.0
            if not can_crop or is_shell:
                norm_scope = "full_screen"
            elif on_secondary_screen:
                do_crop = True
                norm_scope = "active_window"
            elif crop_w < 240 or crop_h < 180 or coverage < 0.08:
                norm_scope = "full_screen"
            elif coverage < 0.88 or cat in ("coding", "chat"):
                do_crop = True
                norm_scope = "active_window"
            else:
                norm_scope = "full_screen"

        if do_crop:
            img = img.crop((left, top, right, bottom))

        rgb = img.convert("RGB")
        img_hash = _compute_image_ahash(rgb)
        w, h = rgb.size
        if max(w, h) > max_edge:
            scale = max_edge / float(max(w, h))
            w = max(1, int(round(w * scale)))
            h = max(1, int(round(h * scale)))
            rgb = rgb.resize((w, h), Image.Resampling.LANCZOS)

        buf = io.BytesIO()
        rgb.save(buf, format="WEBP", quality=quality, method=4)
        raw_bytes = buf.getvalue()
        return {
            "ok": True,
            "scope": norm_scope,
            "requested_scope": req_scope,
            "privacy_downgraded": privacy_downgraded,
            "mime": "image/webp",
            "width": w,
            "height": h,
            "size_bytes": len(raw_bytes),
            "image_hash": img_hash,
            "image_b64": base64.b64encode(raw_bytes).decode("ascii"),
            "window": win,
            "captured_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": f"本地屏幕截图失败: {exc}",
            "window": win,
        }
