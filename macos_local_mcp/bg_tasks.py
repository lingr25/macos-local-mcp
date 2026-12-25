"""In-process background task pool (`manage_task`) and native macOS/POSIX clipboard (`clipboard`)."""

from __future__ import annotations

from collections import deque
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from typing import Any


def build_augmented_posix_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Ensure child processes inherit common user tool paths (Homebrew, uv, ~/.local/bin, Volta)."""
    env = dict(os.environ if base_env is None else base_env)
    home = Path.home()
    extra = [
        str(home / ".local" / "bin"),
        str(home / ".local" / "node" / "bin"),
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        str(home / ".volta" / "bin"),
    ]
    cur_parts = [p for p in env.get("PATH", "").split(":") if p]
    merged: list[str] = []
    for p in [*extra, *cur_parts]:
        if p and p not in merged:
            merged.append(p)
    env["PATH"] = ":".join(merged)
    env.setdefault("PYTHONUTF8", "1")
    return env


def native_clipboard(action: str = "get", text: str = "") -> dict[str, Any]:
    """Read or write plain text on the native system clipboard (`pbpaste` / `pbcopy` on macOS)."""
    act = str(action or "get").strip().lower()
    if act not in ("get", "set"):
        return {"ok": False, "error": f"不支持的剪贴板动作: {action!r}（仅支持 get/set）"}

    if sys.platform == "darwin":
        try:
            if act == "get":
                res = subprocess.run(
                    ["/usr/bin/pbpaste"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=3.0,
                )
                if res.returncode != 0:
                    return {"ok": False, "error": f"pbpaste 读取失败 (code={res.returncode})"}
                content = res.stdout or ""
                return {"ok": True, "action": "get", "text": content, "length": len(content)}
            payload = str(text or "")
            res = subprocess.run(
                ["/usr/bin/pbcopy"],
                input=payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3.0,
            )
            if res.returncode != 0:
                return {"ok": False, "error": f"pbcopy 写入失败 (code={res.returncode})"}
            return {"ok": True, "action": "set", "length": len(payload)}
        except Exception as exc:
            return {"ok": False, "error": f"macOS 剪贴板操作失败: {exc}"}

    try:
        if act == "get":
            for cmd in (["wl-paste", "--no-newline"], ["xclip", "-selection", "clipboard", "-o"], ["xsel", "-ob"]):
                if shutil.which(cmd[0]):
                    res = subprocess.run(cmd, capture_output=True, text=True, timeout=3.0)
                    if res.returncode == 0:
                        val = res.stdout or ""
                        return {"ok": True, "action": "get", "text": val, "length": len(val)}
            return {"ok": False, "error": "未检测到系统剪贴板工具 (pbpaste/wl-paste/xclip/xsel)"}
        payload = str(text or "")
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "-ib"]):
            if shutil.which(cmd[0]):
                res = subprocess.run(cmd, input=payload, capture_output=True, text=True, timeout=3.0)
                if res.returncode == 0:
                    return {"ok": True, "action": "set", "length": len(payload)}
        return {"ok": False, "error": "未检测到系统剪贴板工具 (pbcopy/wl-copy/xclip/xsel)"}
    except Exception as exc:
        return {"ok": False, "error": f"剪贴板操作失败: {exc}"}


def kill_pid_tree(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        pgid = os.getpgid(pid)
        if pgid != os.getpgid(os.getpid()):
            os.killpg(pgid, signal.SIGTERM)
            time.sleep(0.15)
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            return True
    except ProcessLookupError:
        return True
    except (PermissionError, OSError):
        pass
    try:
        os.kill(pid, signal.SIGTERM)
        time.sleep(0.15)
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        return True
    except ProcessLookupError:
        return True
    except (PermissionError, OSError):
        return False


class ManagedBgTask:
    def __init__(
        self,
        *,
        task_id: str,
        command: str,
        cwd: str,
        proc: subprocess.Popen[str],
        max_lines: int = 1000,
    ) -> None:
        self.task_id = task_id
        self.command = command
        self.cwd = cwd
        self.proc = proc
        self.pid = int(proc.pid)
        self.started_at = time.time()
        self.finished_at: float | None = None
        self.lines: deque[str] = deque(maxlen=max(100, min(5000, max_lines)))
        self._lock = threading.Lock()
        self._stdin_lock = threading.Lock()
        self._pump = threading.Thread(target=self._read_loop, name=f"mcp-bg-{task_id}", daemon=True)
        self._pump.start()

    def _close_pipes(self) -> None:
        with self._stdin_lock:
            if self.proc.stdin is not None and not self.proc.stdin.closed:
                try:
                    self.proc.stdin.close()
                except Exception:
                    pass
        if self.proc.stderr is not None and not self.proc.stderr.closed:
            try:
                self.proc.stderr.close()
            except Exception:
                pass

    def _mark_finished(self) -> None:
        with self._lock:
            if self.finished_at is None:
                self.finished_at = time.time()

    def _read_loop(self) -> None:
        stream = self.proc.stdout
        try:
            if stream is not None:
                try:
                    for raw in stream:
                        line = raw.rstrip("\r\n")
                        with self._lock:
                            self.lines.append(line)
                except Exception:
                    pass
                finally:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                self.proc.wait(timeout=2.0)
            except Exception:
                pass
            if self.proc.poll() is not None:
                self._mark_finished()
        finally:
            if self.proc.poll() is not None:
                self._close_pipes()

    @property
    def running(self) -> bool:
        rc = self.proc.poll()
        if rc is not None:
            self._mark_finished()
            self._close_pipes()
        return rc is None

    def summary(self) -> dict[str, Any]:
        is_run = self.running
        with self._lock:
            end_ts = time.time() if is_run else (self.finished_at or time.time())
            n_lines = len(self.lines)
        return {
            "task_id": self.task_id,
            "pid": self.pid,
            "running": is_run,
            "exit_code": self.proc.poll(),
            "elapsed_sec": round(max(0.0, end_ts - self.started_at), 2),
            "cwd": self.cwd,
            "command": self.command[:200],
            "output_lines": n_lines,
        }

    def tail(self, tail_lines: int = 100) -> list[str]:
        n = max(1, min(1000, int(tail_lines or 100)))
        with self._lock:
            return list(self.lines)[-n:]

    def send_input(self, text: str = "", *, eof: bool = False) -> dict[str, Any]:
        with self._stdin_lock:
            if self.proc.poll() is not None:
                self._mark_finished()
                return {"ok": False, "error": f"任务已结束 (exit_code={self.proc.poll()})", **self.summary()}
            pipe = self.proc.stdin
            if pipe is None or pipe.closed:
                return {"ok": False, "error": "该后台任务的 stdin 已关闭或未开启交互输入", **self.summary()}
            try:
                if text:
                    pipe.write(text)
                    pipe.flush()
                if eof:
                    pipe.close()
            except Exception as exc:
                return {"ok": False, "error": f"写入 stdin 失败: {exc}", **self.summary()}
        time.sleep(0.25)
        return {"ok": True, "bytes_written": len(text.encode("utf-8")), "eof": eof, **self.summary()}


class LocalBackgroundTaskPool:
    """In-process background process tree manager for `run_command` and `manage_task`."""

    def __init__(self, *, max_tasks: int = 32) -> None:
        self._lock = threading.Lock()
        self._tasks: dict[str, ManagedBgTask] = {}
        self._max_tasks = max(4, int(max_tasks))

    def _build_shell_argv(self, command: str, shell: str = "") -> list[str]:
        sh_low = str(shell or "").strip().lower()
        if sh_low == "zsh" or (not sh_low and Path("/bin/zsh").is_file()):
            return ["/bin/zsh", "-c", command]
        if sh_low == "sh":
            return ["/bin/sh", "-c", command]
        if Path("/bin/bash").is_file():
            return ["/bin/bash", "--noprofile", "--norc", "-c", command]
        return ["/bin/sh", "-c", command]

    def adopt_task(self, task: ManagedBgTask) -> None:
        with self._lock:
            if len(self._tasks) >= self._max_tasks:
                finished = [k for k, t in self._tasks.items() if not t.running]
                for k in finished[: max(1, len(self._tasks) - self._max_tasks + 1)]:
                    self._tasks.pop(k, None)
            self._tasks[task.task_id] = task

    def start_task(self, command: str, *, cwd: Path, shell: str = "") -> dict[str, Any]:
        cmd_text = str(command or "").strip()
        if not cmd_text:
            return {"ok": False, "error": "command 不能为空"}
        if not cwd.is_dir():
            return {"ok": False, "error": f"工作目录不存在: {cwd}"}

        with self._lock:
            running_count = sum(1 for t in self._tasks.values() if t.running)
            if running_count >= self._max_tasks:
                return {"ok": False, "error": f"当前并发后台任务已达上限 ({self._max_tasks})，请先终止或等待已有任务结束"}

        argv = self._build_shell_argv(cmd_text, shell=shell)
        try:
            proc = subprocess.Popen(
                argv,
                cwd=str(cwd),
                env=build_augmented_posix_env(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except Exception as exc:
            return {"ok": False, "error": f"启动后台任务失败: {exc}"}

        task_id = f"bg_{uuid.uuid4().hex[:8]}"
        task = ManagedBgTask(task_id=task_id, command=cmd_text, cwd=str(cwd), proc=proc)
        self.adopt_task(task)
        return {"ok": True, "background": True, **task.summary()}

    def list_tasks(self) -> dict[str, Any]:
        with self._lock:
            items = [t.summary() for t in self._tasks.values()]
        items.sort(key=lambda x: (not x["running"], -x["elapsed_sec"]))
        return {"ok": True, "count": len(items), "tasks": items}

    def task_status(self, task_id: str, *, tail_lines: int = 100) -> dict[str, Any]:
        key = str(task_id or "").strip()
        if not key:
            return {"ok": False, "error": "查看任务状态需要提供 task_id"}
        with self._lock:
            task = self._tasks.get(key)
        if task is None:
            return {"ok": False, "error": f"未找到后台任务: {key}"}
        return {"ok": True, **task.summary(), "output": "\n".join(task.tail(tail_lines))}

    def kill_task(self, task_id: str) -> dict[str, Any]:
        key = str(task_id or "").strip()
        if not key:
            return {"ok": False, "error": "终止任务需要提供 task_id 或数字 PID"}
        with self._lock:
            task = self._tasks.get(key)
        if task is not None:
            was_running = task.running
            ok = kill_pid_tree(task.pid) if was_running else True
            try:
                task.proc.wait(timeout=1.5)
            except Exception:
                pass
            task._close_pipes()
            return {
                "ok": ok,
                "action": "kill",
                "task_id": task.task_id,
                "pid": task.pid,
                "was_running": was_running,
                "exit_code": task.proc.poll(),
            }
        if key.isdigit():
            pid = int(key)
            if pid == os.getpid():
                return {"ok": False, "error": "安全护栏拦截：禁止终止当前 MCP 服务自身进程"}
            ok = kill_pid_tree(pid)
            return {"ok": ok, "action": "kill", "pid": pid}
        return {"ok": False, "error": f"未找到后台任务: {key}"}

    def send_input(self, task_id: str, input_text: str = "", *, eof: bool = False, tail_lines: int = 40) -> dict[str, Any]:
        key = str(task_id or "").strip()
        if not key:
            return {"ok": False, "error": "send_input 需要提供 task_id"}
        with self._lock:
            task = self._tasks.get(key)
        if task is None:
            return {"ok": False, "error": f"未找到后台任务: {key}"}
        res = task.send_input(str(input_text or ""), eof=bool(eof))
        res["output"] = "\n".join(task.tail(tail_lines))
        return res

    def manage(
        self,
        *,
        action: str = "list",
        task_id: str = "",
        tail_lines: int = 100,
        input_text: str = "",
        eof: bool = False,
    ) -> dict[str, Any]:
        act = str(action or "list").strip().lower()
        if act == "list":
            return self.list_tasks()
        if act == "status":
            return self.task_status(task_id, tail_lines=tail_lines)
        if act == "send_input":
            return self.send_input(task_id, input_text=input_text, eof=eof, tail_lines=tail_lines)
        if act == "kill":
            return self.kill_task(task_id)
        return {"ok": False, "error": f"不支持的 manage_task 动作: {action!r}（仅支持 list/status/send_input/kill）"}

    def close_all(self) -> None:
        with self._lock:
            tasks = list(self._tasks.values())
        for task in tasks:
            if task.running:
                try:
                    kill_pid_tree(task.pid)
                except Exception:
                    pass
            task._close_pipes()
