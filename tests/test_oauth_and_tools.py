"""Standalone verification suite for `macos-local-mcp`."""

from __future__ import annotations

import ast
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
import time

from httpx import ASGITransport, AsyncClient
from mcp.server.auth.provider import AuthorizationParams, AuthorizeError, RegistrationError
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyHttpUrl
import pytest

os.environ.setdefault("LOCAL_MCP_STATE_DIR", tempfile.mkdtemp(prefix="macos_local_mcp_test_"))

from macos_local_mcp import server  # noqa: E402
from macos_local_mcp.command_policy import classify_command  # noqa: E402
from macos_local_mcp.macos_capture import is_sensitive_window  # noqa: E402


def test_zero_external_repo_coupling() -> None:
    allowed_third_party = {"mcp", "PIL", "pydantic", "starlette", "macos_local_mcp"}
    stdlib = set(sys.stdlib_module_names)
    src_dir = Path(server.__file__).resolve().parent
    for py_file in src_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib or top in allowed_third_party, f"Undeclared import {top} in {py_file.name}"
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                assert top in stdlib or top in allowed_third_party, f"Undeclared import {top} in {py_file.name}"


def test_foreground_stdin_devnull_does_not_hang(tmp_path: Path) -> None:
    t0 = time.monotonic()
    res = json.loads(server.run_command("cat", cwd=str(tmp_path), timeout_sec=5))
    elapsed = time.monotonic() - t0
    assert res["ok"] is True
    assert elapsed < 3.0, f"Foreground `cat` hung instead of getting EOF: {elapsed}s"


def test_command_policy_and_sensitive_window_guard() -> None:
    assert classify_command("ls -la")[0] == "allow"
    assert classify_command("git commit -m 'fix halt handling'")[0] == "allow"
    assert classify_command("echo reboot")[0] == "allow"
    assert classify_command("sudo reboot")[0] == "deny"
    assert classify_command("rm -rf /")[0] == "deny"
    assert classify_command("rm -r -f /")[0] == "deny"
    assert classify_command("rm -frv /etc")[0] == "deny"
    assert classify_command("rm -rf ~")[0] == "deny"
    assert classify_command("dd if=/dev/zero \\\n of=/dev/disk0")[0] == "deny"
    assert classify_command("diskutil eraseDisk APFS Test disk0")[0] == "deny"
    assert is_sensitive_window("1Password", "Vault")[0] is True
    assert is_sensitive_window("Code", "main.py")[0] is False


def test_file_tools_roundtrip(tmp_path: Path) -> None:
    f = tmp_path / "hello.txt"
    w = json.loads(server.write_file(str(f), "line1\nline2\n"))
    assert w["ok"] is True and w["created"] is True

    e = json.loads(server.edit_file(str(f), "line2", "line2_edited"))
    assert e["ok"] is True and e["replacements"] == 1

    r = json.loads(server.read_file(str(f)))
    assert r["ok"] is True and "2|line2_edited" in r["content"]

    d = json.loads(server.delete_path(str(f)))
    assert d["ok"] is True and not f.exists()


@pytest.mark.asyncio
async def test_oauth_pairing_lock_toctou_and_ip_isolation() -> None:
    # Default locked state rejects DCR and authorize
    server._OAUTH_SECURITY.lock_pairing_window()
    server._OAUTH_SECURITY.always_open = False
    assert server._OAUTH_SECURITY.is_enrollment_open() is False

    cb_uri = "https" + "://" + server._DEFAULT_REDIRECT_HOSTS[0] + "/r/unit"
    client_info = OAuthClientInformationFull(
        client_id="cid_unit",
        redirect_uris=[AnyHttpUrl(cb_uri)],
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
        token_endpoint_auth_method="none",
    )
    with pytest.raises(RegistrationError):
        await server._OAUTH_PROVIDER.register_client(client_info)

    params = AuthorizationParams(
        state="st",
        scopes=[],
        code_challenge="challenge",
        redirect_uri=AnyHttpUrl(cb_uri),
        redirect_uri_provided_explicitly=True,
    )
    with pytest.raises(AuthorizeError):
        await server._OAUTH_PROVIDER.authorize(client_info, params)

    # Enable pairing window (overrides always_open=True)
    server._OAUTH_SECURITY.always_open = True
    server._configure_startup_auth(server._parse_cli_args(["--pair", "--pair-minutes", "5"]))
    assert server._OAUTH_SECURITY.always_open is False
    assert server._OAUTH_SECURITY.is_enrollment_open() is True

    await server._OAUTH_PROVIDER.register_client(client_info)
    login_url = await server._OAUTH_PROVIDER.authorize(client_info, params)
    req_id = login_url.split("req=")[1]

    app = server.mcp.streamable_http_app()
    transport = ASGITransport(app=app, client=("127.0.0.1", 50000))
    local_origin = "http" + "://127.0.0.1:18765"
    async with AsyncClient(transport=transport, base_url=local_origin) as ac:
        # Public /health hides default_root; loopback /health shows it
        pub_h = await ac.get("/health", headers={"CF-Connecting-IP": "8.8.4.4"})
        assert "default_root" not in pub_h.json()
        loc_h = await ac.get("/health")
        assert "default_root" in loc_h.json()

        big_resp = await ac.post("/oauth/login", content=b"password=" + (b"A" * 5000))
        assert big_resp.status_code == 413

        # Pair with valid one-time PIN and confirm auto-relock
        pin, is_pin = server._OAUTH_SECURITY.expected_secret()
        assert is_pin is True
        ok_resp = await ac.post(
            "/oauth/login",
            data={"req": req_id, "password": pin},
            headers={"CF-Connecting-IP": "1.1.1.1"},
            follow_redirects=False,
        )
        assert ok_resp.status_code == 302
        assert server._OAUTH_SECURITY.is_enrollment_open() is False
