"""Tests for local MCP client detection, atomic JSON/TOML merging, backups, and `setup` CLI."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from vaultbeat_mcp_local import __version__, cli, client_setup
from vaultbeat_mcp_local.client import PollBindingResult
from vaultbeat_mcp_local.client_setup import (
    SERVER_KEY,
    STANDARD_UVX_ARGS,
    WINDOWS_SYSTEM_PYTHON_UVX_ARGS,
    ClientConfigError,
    build_server_entry,
    cli_uvx_prefix,
    configure_client,
    detect_clients,
    detect_windows_sac_state,
    has_windows_system_python,
    invoked_via_python_module,
    is_uv_managed_python_path,
    merge_json_config,
    merge_toml_config,
    resolve_client_path,
    resolve_windows_system_python,
)

# ── Cross-platform path resolution ───────────────────────────────────────────


def test_resolve_client_paths_across_platforms(tmp_path: Path) -> None:
    mac_claude = resolve_client_path("claude-desktop", home=tmp_path, platform_name="darwin", env={})
    assert mac_claude == tmp_path / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"

    win_appdata = tmp_path / "Roaming"
    win_claude = resolve_client_path(
        "claude-desktop",
        home=tmp_path,
        platform_name="win32",
        env={"APPDATA": str(win_appdata)},
    )
    assert win_claude == win_appdata / "Claude" / "claude_desktop_config.json"

    linux_claude = resolve_client_path("claude-desktop", home=tmp_path, platform_name="linux", env={})
    assert linux_claude == tmp_path / ".config" / "Claude" / "claude_desktop_config.json"

    assert resolve_client_path("cursor", home=tmp_path) == tmp_path / ".cursor" / "mcp.json"
    assert resolve_client_path("claude-code", home=tmp_path) == tmp_path / ".claude.json"
    assert resolve_client_path("codex", home=tmp_path) == tmp_path / ".codex" / "config.toml"
    assert resolve_client_path("gemini", home=tmp_path) == tmp_path / ".gemini" / "settings.json"
    assert resolve_client_path("windsurf", home=tmp_path) == tmp_path / ".codeium" / "windsurf" / "mcp_config.json"


# ── Read-only detection ──────────────────────────────────────────────────────


def test_detect_clients_identifies_installed_configured_and_malformed(tmp_path: Path) -> None:
    # Cursor installed and unconfigured (dir exists, no file yet).
    (tmp_path / ".cursor").mkdir()

    # Claude Desktop installed and already configured.
    claude_dir = tmp_path / "Library" / "Application Support" / "Claude"
    claude_dir.mkdir(parents=True)
    (claude_dir / "claude_desktop_config.json").write_text(
        json.dumps({"mcpServers": {SERVER_KEY: {"command": "uvx", "args": []}}}),
        encoding="utf-8",
    )

    # Codex installed with invalid TOML.
    codex_dir = tmp_path / ".codex"
    codex_dir.mkdir()
    (codex_dir / "config.toml").write_text("[mcp_servers\nbroken =", encoding="utf-8")

    # Claude Code detected via CLI binary in PATH.
    detected = {
        c.client_id: c
        for c in detect_clients(
            home=tmp_path,
            platform_name="darwin",
            env={},
            which_fn=lambda name: "/usr/local/bin/claude" if name == "claude" else None,
        )
    }

    assert detected["cursor"].detected is True
    assert detected["cursor"].already_configured is False
    assert detected["cursor"].parse_error is None

    assert detected["claude-desktop"].detected is True
    assert detected["claude-desktop"].already_configured is True

    assert detected["claude-code"].detected is True
    assert detected["claude-code"].already_configured is False

    assert detected["codex"].detected is True
    assert detected["codex"].already_configured is False
    assert detected["codex"].parse_error is not None

    assert detected["gemini"].detected is False
    assert detected["windsurf"].detected is False


# ── JSON atomic merge & safety ───────────────────────────────────────────────


def test_merge_json_config_preserves_siblings_and_unrelated_settings() -> None:
    existing = json.dumps(
        {
            "theme": "dark",
            "mcpServers": {
                "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]},
                "github": {"command": "uvx", "args": ["mcp-github"]},
            },
        },
        indent=2,
    )
    entry = build_server_entry()
    merged = json.loads(merge_json_config(existing, entry))

    assert merged["theme"] == "dark"
    assert merged["mcpServers"]["filesystem"]["command"] == "npx"
    assert merged["mcpServers"]["github"]["args"] == ["mcp-github"]
    assert merged["mcpServers"][SERVER_KEY] == {"command": "uvx", "args": list(STANDARD_UVX_ARGS)}


def test_merge_json_config_refuses_corrupt_json_or_bad_structure() -> None:
    entry = build_server_entry()
    with pytest.raises(ClientConfigError, match="not valid JSON"):
        merge_json_config("{bad json", entry)
    with pytest.raises(ClientConfigError, match="must be an object"):
        merge_json_config("[1, 2, 3]", entry)
    with pytest.raises(ClientConfigError, match="mcpServers"):
        merge_json_config('{"mcpServers": ["not-a-dict"]}', entry)


# ── TOML safe merge & safety ─────────────────────────────────────────────────


def test_merge_toml_config_appends_while_preserving_comments_and_other_servers() -> None:
    existing = (
        "# User Codex configuration\n"
        'model = "o3"\n\n'
        "[mcp_servers.context7]\n"
        'command = "npx"\n'
        'args = ["-y", "@upstash/context7-mcp"]\n'
    )
    entry = build_server_entry()
    merged_text = merge_toml_config(existing, entry)

    assert "# User Codex configuration" in merged_text
    parsed = tomllib.loads(merged_text)
    assert parsed["model"] == "o3"
    assert parsed["mcp_servers"]["context7"] == {"command": "npx", "args": ["-y", "@upstash/context7-mcp"]}
    assert parsed["mcp_servers"][SERVER_KEY] == {"command": "uvx", "args": list(STANDARD_UVX_ARGS)}


def test_merge_toml_config_updates_existing_vaultbeat_block_in_place() -> None:
    existing = (
        'model = "o3"\n\n'
        "[mcp_servers.vaultbeat-health]\n"
        'command = "uvx"\n'
        'args = ["vaultbeat-apple-health", "serve"]\n\n'
        "[mcp_servers.other]\n"
        'command = "node"\n'
        'args = ["server.js"]\n'
    )
    entry = build_server_entry(windows_system_python=True)
    merged_text = merge_toml_config(existing, entry)
    parsed = tomllib.loads(merged_text)

    assert parsed["model"] == "o3"
    assert parsed["mcp_servers"]["other"] == {"command": "node", "args": ["server.js"]}
    assert parsed["mcp_servers"][SERVER_KEY] == {
        "command": "uvx",
        "args": list(WINDOWS_SYSTEM_PYTHON_UVX_ARGS),
    }


def test_merge_toml_config_refuses_corrupt_toml_and_inline_dotted_entry() -> None:
    entry = build_server_entry()
    with pytest.raises(ClientConfigError, match="not valid TOML"):
        merge_toml_config("[mcp_servers\ninvalid", entry)

    inline_style = 'mcp_servers = { "vaultbeat-health" = { command = "uvx" } }\n'
    with pytest.raises(ClientConfigError, match="inline or dotted syntax"):
        merge_toml_config(inline_style, entry)


# ── Backup + atomic write ────────────────────────────────────────────────────


def test_configure_client_creates_timestamped_backup_and_preserves_siblings(tmp_path: Path) -> None:
    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir()
    config_file = cursor_dir / "mcp.json"
    original_content = json.dumps({"mcpServers": {"keep-me": {"command": "echo", "args": ["hi"]}}}, indent=2) + "\n"
    config_file.write_text(original_content, encoding="utf-8")

    clients = {c.client_id: c for c in detect_clients(home=tmp_path, which_fn=lambda _: None)}
    res = configure_client(clients["cursor"])

    assert res.updated is True
    assert res.backup_path is not None
    assert res.backup_path.is_file()
    assert ".bak." in res.backup_path.name
    assert res.backup_path.read_text(encoding="utf-8") == original_content

    updated = json.loads(config_file.read_text(encoding="utf-8"))
    assert updated["mcpServers"]["keep-me"] == {"command": "echo", "args": ["hi"]}
    assert updated["mcpServers"][SERVER_KEY]["args"] == list(STANDARD_UVX_ARGS)


def test_configure_client_does_not_write_or_backup_on_corrupt_config(tmp_path: Path) -> None:
    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir()
    config_file = cursor_dir / "mcp.json"
    config_file.write_text("{corrupt", encoding="utf-8")

    clients = {c.client_id: c for c in detect_clients(home=tmp_path, which_fn=lambda _: None)}
    with pytest.raises(ClientConfigError):
        configure_client(clients["cursor"])

    assert config_file.read_text(encoding="utf-8") == "{corrupt"
    assert list(cursor_dir.glob("*.bak.*")) == []


# ── CLI `setup` subcommand & post-bind integration ───────────────────────────


def test_cli_setup_list_dry_run_non_interactive_and_yes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text('model = "o3"\n', encoding="utf-8")

    monkeypatch.setattr(
        cli,
        "detect_clients",
        lambda: detect_clients(home=tmp_path, platform_name="darwin", env={}, which_fn=lambda _: None),
    )

    # 1. --list
    assert cli.main(["setup", "--list"]) == 0
    list_out = capsys.readouterr().out
    assert "cursor" in list_out
    assert "detected (not configured)" in list_out
    assert list_out.isascii()

    # 2. --dry-run writes nothing
    assert cli.main(["setup", "--client", "cursor", "--dry-run"]) == 0
    dry_out = capsys.readouterr().out
    assert "Dry run" in dry_out
    assert "vaultbeat-health" in dry_out
    assert not (tmp_path / ".cursor" / "mcp.json").exists()

    # 3. Non-interactive without --yes refuses to write with exit code 2 (never silent 0)
    assert cli.main(["setup", "--client", "cursor"]) == 2
    nonint_out = capsys.readouterr().out
    assert "Non-interactive session" in nonint_out
    assert "--yes" in nonint_out
    assert not (tmp_path / ".cursor" / "mcp.json").exists()

    # 4. --client cursor --client codex --yes --windows-system-python writes both safely
    assert cli.main(["setup", "--client", "cursor", "--client", "codex", "--yes", "--windows-system-python"]) == 0
    yes_out = capsys.readouterr().out
    assert "[OK]   Configured Cursor" in yes_out
    assert "[OK]   Configured Codex" in yes_out
    assert yes_out.isascii()

    cursor_json = json.loads((tmp_path / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert cursor_json["mcpServers"][SERVER_KEY]["args"] == list(WINDOWS_SYSTEM_PYTHON_UVX_ARGS)

    codex_toml = tomllib.loads((tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8"))
    assert codex_toml["model"] == "o3"
    assert codex_toml["mcp_servers"][SERVER_KEY]["args"] == list(WINDOWS_SYSTEM_PYTHON_UVX_ARGS)
    assert len(list((tmp_path / ".codex").glob("config.toml.bak.*"))) == 1


def test_bind_interactive_post_setup_writes_on_confirmation_and_skips_with_no_setup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".cursor").mkdir()

    class _StubService:
        def start_binding(self, *, server_name: str, api_base_url: str) -> Any:
            return SimpleNamespace(
                poll_id="p1",
                qr_payload_json='{"pollID":"p1","publicKeyBase64":"k","serverName":"n"}',
                config=SimpleNamespace(server_name=server_name),
            )

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            return PollBindingResult(status="bound", server_id="srv-1", trial_pending_first_read=True, trial_days=7)

    monkeypatch.setattr(cli, "_service", lambda _args: _StubService())
    monkeypatch.setattr(
        cli,
        "detect_clients",
        lambda: detect_clients(home=tmp_path, platform_name="darwin", env={}, which_fn=lambda _: None),
    )

    # First: --no-setup skips interactive prompt even on TTY
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    assert cli.main(["--config", str(tmp_path / "c.json"), "bind", "--no-qr", "--no-browser", "--no-setup"]) == 0
    assert not (tmp_path / ".cursor" / "mcp.json").exists()
    capsys.readouterr()

    # Second: interactive TTY with "y" configures Cursor
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    assert cli.main(["--config", str(tmp_path / "c.json"), "bind", "--no-qr", "--no-browser"]) == 0
    out = capsys.readouterr().out
    assert "[OK]   Configured Cursor" in out
    assert (tmp_path / ".cursor" / "mcp.json").is_file()
    assert out.isascii()


def test_claude_desktop_prefers_resolved_uvx_path(tmp_path: Path) -> None:
    claude_dir = tmp_path / "Library" / "Application Support" / "Claude"
    claude_dir.mkdir(parents=True)
    clients = {
        c.client_id: c
        for c in detect_clients(home=tmp_path, platform_name="darwin", env={}, which_fn=lambda _: None)
    }
    configure_client(
        clients["claude-desktop"],
        which_fn=lambda cmd: "/opt/homebrew/bin/uvx" if cmd == "uvx" else None,
    )
    data = json.loads((claude_dir / "claude_desktop_config.json").read_text(encoding="utf-8"))
    assert data["mcpServers"][SERVER_KEY]["command"] == "/opt/homebrew/bin/uvx"
    assert client_setup.manual_claude_code_command().startswith("claude mcp add vaultbeat-health -- uvx ")


def test_merge_toml_config_preserves_vaultbeat_env_subtable() -> None:
    existing = (
        'model = "o3"\n\n'
        "[mcp_servers.vaultbeat-health]\n"
        'command = "uvx"\n'
        'args = ["vaultbeat-apple-health", "serve"]\n\n'
        "[mcp_servers.vaultbeat-health.env]\n"
        'DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/user/1000/bus"\n\n'
        "[mcp_servers.other]\n"
        'command = "node"\n'
        'args = ["other.js"]\n'
    )
    entry = build_server_entry()
    merged_text = merge_toml_config(existing, entry)
    parsed = tomllib.loads(merged_text)

    assert parsed["mcp_servers"][SERVER_KEY]["command"] == entry["command"]
    assert parsed["mcp_servers"][SERVER_KEY]["args"] == entry["args"]
    assert parsed["mcp_servers"][SERVER_KEY]["env"] == {
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"
    }
    assert parsed["mcp_servers"]["other"] == {"command": "node", "args": ["other.js"]}

    # Also handles a file containing ONLY the `.env` subtable without parent table header.
    subtable_only = (
        "[mcp_servers.vaultbeat-health.env]\n"
        'VAULTBEAT_TELEMETRY = "0"\n'
    )
    merged_sub = merge_toml_config(subtable_only, entry)
    parsed_sub = tomllib.loads(merged_sub)
    assert parsed_sub["mcp_servers"][SERVER_KEY]["command"] == entry["command"]
    assert parsed_sub["mcp_servers"][SERVER_KEY]["env"] == {"VAULTBEAT_TELEMETRY": "0"}


def test_configure_client_preserves_dotfiles_symlink_utf8_and_mode(tmp_path: Path) -> None:
    dotfiles_dir = tmp_path / "dotfiles"
    dotfiles_dir.mkdir()
    real_target = dotfiles_dir / "cursor-mcp.json"
    utf8_label = "caf\u00e9-notes"
    real_target.write_text(
        json.dumps({"note": utf8_label, "mcpServers": {}}, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(real_target, 0o600)

    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir()
    symlink_path = cursor_dir / "mcp.json"
    symlink_path.symlink_to(real_target)

    clients = {c.client_id: c for c in detect_clients(home=tmp_path, which_fn=lambda _: None)}
    res = configure_client(clients["cursor"])

    assert symlink_path.is_symlink(), "editing a symlinked config must not replace the symlink"
    assert symlink_path.resolve() == real_target.resolve()
    assert res.backup_path is not None and res.backup_path.parent == dotfiles_dir

    raw_written = real_target.read_text(encoding="utf-8")
    assert utf8_label in raw_written, "ensure_ascii=False must keep UTF-8 text unescaped"
    parsed = json.loads(raw_written)
    assert parsed["mcpServers"][SERVER_KEY]["args"] == list(STANDARD_UVX_ARGS)
    if os.name == "posix":
        assert stat.S_IMODE(real_target.stat().st_mode) == 0o600


def test_cli_setup_yes_returns_nonzero_on_corrupt_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir()
    bad_file = cursor_dir / "mcp.json"
    bad_file.write_text("{not valid json", encoding="utf-8")

    monkeypatch.setattr(
        cli,
        "detect_clients",
        lambda: detect_clients(home=tmp_path, platform_name="darwin", env={}, which_fn=lambda _: None),
    )

    exit_code = cli.main(["setup", "--client", "cursor", "--yes"])
    out = capsys.readouterr().out

    assert exit_code == 1
    assert "[FAIL] Cursor" in out
    assert bad_file.read_text(encoding="utf-8") == "{not valid json"
    assert list(cursor_dir.glob("*.bak.*")) == []


# ── Windows 11 Smart App Control auto-detection & __main__ entry point (#146) ──


def test_python_m_vaultbeat_mcp_local_package_entrypoint() -> None:
    """`python -m vaultbeat_mcp_local` must work directly alongside `.cli`."""
    src_dir = str(Path(cli.__file__).resolve().parents[1])
    env = dict(os.environ)
    env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

    proc_ver = subprocess.run(
        [sys.executable, "-m", "vaultbeat_mcp_local", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc_ver.returncode == 0, proc_ver.stderr
    assert __version__ in proc_ver.stdout

    proc_help = subprocess.run(
        [sys.executable, "-m", "vaultbeat_mcp_local", "setup", "--help"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc_help.returncode == 0, proc_help.stderr
    assert "--windows-system-python" in proc_help.stdout
    assert "--standard-uvx" in proc_help.stdout


def test_detect_windows_sac_state_and_python_path_classification() -> None:
    assert detect_windows_sac_state(platform_name="darwin", reg_reader=lambda: 1) is None
    assert detect_windows_sac_state(platform_name="linux", reg_reader=lambda: 1) is None
    assert detect_windows_sac_state(platform_name="win32", reg_reader=lambda: 1) == "enforced"
    assert detect_windows_sac_state(platform_name="win32", reg_reader=lambda: 2) == "evaluation"
    assert detect_windows_sac_state(platform_name="win32", reg_reader=lambda: 0) == "off"
    assert detect_windows_sac_state(platform_name="win32", reg_reader=lambda: None) == "unknown"
    assert detect_windows_sac_state(platform_name="win32", reg_reader=lambda: 99) == "unknown"

    assert is_uv_managed_python_path(
        r"C:\Users\alice\AppData\Roaming\uv\python\cpython-3.12.9-windows-x86_64-none"
    )
    assert is_uv_managed_python_path("/home/user/.local/share/uv/python/cpython-3.13.1")
    assert is_uv_managed_python_path(
        r"D:\custom-pythons\cpython-3.12.9-windows-x86_64-none",
        env={"UV_PYTHON_INSTALL_DIR": r"D:\custom-pythons"},
    )
    assert not is_uv_managed_python_path(r"C:\Users\alice\AppData\Local\Programs\Python\Python313")
    assert not is_uv_managed_python_path(r"C:\Users\uv\AppData\Local\Programs\Python\Python313")
    assert not is_uv_managed_python_path(r"C:\Program Files\Python312")

    # Running on a non-uv system Python returns True without invoking any external probe.
    probe_called = False

    def _fail_if_called() -> bool:
        nonlocal probe_called
        probe_called = True
        return False

    assert has_windows_system_python(
        base_prefix=r"C:\Users\alice\AppData\Local\Programs\Python\Python313",
        probe_fn=_fail_if_called,
    )
    assert not probe_called

    # Running under uv-managed standalone Python delegates to the >=3.11 probe (covers both
    # Store Python 3.11+ positive and Python <=3.10 / Store redirector stub negative).
    uv_prefix = r"C:\Users\alice\AppData\Roaming\uv\python\cpython-3.12.9-windows-x86_64-none"
    assert has_windows_system_python(base_prefix=uv_prefix, probe_fn=lambda: True)
    assert not has_windows_system_python(base_prefix=uv_prefix, probe_fn=lambda: False)

    assert invoked_via_python_module(main_spec_name="vaultbeat_mcp_local.__main__")
    assert invoked_via_python_module(main_spec_name="vaultbeat_mcp_local.cli")
    assert not invoked_via_python_module(main_spec_name="pytest.__main__")
    assert not invoked_via_python_module(main_spec_name="")


def test_probe_windows_system_python_uv_and_fallback_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def _fake_run_uv_found(cmd: list[str], **_: Any) -> Any:
        calls.append(list(cmd))
        return SimpleNamespace(
            returncode=0,
            stdout=r"C:\Users\alice\AppData\Local\Programs\Python\Python313\python.exe" + "\n",
            stderr="",
        )

    monkeypatch.setattr(client_setup.subprocess, "run", _fake_run_uv_found)
    assert client_setup._probe_windows_system_python(
        which_fn=lambda name: r"C:\Users\alice\.local\bin\uv.exe" if name == "uv" else None
    )
    assert calls == [
        [
            r"C:\Users\alice\.local\bin\uv.exe",
            "python",
            "find",
            "--system",
            "--python-preference",
            "only-system",
            "--no-python-downloads",
            "--no-project",
            ">=3.11",
        ]
    ]

    # When uv reports "no interpreter found" normally, return False without falling through.
    calls.clear()

    def _fake_run_uv_missing_py(cmd: list[str], **_: Any) -> Any:
        calls.append(list(cmd))
        return SimpleNamespace(returncode=2, stdout="", stderr="error: No interpreter found for >=3.11")

    monkeypatch.setattr(client_setup.subprocess, "run", _fake_run_uv_missing_py)
    assert not client_setup._probe_windows_system_python(
        which_fn=lambda name: r"C:\bin\uv.exe" if name == "uv" else r"C:\Windows\py.exe"
    )
    assert len(calls) == 1

    # When uv rejects a newer flag, fall through to py/python >=3.11 probe and accept Store Python 3.12.
    calls.clear()

    def _fake_run_old_uv_then_store_python(cmd: list[str], **_: Any) -> Any:
        calls.append(list(cmd))
        if cmd[0].endswith("uv.exe"):
            return SimpleNamespace(returncode=2, stdout="", stderr="error: unexpected argument '--system' found")
        if cmd[0].endswith("py.exe"):
            return SimpleNamespace(returncode=1, stdout=r"C:\Python310" + "\n", stderr="")
        return SimpleNamespace(
            returncode=0,
            stdout=r"C:\Program Files\WindowsApps\PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0" + "\n",
            stderr="",
        )

    monkeypatch.setattr(client_setup.subprocess, "run", _fake_run_old_uv_then_store_python)
    assert client_setup._probe_windows_system_python(
        which_fn=lambda name: {
            "uv": r"C:\bin\uv.exe",
            "py": r"C:\Windows\py.exe",
            "python": r"C:\Users\alice\AppData\Local\Microsoft\WindowsApps\python.exe",
        }.get(name)
    )
    assert len(calls) == 3

    # Fallback rejects Store redirector stub (rc=9009), Python <=3.10 (rc=1), and uv-managed base_prefix.
    def _fake_run_all_reject(cmd: list[str], **_: Any) -> Any:
        if cmd[0].endswith("py.exe"):
            return SimpleNamespace(returncode=1, stdout=r"C:\Python310" + "\n", stderr="")
        if cmd[0].endswith("python.exe"):
            return SimpleNamespace(returncode=9009, stdout="", stderr="Python was not found")
        return SimpleNamespace(
            returncode=0,
            stdout=r"C:\Users\alice\AppData\Roaming\uv\python\cpython-3.12.9-windows-x86_64-none" + "\n",
            stderr="",
        )

    monkeypatch.setattr(client_setup.subprocess, "run", _fake_run_all_reject)
    assert not client_setup._probe_windows_system_python(
        which_fn=lambda name: {
            "py": r"C:\Windows\py.exe",
            "python": r"C:\Users\alice\AppData\Local\Microsoft\WindowsApps\python.exe",
            "python3": r"C:\custom\python3.exe",
        }.get(name)
    )


def test_resolve_windows_system_python_matrix() -> None:
    assert resolve_windows_system_python(explicit=True, platform_name="darwin") == (True, "explicit")
    assert resolve_windows_system_python(
        explicit=False,
        platform_name="win32",
        sac_state="enforced",
        via_module=True,
        system_python_available=True,
    ) == (False, "explicit_standard")
    assert resolve_windows_system_python(
        platform_name="darwin",
        sac_state="enforced",
        via_module=True,
        system_python_available=True,
    ) == (False, "standard")
    # via_module=True ONLY enables --python-preference only-system when a system Python 3.11+ exists.
    assert resolve_windows_system_python(
        platform_name="win32",
        sac_state="off",
        via_module=True,
        system_python_available=True,
    ) == (True, "module_invocation")
    assert resolve_windows_system_python(
        platform_name="win32",
        sac_state="off",
        via_module=True,
        system_python_available=False,
    ) == (False, "standard")
    assert resolve_windows_system_python(
        platform_name="win32",
        sac_state="enforced",
        via_module=False,
        system_python_available=True,
    ) == (True, "sac_enforced")
    assert resolve_windows_system_python(
        platform_name="win32",
        sac_state="evaluation",
        via_module=False,
        system_python_available=True,
    ) == (True, "sac_evaluation")
    assert resolve_windows_system_python(
        platform_name="win32",
        sac_state="enforced",
        via_module=False,
        system_python_available=False,
    ) == (False, "standard")
    assert resolve_windows_system_python(
        platform_name="win32",
        sac_state="off",
        via_module=False,
        system_python_available=True,
    ) == (False, "standard")


def test_cli_setup_auto_enables_windows_sac_and_preserves_signed_prefix(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".cursor").mkdir()
    monkeypatch.setattr(
        cli,
        "detect_clients",
        lambda: detect_clients(home=tmp_path, platform_name="win32", env={}, which_fn=lambda _: None),
    )
    monkeypatch.setattr(cli, "detect_windows_sac_state", lambda: "enforced")
    monkeypatch.setattr(
        cli,
        "resolve_windows_system_python",
        lambda *, explicit, sac_state: resolve_windows_system_python(
            explicit=explicit,
            platform_name="win32",
            sac_state=sac_state,
            via_module=False,
            system_python_available=True,
        ),
    )

    # Non-interactive preview must auto-pick signed system Python, exit 2 (refusal), and keep every printed command SAC-safe.
    assert cli.main(["setup", "--client", "cursor"]) == 2
    preview_out = capsys.readouterr().out
    assert "Smart App Control is enforced" in preview_out
    assert cli_uvx_prefix(windows_system_python=True) in preview_out
    assert "uvx vaultbeat-apple-health@latest setup" not in preview_out
    assert preview_out.isascii()

    # Applying with --yes writes WINDOWS_SYSTEM_PYTHON_UVX_ARGS without requiring --windows-system-python.
    assert cli.main(["setup", "--client", "cursor", "--yes"]) == 0
    apply_out = capsys.readouterr().out
    assert "[OK]   Configured Cursor" in apply_out
    assert apply_out.isascii()
    cursor_json = json.loads((tmp_path / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert cursor_json["mcpServers"][SERVER_KEY]["args"] == list(WINDOWS_SYSTEM_PYTHON_UVX_ARGS)

    # Explicit --standard-uvx overrides auto-detection cleanly and NEVER prints false missing-Python notice.
    monkeypatch.setattr(cli.sys, "platform", "win32")
    assert cli.main(["setup", "--client", "cursor", "--yes", "--standard-uvx"]) == 0
    std_out = capsys.readouterr().out
    assert "no system Python 3.11+ was detected" not in std_out
    assert std_out.isascii()
    cursor_std = json.loads((tmp_path / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert cursor_std["mcpServers"][SERVER_KEY]["args"] == list(STANDARD_UVX_ARGS)


def test_cli_setup_warns_honestly_when_win_sac_active_without_system_python(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".cursor").mkdir()
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(
        cli,
        "detect_clients",
        lambda: detect_clients(home=tmp_path, platform_name="win32", env={}, which_fn=lambda _: None),
    )
    monkeypatch.setattr(cli, "detect_windows_sac_state", lambda: "enforced")
    monkeypatch.setattr(
        cli,
        "resolve_windows_system_python",
        lambda *, explicit, sac_state: resolve_windows_system_python(
            explicit=explicit,
            platform_name="win32",
            sac_state=sac_state,
            via_module=False,
            system_python_available=False,
        ),
    )

    assert cli.main(["setup", "--client", "cursor", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "Windows Smart App Control is 'enforced', but no system Python 3.11+ was detected" in out
    assert cli_uvx_prefix(windows_system_python=True) in out
    assert out.isascii()
    # Keeps standard entry rather than writing a broken `--python-preference only-system` config.
    cursor_cfg = json.loads((tmp_path / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert cursor_cfg["mcpServers"][SERVER_KEY]["args"] == list(STANDARD_UVX_ARGS)


def test_bind_auto_preserves_windows_module_mode_and_timeout_guidance(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".cursor").mkdir()

    class _StubService:
        def start_binding(self, *, server_name: str, api_base_url: str) -> Any:
            return SimpleNamespace(
                poll_id="p1",
                qr_payload_json='{"pollID":"p1","publicKeyBase64":"k","serverName":"n"}',
                config=SimpleNamespace(server_name=server_name),
            )

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            return PollBindingResult(status="bound", server_id="srv-win", trial_pending_first_read=True, trial_days=7)

    monkeypatch.setattr(cli, "_service", lambda _args: _StubService())
    monkeypatch.setattr(
        cli,
        "detect_clients",
        lambda: detect_clients(home=tmp_path, platform_name="win32", env={}, which_fn=lambda _: None),
    )
    monkeypatch.setattr(cli, "detect_windows_sac_state", lambda: "off")
    monkeypatch.setattr(
        cli,
        "resolve_windows_system_python",
        lambda *, explicit, sac_state: resolve_windows_system_python(
            explicit=explicit,
            platform_name="win32",
            sac_state=sac_state,
            via_module=True,
            system_python_available=True,
        ),
    )
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")

    assert cli.main(["--config", str(tmp_path / "c.json"), "bind", "--no-qr", "--no-browser"]) == 0
    out = capsys.readouterr().out
    assert "preserving signed system-Python launch mode" in out
    assert out.isascii()
    cursor_json = json.loads((tmp_path / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert cursor_json["mcpServers"][SERVER_KEY]["args"] == list(WINDOWS_SYSTEM_PYTHON_UVX_ARGS)

    # Timeout output and deadline prompt must also preserve the signed-Python prefix.
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    deadlines = cli._format_deadlines_text(
        pairing_code="ABC-123",
        code_expires_at=now + timedelta(minutes=5),
        wait_expires_at=now + timedelta(minutes=2),
        timeout_sec=120,
        auto_rotate=False,
        windows_system_python=True,
    )
    assert f"{cli_uvx_prefix(windows_system_python=True)} bind" in deadlines
    assert deadlines.isascii()

    cli._print_bind_timeout("ABC-123", windows_system_python=True)
    timeout_out = capsys.readouterr().out
    assert f"{cli_uvx_prefix(windows_system_python=True)} bind" in timeout_out
    assert f"{cli_uvx_prefix(windows_system_python=True)} poll" in timeout_out
    assert timeout_out.isascii()


def test_doctor_notes_active_windows_sac_policy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    monkeypatch.setattr(cli, "detect_windows_sac_state", lambda: "enforced")
    assert cli.main(["--config", str(tmp_path / "config.json"), "doctor"]) == 0
    out = capsys.readouterr().out
    assert "Windows Smart App Control policy is 'enforced'" in out
    assert "--python-preference only-system" in out
    assert out.isascii()

    # Off / non-Windows stays quiet.
    monkeypatch.setattr(cli, "detect_windows_sac_state", lambda: None)
    assert cli.main(["--config", str(tmp_path / "config.json"), "doctor"]) == 0
    out_mac = capsys.readouterr().out
    assert "Smart App Control" not in out_mac


def test_bind_qr_fallback_and_retry_surfaces_never_emit_blocked_exe_in_windows_sac_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """When running in Windows 11 SAC / python -m mode, the QR-only fallback
    relay warning, pairing code relay warning, timeout/cancel cards, store errors,
    service guidance, and bare CLI help must all use the signed-Python prefix."""
    from vaultbeat_mcp_local import bind_anim, client_setup
    from vaultbeat_mcp_local import store as store_mod
    from vaultbeat_mcp_local.client import PairingSessionCode
    from vaultbeat_mcp_local.crypto import generate_x25519_keypair
    from vaultbeat_mcp_local.service import VaultbeatLocalService

    sac_prefix = cli_uvx_prefix(windows_system_python=True)
    sac_bind = f"{sac_prefix} bind"

    monkeypatch.setattr(cli, "detect_windows_sac_state", lambda: "enforced")
    monkeypatch.setattr(
        cli,
        "resolve_windows_system_python",
        lambda *, explicit=None, sac_state=None, **_kw: resolve_windows_system_python(
            explicit=explicit,
            platform_name="win32",
            sac_state=sac_state or "enforced",
            via_module=True,
            system_python_available=True,
        ),
    )
    monkeypatch.setattr(
        client_setup,
        "resolve_windows_system_python",
        lambda *, explicit=None, sac_state=None, **_kw: resolve_windows_system_python(
            explicit=explicit,
            platform_name="win32",
            sac_state=sac_state or "enforced",
            via_module=True,
            system_python_available=True,
        ),
    )

    # 1. QR-only fallback (create_pairing_session returns None) + explicit timeout:
    #    both the agent QR relay warning and wait-timeout instructions must match.
    class _QrFallbackTimeoutService:
        def start_binding(self, *, server_name: str, api_base_url: str) -> Any:
            return SimpleNamespace(
                poll_id="p-win-qr",
                qr_payload_json='{"pollID":"p-win-qr","publicKeyBase64":"k","serverName":"n"}',
                config=SimpleNamespace(server_name=server_name),
            )

        async def create_pairing_session(self, _session: Any) -> None:
            return None

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            return PollBindingResult(status="pending")

    monkeypatch.setattr(cli, "_service", lambda _args: _QrFallbackTimeoutService())
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False)
    exit_code = cli.main(
        ["--config", str(tmp_path / "c1.json"), "bind", "--no-qr", "--no-browser", "--timeout", "120"]
    )
    qr_out = capsys.readouterr().out
    assert exit_code == 2
    assert qr_out.count(sac_bind) >= 3
    assert "uvx vaultbeat-apple-health@latest bind" not in qr_out
    assert qr_out.isascii()

    # 2. 6-character pairing code relay warning + timeout also preserves SAC prefix.
    class _ShortCodeTimeoutService(_QrFallbackTimeoutService):
        async def create_pairing_session(self, _session: Any) -> PairingSessionCode:  # type: ignore[override]
            return PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z")

    monkeypatch.setattr(cli, "_service", lambda _args: _ShortCodeTimeoutService())
    exit_code_2 = cli.main(
        ["--config", str(tmp_path / "c2.json"), "bind", "--no-qr", "--no-browser", "--timeout", "120"]
    )
    code_out = capsys.readouterr().out
    assert exit_code_2 == 2
    assert "PAIRING CODE:  K8M-4P2" in code_out
    assert sac_bind in code_out
    assert "uvx vaultbeat-apple-health@latest bind" not in code_out
    assert code_out.isascii()

    # 3. ASCII and pixel terminal cards on timeout / cancel never emit blocked .exe command.
    for state_mode in ("timeout", "cancelled"):
        ascii_card = cli._build_e2ee_card_lines(
            frame_idx=0,
            server_name="Win PC",
            pairing_code=None,
            code_expires_at=None,
            code_total_sec=600.0,
            state_mode=state_mode,
            use_color=False,
            windows_system_python=True,
        )
        ascii_joined = "\n".join(ascii_card)
        assert "uvx vaultbeat-apple-health@latest bind" not in ascii_joined
        assert ascii_joined.isascii()
        assert all(len(line) == 76 for line in ascii_card)

        pixel_card = bind_anim.render_pixel_card_lines(
            frame_idx=0,
            server_name="Win PC",
            pairing_code=None,
            code_expires_at=None,
            code_total_sec=600.0,
            state_mode=state_mode,
            truecolor=False,
            windows_system_python=True,
        )
        pixel_joined = "\n".join(pixel_card)
        assert "uvx vaultbeat-apple-health@latest bind" not in pixel_joined

    # 4. store.require_bound(), store.load() crossed-identity mismatch, service.status(),
    #    service.poll_once(), and bare TTY help all emit the signed-Python prefix.
    unbound_store = store_mod.ConfigStore(tmp_path / "unbound" / "config.json")
    with pytest.raises(store_mod.ConfigError) as req_err:
        unbound_store.require_bound()
    assert sac_bind in str(req_err.value)
    assert "uvx vaultbeat-apple-health@latest bind" not in str(req_err.value)

    import asyncio

    service = VaultbeatLocalService(unbound_store)
    status = service.status()
    assert sac_bind in status["next_step"]
    assert "uvx vaultbeat-apple-health@latest bind" not in status["next_step"]

    with pytest.raises(RuntimeError) as poll_err:
        asyncio.run(service.poll_once())
    assert sac_bind in str(poll_err.value)
    assert "uvx vaultbeat-apple-health@latest bind" not in str(poll_err.value)

    # Crossed-identity mismatch remedy uses SAC bind command.
    priv_a, _pub_a = generate_x25519_keypair()
    _priv_b, pub_b = generate_x25519_keypair()
    mismatch_cfg = tmp_path / "mismatch" / "config.json"
    mismatch_cfg.parent.mkdir(parents=True, exist_ok=True)
    mismatch_cfg.write_text(json.dumps({"public_key_base64": pub_b}), encoding="utf-8")
    store_mod.identity_file_path(mismatch_cfg).write_text(priv_a + "\n", encoding="utf-8")
    with pytest.raises(store_mod.ConfigError) as mm_err:
        store_mod.ConfigStore(mismatch_cfg).load()
    assert sac_bind in str(mm_err.value)
    assert "uvx vaultbeat-apple-health@latest bind" not in str(mm_err.value)
    assert "uvx vaultbeat-apple-health bind" not in str(mm_err.value)

    # Bare TTY invocation emits SAC bind & serve commands.
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: True)
    assert cli.main([]) == 2
    bare_out = capsys.readouterr().out
    assert sac_bind in bare_out
    assert f"{sac_prefix} serve --transport stdio" in bare_out


def test_windows_sac_short_circuits_probe_and_covers_mcp_empty_hints_and_explicit_flags(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Pins four edge cases:
    1. Standard Windows (SAC off, not python -m) never invokes has_windows_system_python().
    2. Healthy doctor() never eagerly evaluates failure-only SAC commands; failing doctor()
       checks emit SAC-safe bind and --refresh doctor commands.
    3. mcp_server._annotate_if_empty() emits the SAC-safe doctor command on Windows SAC
       and skips probing when a `hint` is already present.
    4. Explicit `--standard-uvx` and `--windows-system-python` propagate into `_print_qr`
       (missing-qrcode branch) and `store.load()` crossed-identity errors during `bind`."""
    import asyncio
    from unittest import mock

    from vaultbeat_mcp_local import client_setup, mcp_server
    from vaultbeat_mcp_local import store as store_mod
    from vaultbeat_mcp_local.crypto import generate_x25519_keypair
    from vaultbeat_mcp_local.service import VaultbeatLocalService
    from vaultbeat_mcp_local.store import ConfigStore

    sac_prefix = cli_uvx_prefix(windows_system_python=True)

    # 1. Zero subprocess probe on standard Windows when SAC=off and via_module=False.
    def _must_not_probe() -> bool:
        raise AssertionError("has_windows_system_python must not run when SAC=off and via_module=False")

    monkeypatch.setattr(client_setup, "has_windows_system_python", _must_not_probe)
    assert resolve_windows_system_python(platform_name="win32", sac_state="off", via_module=False) == (
        False,
        "standard",
    )
    assert resolve_windows_system_python(platform_name="win32", sac_state="unknown", via_module=False) == (
        False,
        "standard",
    )

    # 2. Healthy doctor() does not call resolve_windows_system_python(); failing doctor() emits SAC commands.
    class _NoKeyringError(Exception):
        pass

    _NoKeyringError.__name__ = "NoKeyringError"

    cfg_path = tmp_path / "healthy" / "config.json"
    store = ConfigStore(cfg_path)
    with (
        mock.patch.object(store_mod.keyring, "set_password", side_effect=_NoKeyringError()),
        mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()),
    ):
        created = store.ensure_initialized()
        store.update(
            server_id="11111111-2222-4333-8444-555555555555",
            server_token="tok-secret",
            owner_user_id="22222222-3333-4444-8555-666666666666",
            owner_public_key_base64=created.public_key_base64,
        )

    class _StubCloud:
        async def sync_digest(self, _tok: str, **_kw: Any) -> tuple[dict[str, Any], None]:
            return ({"count": 0, "max_xmin": None, "sum_xmin": 0}, None)

        async def sync(self, _tok: str, **_kw: Any) -> list[dict[str, Any]]:
            return []

    svc = VaultbeatLocalService(store, _StubCloud())  # type: ignore[arg-type]

    async def _fake_ios(_c: Any, **_kw: Any) -> tuple[None, bool]:
        return (None, False)

    resolve_calls = 0

    def _counting_sac_resolve(**_kw: Any) -> tuple[bool, Any]:
        nonlocal resolve_calls
        resolve_calls += 1
        return (True, "sac_enforced")

    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()),
        mock.patch.object(svc, "_probe_cloud", return_value=(True, "ok")),
        mock.patch.object(svc, "_client_version_status", return_value=("0.9.6", "0.9.6", "up to date")),
        mock.patch.object(svc, "_check_ios_app_status", _fake_ios),
        mock.patch.object(client_setup, "resolve_windows_system_python", _counting_sac_resolve),
    ):
        healthy_report = asyncio.run(svc.doctor())
    assert healthy_report["ok"] is True
    assert resolve_calls == 0, "healthy doctor() must not eagerly compute failure-only hints"

    # Outdated version in Windows SAC mode emits SAC-safe --refresh command.
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()),
        mock.patch.object(svc, "_probe_cloud", return_value=(True, "ok")),
        mock.patch.object(svc, "_client_version_status", return_value=("0.9.5", "0.9.6", "update available")),
        mock.patch.object(svc, "_check_ios_app_status", _fake_ios),
        mock.patch.object(client_setup, "resolve_windows_system_python", _counting_sac_resolve),
    ):
        outdated_report = asyncio.run(svc.doctor())
    ver_check = {c["name"]: c for c in outdated_report["checks"]}["client_version"]
    assert ver_check["ok"] is False
    assert f"`{client_setup.cli_uvx_refresh_prefix(windows_system_python=True)} doctor`" in ver_check["hint"]
    assert "`uvx --refresh vaultbeat-apple-health`" not in ver_check["hint"]

    # Standard (non-SAC) outdated version also appends `doctor` so running in a non-TTY
    # agent shell refreshes the cache and exits cleanly instead of launching stdio `serve`.
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()),
        mock.patch.object(svc, "_probe_cloud", return_value=(True, "ok")),
        mock.patch.object(svc, "_client_version_status", return_value=("0.9.5", "0.9.6", "update available")),
        mock.patch.object(svc, "_check_ios_app_status", _fake_ios),
        mock.patch.object(client_setup, "resolve_windows_system_python", return_value=(False, "standard")),
    ):
        std_outdated_report = asyncio.run(svc.doctor())
    std_ver_check = {c["name"]: c for c in std_outdated_report["checks"]}["client_version"]
    assert std_ver_check["ok"] is False
    assert "`uvx --refresh vaultbeat-apple-health doctor`" in std_ver_check["hint"]
    assert "`uvx --refresh vaultbeat-apple-health`" not in std_ver_check["hint"]

    # 3. mcp_server._annotate_if_empty() emits SAC-safe doctor command on Windows SAC (and standard off SAC),
    #    and returns immediately without resolving Windows Python mode if `hint` is already present.
    with mock.patch.object(client_setup, "resolve_windows_system_python", return_value=(True, "sac_enforced")):
        sleep_hint = mcp_server._annotate_if_empty({"records": []}, "sleep", "records")["hint"]
        strength_hint = mcp_server._annotate_if_empty({"sessions": []}, "strength", "sessions")["hint"]
    assert f"`{sac_prefix} doctor`" in sleep_hint
    assert f"`{sac_prefix} doctor`" in strength_hint
    assert "`vaultbeat-apple-health doctor`" not in sleep_hint
    assert "`vaultbeat-apple-health doctor`" not in strength_hint

    with mock.patch.object(client_setup, "resolve_windows_system_python", return_value=(False, "standard")):
        std_sleep_hint = mcp_server._annotate_if_empty({"records": []}, "sleep", "records")["hint"]
    assert "`vaultbeat-apple-health doctor`" in std_sleep_hint

    def _forbid_cli_cmd(_subcmd: str) -> str:
        raise AssertionError("active_cli_command must not run when result already carries a hint")

    with mock.patch.object(mcp_server, "active_cli_command", _forbid_cli_cmd):
        preset = mcp_server._annotate_if_empty({"records": [], "hint": "custom"}, "sleep", "records")
    assert preset["hint"] == "custom"

    # 4. Explicit `--standard-uvx` and `--windows-system-python` propagate to `_print_qr` and `store.load()`.
    class _FakeBindService:
        def start_binding(self, *, server_name: str, api_base_url: str) -> Any:
            return SimpleNamespace(
                poll_id="p-flag",
                qr_payload_json='{"pollID":"p-flag","publicKeyBase64":"k","serverName":"n"}',
                config=SimpleNamespace(server_name=server_name),
            )

        async def create_pairing_session(self, _session: Any) -> None:
            return None

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            return PollBindingResult(status="pending")

    monkeypatch.setattr(cli, "detect_windows_sac_state", lambda: "enforced")
    monkeypatch.setattr(
        cli,
        "resolve_windows_system_python",
        lambda *, explicit=None, sac_state=None, **_kw: resolve_windows_system_python(
            explicit=explicit,
            platform_name="win32",
            sac_state=sac_state or "enforced",
            via_module=True,
            system_python_available=True,
        ),
    )
    monkeypatch.setattr(cli, "_service", lambda _args: _FakeBindService())
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False)

    # `--standard-uvx` on SAC-enforced Windows forces standard uvx even inside `_print_qr`'s missing-qrcode branch.
    with mock.patch.dict("sys.modules", {"qrcode": None}):
        rc = cli.main(
            [
                "--config",
                str(tmp_path / "std_qr.json"),
                "bind",
                "--standard-uvx",
                "--no-browser",
                "--timeout",
                "10",
            ]
        )
    std_qr_out = capsys.readouterr().out
    assert rc == 2
    assert "uvx --refresh vaultbeat-apple-health bind" in std_qr_out
    assert "--python-preference only-system" not in std_qr_out

    # `--windows-system-python` on non-Windows propagates into `store.load()` crossed-identity errors.
    priv_a, _pub_a = generate_x25519_keypair()
    _priv_b, pub_b = generate_x25519_keypair()
    mm_path = tmp_path / "mm_flag" / "config.json"
    mm_path.parent.mkdir(parents=True, exist_ok=True)
    mm_path.write_text(json.dumps({"public_key_base64": pub_b}), encoding="utf-8")
    store_mod.identity_file_path(mm_path).write_text(priv_a + "\n", encoding="utf-8")

    monkeypatch.setattr(cli, "_service", lambda args: VaultbeatLocalService(ConfigStore(Path(args.config))))
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()),
        pytest.raises(SystemExit) as exc_info,
    ):
        cli.main(["--config", str(mm_path), "bind", "--windows-system-python", "--no-qr", "--no-browser"])
    assert exc_info.value.code == 1
    err_out = capsys.readouterr().err
    assert f"{sac_prefix} bind" in err_out
    assert "uvx vaultbeat-apple-health@latest bind" not in err_out


def test_probe_windows_system_python_memoizes_defaults_and_handle_bind_resolves_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Default `_probe_windows_system_python()` calls are memoized (with cache clear),
    custom `which_fn`/`env` bypass cache, and `handle_bind` passes its resolved mode
    into `_handle_post_bind_setup` instead of resolving twice."""
    from vaultbeat_mcp_local import client_setup

    run_calls = 0

    def _counting_run(_cmd: list[str], **_: Any) -> Any:
        nonlocal run_calls
        run_calls += 1
        return SimpleNamespace(
            returncode=0,
            stdout=r"C:\Users\alice\AppData\Local\Programs\Python\Python313\python.exe" + "\n",
            stderr="",
        )

    monkeypatch.setattr(client_setup.subprocess, "run", _counting_run)
    monkeypatch.setattr(
        client_setup.shutil,
        "which",
        lambda name: r"C:\bin\uv.exe" if name == "uv" else None,
    )

    client_setup.clear_windows_system_python_probe_cache()
    uv_prefix = r"C:\Users\alice\AppData\Roaming\uv\python\cpython-3.12.9-windows-x86_64-none"
    assert client_setup.has_windows_system_python(base_prefix=uv_prefix) is True
    assert client_setup.has_windows_system_python(base_prefix=uv_prefix) is True
    assert client_setup._probe_windows_system_python() is True
    assert run_calls == 1, "default Windows system-Python probe must be memoized"

    # Custom which_fn / env bypasses cache without overwriting it.
    assert client_setup._probe_windows_system_python(which_fn=lambda _n: None) is False
    assert client_setup._probe_windows_system_python(env={"PATH": ""}) is True
    assert run_calls == 2  # custom env ran once; custom which_fn returned None before subprocess
    assert client_setup._probe_windows_system_python() is True
    assert run_calls == 2  # cached default result stayed intact

    # Cache-clear helper forces a fresh probe on next default call.
    client_setup.clear_windows_system_python_probe_cache()
    assert client_setup._probe_windows_system_python() is True
    assert run_calls == 3

    # In-process PATH, UV_PYTHON_INSTALL_DIR, or shutil.which changes automatically
    # invalidate the memoized entry instead of returning a stale cached boolean.
    monkeypatch.setenv("PATH", r"C:\different\bin")
    assert client_setup._probe_windows_system_python() is True
    assert run_calls == 4
    assert client_setup._probe_windows_system_python() is True
    assert run_calls == 4  # memoized under the new PATH

    monkeypatch.setenv("UV_PYTHON_INSTALL_DIR", r"C:\Users\alice\AppData\Local\Programs\Python")
    assert client_setup._probe_windows_system_python() is False
    assert run_calls == 5
    monkeypatch.delenv("UV_PYTHON_INSTALL_DIR", raising=False)

    monkeypatch.setattr(client_setup.shutil, "which", lambda _name: None)
    assert client_setup._probe_windows_system_python() is False
    assert run_calls == 5  # re-evaluated without subprocess because patched shutil.which returned None

    # handle_bind resolves Windows Python mode only once even through _handle_post_bind_setup.
    resolve_mode_calls = 0

    def _counting_resolve_mode(_args: Any) -> tuple[bool, Any, Any]:
        nonlocal resolve_mode_calls
        resolve_mode_calls += 1
        return True, "sac_enforced", "enforced"

    class _BoundOnceService:
        def start_binding(self, *, server_name: str, api_base_url: str) -> Any:
            return SimpleNamespace(
                poll_id="p-once",
                qr_payload_json='{"pollID":"p-once","publicKeyBase64":"k","serverName":"n"}',
                config=SimpleNamespace(server_name=server_name),
            )

        async def create_pairing_session(self, _session: Any) -> None:
            return None

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            return PollBindingResult(status="bound", server_id="srv-once")

    monkeypatch.setattr(cli, "_service", lambda _args: _BoundOnceService())
    monkeypatch.setattr(cli, "_resolve_windows_python_mode", _counting_resolve_mode)
    monkeypatch.setattr(cli, "detect_clients", list)

    assert cli.main(["--config", str(tmp_path / "once.json"), "bind", "--no-qr", "--no-browser"]) == 0
    out = capsys.readouterr().out
    assert resolve_mode_calls == 1
    assert "Smart App Control is enforced" in out
