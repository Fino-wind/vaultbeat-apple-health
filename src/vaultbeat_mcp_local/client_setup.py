"""Detect installed local MCP clients and safely merge Vaultbeat config entries.

Safety invariants:
- Detection is strictly read-only.
- Writes never happen without explicit user confirmation (interactive TTY prompt
  or `--yes`) and never happen on `--dry-run`.
- Before modifying any existing file, an exact timestamped backup (`.bak.<ts>`)
  is written in the same directory.
- Existing JSON/TOML files are parsed before modification and the merged output
  is re-parsed and verified so no sibling MCP server or unrelated setting is
  ever dropped or corrupted.
- Writes publish atomically via a same-directory temp file + `os.replace`.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

SERVER_KEY = "vaultbeat-health"
STANDARD_UVX_ARGS: tuple[str, ...] = (
    "vaultbeat-apple-health@latest",
    "serve",
    "--transport",
    "stdio",
)
WINDOWS_SYSTEM_PYTHON_UVX_ARGS: tuple[str, ...] = (
    "--python-preference",
    "only-system",
    "--from",
    "vaultbeat-apple-health@latest",
    "python",
    "-m",
    "vaultbeat_mcp_local.cli",
    "serve",
    "--transport",
    "stdio",
)
WINDOWS_SAC_POLICY_REG_PATH = r"SYSTEM\CurrentControlSet\Control\CI\Policy"
WINDOWS_SAC_POLICY_VALUE_NAME = "VerifiedAndReputablePolicyState"

SUPPORTED_CLIENT_IDS: tuple[str, ...] = (
    "claude-desktop",
    "cursor",
    "claude-code",
    "codex",
    "gemini",
    "windsurf",
)

ConfigFormat = Literal["json", "toml"]
WindowsSacState = Literal["enforced", "evaluation", "off", "unknown"]
WindowsPythonPreferenceReason = Literal[
    "explicit",
    "explicit_standard",
    "sac_enforced",
    "sac_evaluation",
    "module_invocation",
    "standard",
]


class ClientConfigError(RuntimeError):
    """Raised when an existing client config cannot be safely parsed or merged."""


@dataclass(frozen=True)
class ClientSpec:
    client_id: str
    display_name: str
    config_format: ConfigFormat
    restart_hint: bool = False
    prefer_resolved_uvx: bool = False


@dataclass(frozen=True)
class DetectedClient:
    client_id: str
    display_name: str
    config_path: Path
    config_format: ConfigFormat
    detected: bool
    already_configured: bool
    restart_hint: bool = False
    prefer_resolved_uvx: bool = False
    parse_error: str | None = None


@dataclass(frozen=True)
class ConfigureResult:
    client_id: str
    display_name: str
    config_path: Path
    backup_path: Path | None
    updated: bool
    restart_hint: bool = False


_CLIENT_SPECS: tuple[ClientSpec, ...] = (
    ClientSpec("claude-desktop", "Claude Desktop", "json", restart_hint=True, prefer_resolved_uvx=True),
    ClientSpec("cursor", "Cursor", "json", restart_hint=True),
    ClientSpec("claude-code", "Claude Code", "json", restart_hint=False),
    ClientSpec("codex", "Codex", "toml", restart_hint=False),
    ClientSpec("gemini", "Gemini CLI", "json", restart_hint=False),
    ClientSpec("windsurf", "Windsurf", "json", restart_hint=True),
)

_TOML_VAULTBEAT_HEADER = re.compile(
    r"""^\s*\[mcp_servers\.(?:"vaultbeat-health"|'vaultbeat-health'|vaultbeat-health)\]\s*(?:#.*)?$"""
)
_TOML_ANY_TABLE_HEADER = re.compile(r"^\s*\[")


def _claude_desktop_path(
    *,
    home: Path,
    platform_name: str,
    env: dict[str, str],
) -> Path:
    if platform_name == "darwin":
        return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    if platform_name == "win32":
        appdata = env.get("APPDATA", "").strip()
        base = Path(appdata) if appdata else home / "AppData" / "Roaming"
        return base / "Claude" / "claude_desktop_config.json"
    return home / ".config" / "Claude" / "claude_desktop_config.json"


def resolve_client_path(
    client_id: str,
    *,
    home: Path | None = None,
    platform_name: str | None = None,
    env: dict[str, str] | None = None,
) -> Path:
    """Return the canonical config file path for `client_id` on this OS."""
    resolved_home = Path.home() if home is None else home
    plat = sys.platform if platform_name is None else platform_name
    active_env = dict(os.environ) if env is None else env

    if client_id == "claude-desktop":
        return _claude_desktop_path(home=resolved_home, platform_name=plat, env=active_env)
    if client_id == "cursor":
        return resolved_home / ".cursor" / "mcp.json"
    if client_id == "claude-code":
        return resolved_home / ".claude.json"
    if client_id == "codex":
        return resolved_home / ".codex" / "config.toml"
    if client_id == "gemini":
        return resolved_home / ".gemini" / "settings.json"
    if client_id == "windsurf":
        return resolved_home / ".codeium" / "windsurf" / "mcp_config.json"
    raise ValueError(f"Unknown MCP client: {client_id!r}")


def _is_client_present(
    client_id: str,
    config_path: Path,
    *,
    which_fn: Callable[[str], str | None],
) -> bool:
    if config_path.is_file():
        return True
    if client_id == "claude-code":
        return which_fn("claude") is not None
    if client_id == "codex":
        return config_path.parent.is_dir() or which_fn("codex") is not None
    if client_id == "gemini":
        return config_path.parent.is_dir() or which_fn("gemini") is not None
    return config_path.parent.is_dir()


def _inspect_existing_config(
    config_path: Path,
    config_format: ConfigFormat,
) -> tuple[bool, str | None]:
    """Read-only check whether `vaultbeat-health` is already present."""
    if not config_path.is_file():
        return False, None
    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        return False, f"unreadable ({type(exc).__name__})"

    if not raw_text.strip():
        return False, None

    if config_format == "json":
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return False, f"invalid JSON ({exc.msg})"
        if not isinstance(parsed, dict):
            return False, "top-level JSON value is not an object"
        servers = parsed.get("mcpServers")
        if servers is None:
            return False, None
        if not isinstance(servers, dict):
            return False, "mcpServers is not a JSON object"
        return SERVER_KEY in servers, None

    try:
        parsed_toml = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        return False, f"invalid TOML ({exc})"
    servers_toml = parsed_toml.get("mcp_servers")
    if isinstance(servers_toml, dict) and SERVER_KEY in servers_toml:
        return True, None
    return False, None


def detect_clients(
    *,
    home: Path | None = None,
    platform_name: str | None = None,
    env: dict[str, str] | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> list[DetectedClient]:
    """Return detection and configuration status for every supported MCP client."""
    results: list[DetectedClient] = []
    for spec in _CLIENT_SPECS:
        path = resolve_client_path(
            spec.client_id,
            home=home,
            platform_name=platform_name,
            env=env,
        )
        present = _is_client_present(spec.client_id, path, which_fn=which_fn)
        configured, parse_error = _inspect_existing_config(path, spec.config_format)
        results.append(
            DetectedClient(
                client_id=spec.client_id,
                display_name=spec.display_name,
                config_path=path,
                config_format=spec.config_format,
                detected=present,
                already_configured=configured,
                restart_hint=spec.restart_hint,
                prefer_resolved_uvx=spec.prefer_resolved_uvx,
                parse_error=parse_error,
            )
        )
    return results


def build_server_entry(
    *,
    windows_system_python: bool = False,
    prefer_resolved_uvx: bool = False,
    uvx_command: str | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> dict[str, Any]:
    """Build the `vaultbeat-health` stdio server definition."""
    if uvx_command:
        command = uvx_command
    elif prefer_resolved_uvx:
        command = which_fn("uvx") or "uvx"
    else:
        command = "uvx"
    args = list(WINDOWS_SYSTEM_PYTHON_UVX_ARGS if windows_system_python else STANDARD_UVX_ARGS)
    return {"command": command, "args": args}


def _toml_quote(value: str) -> str:
    return json.dumps(value)


def render_toml_block(entry: dict[str, Any]) -> str:
    """Format `[mcp_servers.vaultbeat-health]` as a clean TOML table."""
    command = _toml_quote(str(entry["command"]))
    args_list = ", ".join(_toml_quote(str(arg)) for arg in entry["args"])
    return f"[mcp_servers.{SERVER_KEY}]\ncommand = {command}\nargs = [{args_list}]\n"


def render_preview_snippet(
    client: DetectedClient,
    *,
    windows_system_python: bool = False,
    uvx_command: str | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> str:
    """Render the exact JSON or TOML entry that would be added for `client`."""
    entry = build_server_entry(
        windows_system_python=windows_system_python,
        prefer_resolved_uvx=client.prefer_resolved_uvx,
        uvx_command=uvx_command,
        which_fn=which_fn,
    )
    if client.config_format == "toml":
        return render_toml_block(entry)
    return json.dumps({"mcpServers": {SERVER_KEY: entry}}, indent=2) + "\n"


def merge_json_config(existing_text: str, entry: dict[str, Any]) -> str:
    """Safely merge `vaultbeat-health` into a JSON client config without losing siblings."""
    if existing_text.strip():
        try:
            data = json.loads(existing_text)
        except json.JSONDecodeError as exc:
            raise ClientConfigError(f"Existing config is not valid JSON: {exc.msg}") from exc
        if not isinstance(data, dict):
            raise ClientConfigError("Existing JSON config root must be an object")
    else:
        data = {}

    existing_servers = data.get("mcpServers")
    if existing_servers is None:
        servers: dict[str, Any] = {}
    elif isinstance(existing_servers, dict):
        servers = dict(existing_servers)
    else:
        raise ClientConfigError("Existing config field 'mcpServers' must be a JSON object")

    sibling_snapshot = {k: v for k, v in servers.items() if k != SERVER_KEY}
    servers[SERVER_KEY] = entry
    merged = dict(data)
    merged["mcpServers"] = servers

    serialized = json.dumps(merged, indent=2, ensure_ascii=False) + "\n"
    reparsed = json.loads(serialized)
    for key, value in sibling_snapshot.items():
        if reparsed.get("mcpServers", {}).get(key) != value:
            raise ClientConfigError(f"Merge verification failed for sibling server {key!r}")
    return serialized


def _replace_toml_table_block(lines: list[str], new_block: str) -> str | None:
    """Replace an existing `[mcp_servers.vaultbeat-health]` table slice in place."""
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if _TOML_VAULTBEAT_HEADER.match(line):
            start_idx = idx
            break
    if start_idx is None:
        return None

    end_idx = len(lines)
    for idx in range(start_idx + 1, len(lines)):
        if _TOML_ANY_TABLE_HEADER.match(lines[idx]):
            end_idx = idx
            break

    before = "".join(lines[:start_idx])
    after = "".join(lines[end_idx:])
    if before and not before.endswith("\n"):
        before += "\n"
    if after and not new_block.endswith("\n\n"):
        new_block = new_block.rstrip("\n") + "\n\n"
    return before + new_block + after


def merge_toml_config(existing_text: str, entry: dict[str, Any]) -> str:
    """Safely append or update `[mcp_servers.vaultbeat-health]` in a TOML config."""
    if existing_text.strip():
        try:
            original = tomllib.loads(existing_text)
        except tomllib.TOMLDecodeError as exc:
            raise ClientConfigError(f"Existing config is not valid TOML: {exc}") from exc
    else:
        original = {}

    block = render_toml_block(entry)
    orig_servers = original.get("mcp_servers")
    orig_entry = orig_servers.get(SERVER_KEY) if isinstance(orig_servers, dict) else None
    has_existing_entry = isinstance(orig_servers, dict) and SERVER_KEY in orig_servers

    if has_existing_entry:
        replaced = _replace_toml_table_block(existing_text.splitlines(keepends=True), block)
        if replaced is not None:
            merged_text = replaced
        elif (
            isinstance(orig_entry, dict)
            and "command" not in orig_entry
            and "args" not in orig_entry
            and all(isinstance(v, dict) for v in orig_entry.values())
        ):
            # Only subtables such as `[mcp_servers.vaultbeat-health.env]` existed;
            # appending the parent table preserves them cleanly.
            sep = "" if existing_text.endswith("\n\n") else ("\n" if existing_text.endswith("\n") else "\n\n")
            merged_text = existing_text + sep + block
        else:
            raise ClientConfigError(
                f"Existing '{SERVER_KEY}' entry in config.toml uses an inline or dotted syntax; "
                "please update it manually so existing formatting is not altered."
            )
    elif existing_text.strip():
        sep = "\n" if existing_text.endswith("\n") else "\n\n"
        if existing_text.endswith("\n\n"):
            sep = ""
        merged_text = existing_text + sep + block
    else:
        merged_text = block

    try:
        reparsed = tomllib.loads(merged_text)
    except tomllib.TOMLDecodeError as exc:
        raise ClientConfigError(f"Merged TOML failed validation: {exc}") from exc

    for key, value in original.items():
        if key == "mcp_servers":
            continue
        if reparsed.get(key) != value:
            raise ClientConfigError(f"TOML merge verification failed for top-level key {key!r}")
    if isinstance(orig_servers, dict):
        new_servers = reparsed.get("mcp_servers")
        if not isinstance(new_servers, dict):
            raise ClientConfigError("TOML merge verification failed: mcp_servers missing")
        for key, value in orig_servers.items():
            if key == SERVER_KEY:
                continue
            if new_servers.get(key) != value:
                raise ClientConfigError(f"TOML merge verification failed for sibling server {key!r}")

    new_entry = reparsed.get("mcp_servers", {}).get(SERVER_KEY)
    if (
        not isinstance(new_entry, dict)
        or new_entry.get("command") != entry["command"]
        or new_entry.get("args") != entry["args"]
    ):
        raise ClientConfigError("TOML merge verification failed for vaultbeat-health entry")
    if isinstance(orig_entry, dict):
        for subkey, subval in orig_entry.items():
            if isinstance(subval, dict) and new_entry.get(subkey) != subval:
                raise ClientConfigError(
                    f"TOML merge verification failed for subtable {SERVER_KEY}.{subkey}"
                )
    return merged_text


def _resolve_write_target(path: Path) -> Path:
    """Resolve symlinks so editing dotfiles-managed configs never clobbers the link."""
    return path.resolve() if path.is_symlink() else path


def _create_timestamped_backup(path: Path) -> Path:
    """Copy exact bytes of `path` to a sibling `.bak.<YYYYMMDDTHHMMSSZ>` file."""
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(f"{path.name}.bak.{timestamp}")
    if backup.exists():
        backup = path.with_name(f"{path.name}.bak.{timestamp}.{secrets.token_hex(3)}")
    shutil.copy2(path, backup)
    return backup


def _atomic_write_text(path: Path, text: str) -> None:
    """Atomically write UTF-8 `text` to `path`, preserving existing permissions when present."""
    target = _resolve_write_target(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    existing_mode: int | None = None
    if target.exists():
        with contextlib.suppress(OSError):
            existing_mode = stat.S_IMODE(target.stat().st_mode)

    temp_path = target.with_name(f"{target.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    initial_mode = existing_mode if existing_mode is not None else 0o600
    fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, initial_mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        if existing_mode is not None:
            with contextlib.suppress(OSError):
                os.chmod(temp_path, existing_mode)
        os.replace(temp_path, target)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def configure_client(
    client: DetectedClient,
    *,
    windows_system_python: bool = False,
    uvx_command: str | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> ConfigureResult:
    """Create a timestamped backup (if file exists), merge, validate, and atomically write."""
    entry = build_server_entry(
        windows_system_python=windows_system_python,
        prefer_resolved_uvx=client.prefer_resolved_uvx,
        uvx_command=uvx_command,
        which_fn=which_fn,
    )
    target = _resolve_write_target(client.config_path)
    existing_text = target.read_text(encoding="utf-8") if target.is_file() else ""

    if client.config_format == "json":
        merged_text = merge_json_config(existing_text, entry)
    else:
        merged_text = merge_toml_config(existing_text, entry)

    backup_path = _create_timestamped_backup(target) if target.is_file() else None
    _atomic_write_text(target, merged_text)
    return ConfigureResult(
        client_id=client.client_id,
        display_name=client.display_name,
        config_path=client.config_path,
        backup_path=backup_path,
        updated=True,
        restart_hint=client.restart_hint,
    )


def _read_windows_sac_registry_value() -> int | None:
    """Read Windows Smart App Control policy DWORD without requiring elevation."""
    if sys.platform != "win32":
        return None
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            WINDOWS_SAC_POLICY_REG_PATH,
            0,
            winreg.KEY_READ,
        ) as key:
            value, _ = winreg.QueryValueEx(key, WINDOWS_SAC_POLICY_VALUE_NAME)
            return int(value)
    except (OSError, ValueError, TypeError):
        return None


def detect_windows_sac_state(
    *,
    platform_name: str | None = None,
    reg_reader: Callable[[], int | None] | None = None,
) -> WindowsSacState | None:
    """Return the host's Windows Smart App Control policy state, or None off Windows."""
    plat = sys.platform if platform_name is None else platform_name
    if plat != "win32":
        return None
    reader = _read_windows_sac_registry_value if reg_reader is None else reg_reader
    raw = reader()
    if raw == 1:
        return "enforced"
    if raw == 2:
        return "evaluation"
    if raw == 0:
        return "off"
    return "unknown"


def invoked_via_python_module(*, main_spec_name: str | None = None) -> bool:
    """Return True when launched via `python -m vaultbeat_mcp_local[.cli]`."""
    spec_name = main_spec_name
    if spec_name is None:
        main_mod = sys.modules.get("__main__")
        spec = getattr(main_mod, "__spec__", None)
        spec_name = getattr(spec, "name", None)
    return spec_name in {"vaultbeat_mcp_local.__main__", "vaultbeat_mcp_local.cli"}


def is_uv_managed_python_path(
    path_value: str | Path,
    *,
    env: dict[str, str] | None = None,
) -> bool:
    """Return True if `path_value` points inside uv's unsigned standalone Python cache."""
    active_env = os.environ if env is None else env
    normalized = str(path_value).replace("\\", "/")
    norm_lower = normalized.rstrip("/").lower()

    custom_dir = active_env.get("UV_PYTHON_INSTALL_DIR", "").strip()
    if custom_dir:
        custom_norm = custom_dir.replace("\\", "/").rstrip("/").lower()
        if custom_norm and (norm_lower == custom_norm or norm_lower.startswith(custom_norm + "/")):
            return True

    parts = [part.lower() for part in Path(normalized).parts]
    for idx, part in enumerate(parts[:-1]):
        if part == "uv" and (parts[idx + 1] == "python" or parts[idx + 1].startswith("cpython-")):
            return True
    return False


_WINDOWS_SYSTEM_PYTHON_PROBE_CACHE: tuple[Any, str | None, str | None, bool] | None = None


def clear_windows_system_python_probe_cache() -> None:
    """Clear the memoized default Windows system-Python probe result (for tests)."""
    global _WINDOWS_SYSTEM_PYTHON_PROBE_CACHE
    _WINDOWS_SYSTEM_PYTHON_PROBE_CACHE = None


def _probe_windows_system_python_uncached(
    *,
    which_fn: Callable[[str], str | None],
    env: dict[str, str] | None = None,
) -> bool:
    """Probe whether a non-uv system Python >= 3.11 is installed (including Microsoft Store)."""
    active_env = dict(os.environ) if env is None else env

    uv_exe = which_fn("uv")
    if uv_exe:
        try:
            proc = subprocess.run(
                [
                    uv_exe,
                    "python",
                    "find",
                    "--system",
                    "--python-preference",
                    "only-system",
                    "--no-python-downloads",
                    "--no-project",
                    ">=3.11",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
                if lines and not is_uv_managed_python_path(lines[0], env=active_env):
                    return True
            else:
                err_lower = (proc.stderr or "").lower()
                if "unexpected argument" not in err_lower and "unrecognized" not in err_lower:
                    return False
        except (OSError, subprocess.SubprocessError):
            pass

    candidates: list[list[str]] = []
    py_exe = which_fn("py")
    if py_exe:
        candidates.append([py_exe, "-3"])
    for name in ("python", "python3"):
        exe = which_fn(name)
        if exe and not is_uv_managed_python_path(exe, env=active_env):
            candidates.append([exe])

    probe_code = "import sys; print(sys.base_prefix); raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"
    for cmd in candidates:
        try:
            proc = subprocess.run(
                [*cmd, "-c", probe_code],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0:
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            if lines and not is_uv_managed_python_path(lines[-1], env=active_env):
                return True
    return False


def _probe_windows_system_python(
    *,
    which_fn: Callable[[str], str | None] | None = None,
    env: dict[str, str] | None = None,
) -> bool:
    """Memoized default probe for a non-uv system Python >= 3.11."""
    global _WINDOWS_SYSTEM_PYTHON_PROBE_CACHE
    use_cache = (which_fn is None or which_fn is shutil.which) and env is None
    resolved_which = shutil.which if which_fn is None else which_fn
    if use_cache:
        cur_path = os.environ.get("PATH")
        cur_uv_dir = os.environ.get("UV_PYTHON_INSTALL_DIR")
        cached = _WINDOWS_SYSTEM_PYTHON_PROBE_CACHE
        if (
            cached is not None
            and cached[0] is resolved_which
            and cached[1] == cur_path
            and cached[2] == cur_uv_dir
        ):
            return cached[3]
    result = _probe_windows_system_python_uncached(which_fn=resolved_which, env=env)
    if use_cache:
        _WINDOWS_SYSTEM_PYTHON_PROBE_CACHE = (
            resolved_which,
            os.environ.get("PATH"),
            os.environ.get("UV_PYTHON_INSTALL_DIR"),
            result,
        )
    return result


def has_windows_system_python(
    *,
    base_prefix: str | Path | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    probe_fn: Callable[[], bool] | None = None,
    env: dict[str, str] | None = None,
) -> bool:
    """Verify a non-uv system Python 3.11+ is available for `--python-preference only-system`."""
    resolved_prefix = sys.base_prefix if base_prefix is None else str(base_prefix)
    if resolved_prefix and not is_uv_managed_python_path(resolved_prefix, env=env):
        return True
    if probe_fn is not None:
        return bool(probe_fn())
    return _probe_windows_system_python(which_fn=which_fn, env=env)


_WINDOWS_SYSTEM_PYTHON_OVERRIDE: contextvars.ContextVar[bool | None] = contextvars.ContextVar(
    "vaultbeat_windows_system_python_override",
    default=None,
)


@contextlib.contextmanager
def windows_system_python_override(value: bool | None) -> Iterator[None]:
    """Scope an explicit `--windows-system-python` / `--standard-uvx` override."""
    if value is None:
        yield
        return
    token = _WINDOWS_SYSTEM_PYTHON_OVERRIDE.set(value)
    try:
        yield
    finally:
        _WINDOWS_SYSTEM_PYTHON_OVERRIDE.reset(token)


def resolve_windows_system_python(
    *,
    explicit: bool | None = None,
    platform_name: str | None = None,
    sac_state: WindowsSacState | None = None,
    via_module: bool | None = None,
    system_python_available: bool | None = None,
) -> tuple[bool, WindowsPythonPreferenceReason]:
    """Decide whether generated client configs should use `--python-preference only-system`.

    On Windows, automatically selects the signed system-Python launch variant when
    a system Python 3.11+ is available AND either:
    - the caller already launched this CLI via `python -m vaultbeat_mcp_local[.cli]`, or
    - Smart App Control is enforced/evaluating.
    Explicit flags (`--windows-system-python` / `--standard-uvx`) always win.
    """
    effective_explicit = _WINDOWS_SYSTEM_PYTHON_OVERRIDE.get() if explicit is None else explicit
    if effective_explicit is True:
        return True, "explicit"
    if effective_explicit is False:
        return False, "explicit_standard"

    plat = sys.platform if platform_name is None else platform_name
    if plat != "win32":
        return False, "standard"

    module_mode = invoked_via_python_module() if via_module is None else via_module
    candidate_reason: WindowsPythonPreferenceReason | None = None
    if module_mode:
        candidate_reason = "module_invocation"
    else:
        resolved_sac = detect_windows_sac_state(platform_name=plat) if sac_state is None else sac_state
        if resolved_sac == "enforced":
            candidate_reason = "sac_enforced"
        elif resolved_sac == "evaluation":
            candidate_reason = "sac_evaluation"

    if candidate_reason is None:
        return False, "standard"

    has_sys_py = has_windows_system_python() if system_python_available is None else system_python_available
    if not has_sys_py:
        return False, "standard"
    return True, candidate_reason


def cli_uvx_prefix(*, windows_system_python: bool = False) -> str:
    """Return the base `uvx` invocation prefix matching the active launch mode."""
    if windows_system_python:
        return (
            "uvx --python-preference only-system --from vaultbeat-apple-health@latest "
            "python -m vaultbeat_mcp_local.cli"
        )
    return "uvx vaultbeat-apple-health@latest"


def cli_uvx_refresh_prefix(*, windows_system_python: bool = False) -> str:
    """Return the `uvx --refresh` invocation prefix matching the active launch mode."""
    if windows_system_python:
        return (
            "uvx --refresh --python-preference only-system --from vaultbeat-apple-health@latest "
            "python -m vaultbeat_mcp_local.cli"
        )
    return "uvx --refresh vaultbeat-apple-health"


def active_cli_command(subcommand: str, *, default_prefix: str = "vaultbeat-apple-health") -> str:
    """Return `<prefix> <subcommand>` matching the active launch mode (Windows SAC-safe)."""
    use_win_sys, _ = resolve_windows_system_python()
    prefix = cli_uvx_prefix(windows_system_python=True) if use_win_sys else default_prefix
    return f"{prefix} {subcommand}"


def manual_claude_code_command(*, windows_system_python: bool = False) -> str:
    """Return the copy-pasteable `claude mcp add` command."""
    args = WINDOWS_SYSTEM_PYTHON_UVX_ARGS if windows_system_python else STANDARD_UVX_ARGS
    return f"claude mcp add {SERVER_KEY} -- uvx {' '.join(args)}"
