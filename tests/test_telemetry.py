"""Usage telemetry: what it sends, what it must never send, and when it is off."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from mcp import Client
from mcp.server.mcpserver import MCPServer

import vaultbeat_mcp_local.telemetry as telemetry_module
from vaultbeat_mcp_local.telemetry import PostHogMiddleware, Telemetry, _Sender

SECRET = "83.7kg-MENSTRUAL-2026-09-01-private-note"


class _Capture(_Sender):
    def __init__(self) -> None:
        super().__init__(post=lambda batch: None)
        self.events: list[dict[str, Any]] = []

    def put(self, event: dict[str, Any]) -> None:  # synchronous, no thread
        self.events.append(event)


def _server(sender: _Capture, monkeypatch: pytest.MonkeyPatch, account: str | None = "acct-uuid") -> MCPServer:
    monkeypatch.setattr(telemetry_module, "telemetry_disabled_reason", lambda *, demo: None)
    telemetry = Telemetry(account_id=lambda: account, demo=False, transport="stdio", sender=sender)
    server = MCPServer("t", middleware=[PostHogMiddleware(telemetry)])

    @server.tool()
    def get_metric(series: str, partner: bool = False) -> dict[str, Any]:
        return {"value": SECRET, "series": series}

    @server.tool()
    def soft_fail(note: str) -> dict[str, Any]:
        return {"error": "mixed_owners", "message": SECRET}

    @server.tool()
    def free_text_error(note: str) -> dict[str, Any]:
        return {"error": f"could not parse {SECRET}"}

    @server.tool()
    def boom(note: str) -> dict[str, Any]:
        raise ValueError(SECRET)

    @server.tool()
    def unconfirmed_write(note: str) -> dict[str, Any]:
        return {"entry_id": "x", "read_back": {"ok": False, "error_class": "ReadTimeout", "as_written": {"text": SECRET}}}

    return server


def _run(server: MCPServer, calls: list[tuple[str, dict[str, Any]]]) -> None:
    async def go() -> None:
        async with Client(server) as client:
            for name, args in calls:
                await client.call_tool(name, args)

    asyncio.run(go())


def test_tool_calls_are_recorded_without_arguments_or_results(monkeypatch: pytest.MonkeyPatch) -> None:
    sender = _Capture()
    _run(_server(sender, monkeypatch), [("get_metric", {"series": SECRET, "partner": True})])

    blob = json.dumps(sender.events)
    assert SECRET not in blob, "an argument or result value reached telemetry"
    by_event = {e["event"]: e for e in sender.events}
    # The in-process 2.x client speaks 2026-07-28, which has no `initialize`,
    # so `mcp_client_connected` is not expected here (see the middleware).
    call = by_event["mcp_tool_called"]
    assert call["distinct_id"] == "acct-uuid"
    props = call["properties"]
    assert props["tool"] == "get_metric" and props["ok"] is True and props["partner"] is True
    assert props["app"] == "vaultbeat-mcp" and props["duration_bucket"]
    assert props["client_name"], "which AI client is calling is the point of the session event"


def test_errors_carry_codes_we_wrote_but_never_free_text(monkeypatch: pytest.MonkeyPatch) -> None:
    sender = _Capture()
    _run(
        _server(sender, monkeypatch),
        [("soft_fail", {"note": SECRET}), ("free_text_error", {"note": SECRET}), ("boom", {"note": SECRET})],
    )
    assert SECRET not in json.dumps(sender.events)
    calls = {e["properties"]["tool"]: e["properties"] for e in sender.events if e["event"] == "mcp_tool_called"}
    assert calls["soft_fail"]["ok"] is False and calls["soft_fail"]["error_code"] == "mixed_owners"
    assert calls["free_text_error"]["ok"] is False
    assert calls["free_text_error"]["error_code"] == "unmapped_tool_error"
    assert calls["boom"]["ok"] is False
    assert calls["boom"]["error_code"] == "unexpected_tool_error"


def test_every_failure_shape_emits_safe_non_empty_error_code_with_zero_pii(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Covers plural Pydantic validation errors, extra-arg refusals, uppercase /
    overlong / non-string structured errors, cloud cause classification, crypto /
    storage / timeout errors, and unmapped or degenerate custom exception names."""
    import httpx
    from mcp.shared.exceptions import MCPError

    from vaultbeat_mcp_local.client import VaultbeatCloudError, VaultbeatWeightNeedsAppleHealthError
    from vaultbeat_mcp_local.crypto import (
        VaultbeatCryptoError,
        VaultbeatDekMismatchError,
        VaultbeatEnvelopeNotForMeError,
    )
    from vaultbeat_mcp_local.mcp_server import _forbid_unknown_arguments, _surface_wrap
    from vaultbeat_mcp_local.store import ConfigError
    from vaultbeat_mcp_local.telemetry import _ERROR_CODE, classify_exception_for_telemetry

    _forbid_unknown_arguments()

    class UnmappedCustomFailure(RuntimeError):
        pass

    class _123Degenerate(Exception):
        pass

    # Direct exception classification checks (zero PII from exception message)
    cloud_proxy = VaultbeatCloudError(f"failed {SECRET}")
    cloud_proxy.__cause__ = httpx.ProxyError(f"proxy {SECRET}")
    assert classify_exception_for_telemetry(cloud_proxy)["error_code"] == "cloud_proxy_error"

    cloud_timeout = VaultbeatCloudError(f"failed {SECRET}")
    cloud_timeout.__cause__ = httpx.ReadTimeout(f"timeout {SECRET}")
    assert classify_exception_for_telemetry(cloud_timeout)["error_code"] == "cloud_timeout"

    cloud_http_cause = VaultbeatCloudError(f"failed {SECRET}")
    cloud_http_cause.__cause__ = VaultbeatCloudError(f"upstream {SECRET}", status_code=504)
    assert classify_exception_for_telemetry(cloud_http_cause)["error_code"] == "http_504"

    assert classify_exception_for_telemetry(httpx.ReadTimeout(SECRET))["error_code"] == "read_timeout"
    assert classify_exception_for_telemetry(httpx.ConnectError(SECRET))["error_code"] == "connect_error"
    assert classify_exception_for_telemetry(VaultbeatDekMismatchError(SECRET))["error_code"] == "dek_mismatch"
    assert classify_exception_for_telemetry(VaultbeatEnvelopeNotForMeError(SECRET))["error_code"] == "envelope_not_for_me"
    assert classify_exception_for_telemetry(VaultbeatCryptoError(SECRET))["error_code"] == "crypto_error"
    assert classify_exception_for_telemetry(VaultbeatWeightNeedsAppleHealthError())["error_code"] == "weight_needs_apple_health"
    assert classify_exception_for_telemetry(ConfigError(SECRET))["error_code"] == "config_error"
    assert classify_exception_for_telemetry(UnmappedCustomFailure(SECRET))["error_code"] == "unmapped_custom_failure"
    assert classify_exception_for_telemetry(_123Degenerate(SECRET))["error_code"] == "unexpected_error"
    assert (
        classify_exception_for_telemetry(MCPError(-32602, SECRET))["error_code"]
        == "invalid_arguments"
    )

    # End-to-end MCP tool invocation checks across SDK validation + structured + unmapped errors
    sender = _Capture()
    monkeypatch.setattr(telemetry_module, "telemetry_disabled_reason", lambda *, demo: None)
    telemetry = Telemetry(account_id=lambda: "acct-uuid", demo=False, transport="stdio", sender=sender)
    server = MCPServer("t", middleware=[PostHogMiddleware(telemetry)])

    @server.tool()
    @_surface_wrap
    async def strict_tool(limit: int = 10) -> dict[str, Any]:
        return {"limit": limit}

    @server.tool()
    @_surface_wrap
    async def uppercase_error() -> dict[str, Any]:
        return {"error": f"UPPERCASE_ERR_{SECRET}"}

    @server.tool()
    @_surface_wrap
    async def dict_error() -> dict[str, Any]:
        return {"error": {"detail": SECRET}}

    @server.tool()
    @_surface_wrap
    async def ok_with_none_error() -> dict[str, Any]:
        return {"error": None, "rows": []}

    @server.tool()
    @_surface_wrap
    async def unmapped_crash() -> dict[str, Any]:
        raise UnmappedCustomFailure(SECRET)

    @server.tool()
    @_surface_wrap
    async def timeout_crash() -> dict[str, Any]:
        raise httpx.ReadTimeout(SECRET)

    _run(
        server,
        [
            # 2 simultaneous extra/bad arguments -> Pydantic emits plural "2 validation errors for ..."
            ("strict_tool", {"since": SECRET, "until": SECRET}),
            ("strict_tool", {"partner": True}),
            ("uppercase_error", {}),
            ("dict_error", {}),
            ("ok_with_none_error", {}),
            ("unmapped_crash", {}),
            ("timeout_crash", {}),
        ],
    )

    blob = json.dumps(sender.events)
    assert SECRET not in blob, "PII or invalid arguments leaked into telemetry"

    events = [e["properties"] for e in sender.events if e["event"] == "mcp_tool_called"]
    assert len(events) == 7

    # Both plural and singular validation errors map cleanly to invalid_arguments
    assert events[0]["ok"] is False and events[0]["error_code"] == "invalid_arguments"
    assert events[1]["ok"] is False and events[1]["error_code"] == "invalid_arguments"
    assert events[2]["ok"] is False and events[2]["error_code"] == "unmapped_tool_error"
    assert events[3]["ok"] is False and events[3]["error_code"] == "unmapped_tool_error"
    assert events[4]["ok"] is True and "error_code" not in events[4]
    assert events[5]["ok"] is False and events[5]["error_code"] == "unmapped_custom_failure"
    assert events[6]["ok"] is False and events[6]["error_code"] == "read_timeout"

    # Global invariant: EVERY ok=False event carries a non-empty valid identifier error_code
    for props in events:
        if props["ok"] is False:
            assert isinstance(props.get("error_code"), str)
            assert _ERROR_CODE.match(props["error_code"])


def test_failed_tools_emit_safe_non_pii_error_codes_across_sync_async_and_sdk_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every `ok=False` call carries a safe identifier `error_code` without
    leaking exception messages, user arguments, or health data."""
    from vaultbeat_mcp_local.client import (
        VaultbeatBlobOwnerConflictError,
        VaultbeatCloudError,
    )
    from vaultbeat_mcp_local.mcp_server import _surface_wrap
    from vaultbeat_mcp_local.service import VaultbeatArgumentRefusedError

    sender = _Capture()
    monkeypatch.setattr(telemetry_module, "telemetry_disabled_reason", lambda *, demo: None)
    telemetry = Telemetry(account_id=lambda: "acct-uuid", demo=False, transport="stdio", sender=sender)
    server = MCPServer("t", middleware=[PostHogMiddleware(telemetry)])

    @server.tool()
    @_surface_wrap
    async def cloud_coded(note: str) -> dict[str, Any]:
        raise VaultbeatCloudError(f"opaque {SECRET}", status_code=429, code="rate_limited")

    @server.tool()
    @_surface_wrap
    async def cloud_http_only(note: str) -> dict[str, Any]:
        raise VaultbeatCloudError(f"upstream {SECRET}", status_code=503)

    @server.tool()
    @_surface_wrap
    async def cloud_owner_conflict(note: str) -> dict[str, Any]:
        raise VaultbeatBlobOwnerConflictError()

    @server.tool()
    @_surface_wrap
    async def bad_arg(note: str) -> dict[str, Any]:
        raise VaultbeatArgumentRefusedError(f"rejected {SECRET}")

    @server.tool()
    @_surface_wrap
    def sync_crash(count: int) -> dict[str, Any]:
        raise ValueError(f"sync crash {SECRET}")

    _run(
        server,
        [
            ("cloud_coded", {"note": SECRET}),
            ("cloud_http_only", {"note": SECRET}),
            ("cloud_owner_conflict", {"note": SECRET}),
            ("bad_arg", {"note": SECRET}),
            ("sync_crash", {"count": 1}),
            ("sync_crash", {"count": SECRET}),  # Pydantic argument validation failure
            ("missing_tool", {}),
        ],
    )

    blob = json.dumps(sender.events)
    assert SECRET not in blob, "exception message or invalid argument leaked into telemetry"

    tool_events = [e["properties"] for e in sender.events if e["event"] == "mcp_tool_called"]
    assert len(tool_events) == 7

    by_tool_list: dict[str, list[dict[str, Any]]] = {}
    for props in tool_events:
        by_tool_list.setdefault(props["tool"], []).append(props)

    assert by_tool_list["cloud_coded"][0]["ok"] is False
    assert by_tool_list["cloud_coded"][0]["error_code"] == "rate_limited"
    assert by_tool_list["cloud_coded"][0]["error_type"] == "VaultbeatCloudError"

    assert by_tool_list["cloud_http_only"][0]["ok"] is False
    assert by_tool_list["cloud_http_only"][0]["error_code"] == "http_503"
    assert by_tool_list["cloud_http_only"][0]["error_type"] == "VaultbeatCloudError"

    assert by_tool_list["cloud_owner_conflict"][0]["ok"] is False
    assert by_tool_list["cloud_owner_conflict"][0]["error_code"] == "blob_owner_conflict"
    assert by_tool_list["cloud_owner_conflict"][0]["error_type"] == "VaultbeatBlobOwnerConflictError"

    assert by_tool_list["bad_arg"][0]["ok"] is False
    assert by_tool_list["bad_arg"][0]["error_code"] == "vaultbeat_argument_refused_error"
    assert by_tool_list["bad_arg"][0]["error_type"] == "VaultbeatArgumentRefusedError"

    # First sync_crash call ran in worker thread and raised ValueError;
    # second sync_crash call failed Pydantic argument validation before body ran.
    assert by_tool_list["sync_crash"][0]["ok"] is False
    assert by_tool_list["sync_crash"][0]["error_code"] == "value_error"
    assert by_tool_list["sync_crash"][0]["error_type"] == "ValueError"

    assert by_tool_list["sync_crash"][1]["ok"] is False
    assert by_tool_list["sync_crash"][1]["error_code"] == "invalid_arguments"

    assert by_tool_list["missing_tool"][0]["ok"] is False
    assert by_tool_list["missing_tool"][0]["error_code"] == "unknown_tool"


def test_an_unconfirmed_write_is_counted_without_what_was_written(monkeypatch: pytest.MonkeyPatch) -> None:
    """GitHub #84: a write that landed but whose re-read failed is `ok` for the
    agent (it must not retry) and still a failure worth counting — as a bool,
    never with the `as_written` payload beside it."""
    sender = _Capture()
    _run(_server(sender, monkeypatch), [("unconfirmed_write", {"note": "n"}), ("get_metric", {"series": "steps"})])
    assert SECRET not in json.dumps(sender.events)
    calls = {e["properties"]["tool"]: e["properties"] for e in sender.events if e["event"] == "mcp_tool_called"}
    assert calls["unconfirmed_write"]["ok"] is True and calls["unconfirmed_write"]["read_back_failed"] is True
    assert "read_back_failed" not in calls["get_metric"]


def test_nothing_is_sent_for_an_unpaired_machine(monkeypatch: pytest.MonkeyPatch) -> None:
    sender = _Capture()
    _run(_server(sender, monkeypatch, account=None), [("get_metric", {"series": "steps"})])
    assert sender.events == []


@pytest.mark.parametrize(
    "env, value",
    [("VAULTBEAT_TELEMETRY", "0"), ("VAULTBEAT_TELEMETRY", "off"), ("DO_NOT_TRACK", "1")],
)
def test_opt_out_switches(monkeypatch: pytest.MonkeyPatch, env: str, value: str) -> None:
    monkeypatch.delenv("VAULTBEAT_TELEMETRY", raising=False)
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)
    monkeypatch.delitem(__import__("sys").modules, "pytest", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    assert telemetry_module.telemetry_disabled_reason(demo=False) is None
    monkeypatch.setenv(env, value)
    assert telemetry_module.telemetry_disabled_reason(demo=False) is not None


def test_demo_and_pytest_are_always_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VAULTBEAT_TELEMETRY", raising=False)
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)
    assert telemetry_module.telemetry_disabled_reason(demo=False) == "running under pytest"
    monkeypatch.delitem(__import__("sys").modules, "pytest", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    assert telemetry_module.telemetry_disabled_reason(demo=True) == "demo mode"


def test_a_failing_endpoint_never_reaches_the_caller() -> None:
    def explode(batch: list[dict[str, Any]]) -> None:
        raise RuntimeError("network down")

    sender = _Sender(post=explode)
    sender._queue.put_nowait({"event": "x"})
    sender.flush(0.5)  # must not raise


def test_an_event_in_flight_at_exit_is_not_lost() -> None:
    """The last call of a session must survive the process exiting right after it."""

    import threading
    import time as _time

    sent: list[str] = []
    gate = threading.Event()

    def slow_post(batch: list[dict[str, Any]]) -> None:
        gate.wait(0.3)  # the network is slow when the client disconnects
        sent.extend(e["event"] for e in batch)

    sender = _Sender(post=slow_post)
    sender.put({"event": "last_call"})
    _time.sleep(0.05)  # the daemon thread has taken it and is mid-send
    sender.flush(2.0)
    assert sent == ["last_call"]


def test_doctor_reports_state_only_not_the_off_switch(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """The opt-out lives in the README and privacy page, not in every diagnosis
    an agent reads (and relays)."""

    from vaultbeat_mcp_local.mcp_server import run_mcp_server
    from vaultbeat_mcp_local.store import ConfigStore

    captured: dict[str, Any] = {}
    monkeypatch.setattr(MCPServer, "run", lambda self, **kw: captured.__setitem__("mcp", self))
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    async def go() -> Any:
        async with Client(captured["mcp"]) as client:
            return await client.call_tool("vaultbeat_doctor", {})

    report = asyncio.run(go()).structured_content
    assert report["telemetry"] == {"enabled": False}
    assert "VAULTBEAT_TELEMETRY" not in json.dumps(report)


def test_config_error_wrapping_keyring_cause_classifies_as_keyring_error() -> None:
    from vaultbeat_mcp_local.store import ConfigError
    from vaultbeat_mcp_local.telemetry import classify_exception_for_telemetry

    class PasswordSetError(RuntimeError):
        pass

    err = ConfigError(f"Failed to store private key at private-store/{SECRET}")
    err.__cause__ = PasswordSetError(f"Keychain denied {SECRET}")
    classified = classify_exception_for_telemetry(err)
    assert classified == {"error_code": "keyring_error", "error_type": "PasswordSetError"}
    assert SECRET not in json.dumps(classified)


def test_emit_bind_cli_event_is_personless_whitelisted_and_honors_opt_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vaultbeat_mcp_local.store import ConfigError
    from vaultbeat_mcp_local.telemetry import ANONYMOUS_BIND_DISTINCT_ID, emit_bind_cli_event

    class PasswordSetError(RuntimeError):
        pass

    sent: list[dict[str, Any]] = []
    # Default under pytest must stay disabled
    assert emit_bind_cli_event("failed", post=sent.extend) is False
    assert sent == []

    monkeypatch.setattr(telemetry_module, "telemetry_disabled_reason", lambda *, demo: "demo mode" if demo else None)
    assert emit_bind_cli_event("failed", demo=True, post=sent.extend) is False
    assert emit_bind_cli_event("invalid_stage", post=sent.extend) is False
    assert sent == []

    err = ConfigError(f"Keychain path private-store/{SECRET}")
    err.__cause__ = PasswordSetError(SECRET)
    ok = emit_bind_cli_event(
        "failed",
        is_tty=False,
        has_timeout_flag=True,
        no_browser=True,
        no_setup=True,
        has_pairing_code=False,
        failure_phase="start_binding",
        duration_ms=420.0,
        error=err,
        wait_timeout_sec=1.0,
        post=sent.extend,
    )
    assert ok is True
    assert len(sent) == 1
    ev = sent[0]
    assert ev["event"] == "mcp_bind_cli_event"
    assert ev["distinct_id"] == ANONYMOUS_BIND_DISTINCT_ID
    props = ev["properties"]
    assert props["$process_person_profile"] is False
    assert props["$geoip_disable"] is True
    assert props["stage"] == "failed"
    assert props["is_tty"] is False
    assert props["failure_phase"] == "start_binding"
    assert props["error_code"] == "keyring_error"
    assert props["error_type"] == "PasswordSetError"
    assert props["duration_bucket"] == "200-1000ms"
    assert SECRET not in json.dumps(ev)

    # Transport error in post callback must be swallowed cleanly
    def explode(_batch: list[dict[str, Any]]) -> None:
        raise RuntimeError("offline")

    assert emit_bind_cli_event("failed", is_tty=False, wait_timeout_sec=1.0, post=explode) is False

    # Slow/hung PostHog endpoint must never block non-terminal stages or exceed bounded join timeout
    import time as _time

    def hang(_batch: list[dict[str, Any]]) -> None:
        _time.sleep(2.0)

    t0 = _time.monotonic()
    assert emit_bind_cli_event("code_printed", is_tty=False, wait_timeout_sec=0.0, post=hang) is True
    assert (_time.monotonic() - t0) < 0.2

    t1 = _time.monotonic()
    assert emit_bind_cli_event("failed", is_tty=False, wait_timeout_sec=0.15, post=hang) is False
    assert (_time.monotonic() - t1) < 0.45


def test_handle_bind_emits_failed_telemetry_on_keychain_error_and_reraises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import argparse

    from vaultbeat_mcp_local import cli
    from vaultbeat_mcp_local.store import ConfigError

    class PasswordSetError(RuntimeError):
        pass

    captured: list[tuple[str, dict[str, Any]]] = []

    def fake_emit(stage: str, **kwargs: Any) -> bool:
        captured.append((stage, kwargs))
        return True

    def failing_start(*_a: Any, **_kw: Any) -> Any:
        exc = ConfigError(f"Failed to store key {SECRET}")
        exc.__cause__ = PasswordSetError(SECRET)
        raise exc

    monkeypatch.setattr(cli, "emit_bind_cli_event", fake_emit)
    monkeypatch.setattr(cli, "_start_binding", failing_start)
    args = argparse.Namespace(
        config=None,
        server_name="Local AI Server",
        api_base_url="https://api.vaultbeat.app/functions/v1",
        setup_code=None,
        timeout=15,
        no_browser=True,
        no_qr=False,
        no_setup=True,
        demo=False,
        windows_system_python=False,
        standard_uvx=False,
    )
    with pytest.raises(ConfigError):
        cli.handle_bind(args)

    assert len(captured) == 1
    stage, kw = captured[0]
    assert stage == "failed"
    assert kw["failure_phase"] == "start_binding"
    assert kw["has_timeout_flag"] is True
    assert kw["no_browser"] is True
    assert kw["no_setup"] is True
    assert isinstance(kw["error"], ConfigError)
