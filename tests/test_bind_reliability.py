"""Regression tests for MCP bind/poll reliability fixes (0.9.8).

Covers:
1. Pairing code TTL expiry detection on `poll` (server `"expired"` + persisted
   server-issued `pairing_code_expires_at` with HTTP `Date` skew protection,
   never hardcoding a client-side TTL) and exit code 3 with `@latest` guidance.
2. Consume-on-read race between live `bind` and agent `poll` (pre-poll,
   mid-flight, and pre-rotation disk re-checks; never overwrites a working
   bound config or newer `poll_id`).
3. Clamping `poll_binding` HTTP `timeout_override` to remaining `--timeout`
   budget across `cli` -> `service` -> `client`.
4. Surfacing `POST /mcp-pairing-session` failures in CLI output & anonymous
   telemetry, plus bounded `code_printed` telemetry flush without blowing
   `--timeout`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from vaultbeat_mcp_local import cli
from vaultbeat_mcp_local.client import (
    PairingSessionCode,
    PollBindingResult,
    VaultbeatCloudClient,
)
from vaultbeat_mcp_local.service import BindingSession, VaultbeatLocalService
from vaultbeat_mcp_local.store import ConfigStore
from vaultbeat_mcp_local.telemetry import (
    emit_bind_cli_event,
)

VALID_SERVER_UUID = "11111111-2222-4333-8444-555555555551"
VALID_USER_UUID = "22222222-3333-4444-8555-666666666662"
VALID_PUBKEY = "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80="


def _make_bound_store(tmp_path: Path, *, server_id: str = VALID_SERVER_UUID, token: str = "tok-live") -> ConfigStore:
    store = ConfigStore(tmp_path / "config.json")
    cfg = store.ensure_initialized(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    store.update(
        server_id=server_id,
        server_token=token,
        owner_user_id=VALID_USER_UUID,
        owner_public_key_base64=VALID_PUBKEY,
        owner_device_id="device-1",
        bound_at="2026-12-20T00:00:00Z",
        poll_id=None,
    )
    assert cfg.public_key_base64
    return store


# ── Fix 1: Pairing code TTL expiry & exit code 3 ────────────────────────────


def test_create_pairing_session_persists_server_expiry_and_clears_on_start_and_bind(
    tmp_path: Path,
) -> None:
    store = _make_bound_store(tmp_path)
    expires_iso = (datetime.now(UTC) + timedelta(minutes=10)).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    class _Cloud:
        async def create_pairing_session(self, **_: Any) -> PairingSessionCode:
            return PairingSessionCode(code="K8M-4P2", expires_at=expires_iso)

        async def poll_binding(self, _poll_id: str, **_: Any) -> PollBindingResult:
            return PollBindingResult(
                status="bound",
                server_id="33333333-4444-4555-8666-777777777773",
                server_token="tok-new",
            )

    service = VaultbeatLocalService(store, _Cloud())  # type: ignore[arg-type]
    session = service.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    assert getattr(store.load(), "pairing_code_expires_at", None) is None

    pairing = asyncio.run(service.create_pairing_session(session))
    assert pairing is not None and pairing.code == "K8M-4P2"
    loaded = store.load()
    assert loaded is not None
    assert loaded.pairing_code_expires_at == expires_iso
    # Existing working credentials remain untouched (Invariant 54(a)).
    assert loaded.server_id == VALID_SERVER_UUID
    assert loaded.server_token == "tok-live"

    # A new start_binding clears stale pairing_code_expires_at without touching bound creds.
    session2 = service.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    after_restart = store.load()
    assert after_restart is not None
    assert after_restart.poll_id == session2.poll_id
    assert after_restart.pairing_code_expires_at is None
    assert after_restart.server_token == "tok-live"

    # Binding clears poll_id and pairing_code_expires_at.
    asyncio.run(service.create_pairing_session(session2))
    res = asyncio.run(service.poll_once())
    assert res.status == "bound"
    bound = store.load()
    assert bound is not None
    assert bound.poll_id is None
    assert bound.pairing_code_expires_at is None


def test_create_pairing_session_does_not_clobber_superseded_or_bound_config(tmp_path: Path) -> None:
    store = ConfigStore(tmp_path / "config.json")
    service_holder: dict[str, Any] = {}

    class _RacingCloud:
        async def create_pairing_session(self, **_: Any) -> PairingSessionCode:
            # Another process completed binding or started a newer bind before POST returned.
            store.update(
                poll_id="poll-newer-session",
                server_id=VALID_SERVER_UUID,
                server_token="tok-live",
            )
            return PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z")

    service = VaultbeatLocalService(store, _RacingCloud())  # type: ignore[arg-type]
    service_holder["s"] = service
    session = service.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    res = asyncio.run(service.create_pairing_session(session))
    assert res is not None and res.code == "K8M-4P2"
    loaded = store.load()
    assert loaded is not None
    assert loaded.poll_id == "poll-newer-session"
    assert loaded.pairing_code_expires_at is None


def test_poll_once_detects_expiry_from_persisted_server_ttl_respecting_server_clock(
    tmp_path: Path,
) -> None:
    store = _make_bound_store(tmp_path)
    past_iso = (datetime.now(UTC) - timedelta(minutes=2)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    future_server_now = datetime.now(UTC) - timedelta(minutes=5)  # server says code still has 3 min left

    def _make_client(status: str, server_date: datetime | None) -> VaultbeatCloudClient:
        def handler(_req: httpx.Request) -> httpx.Response:
            headers = {"Date": format_datetime(server_date, usegmt=True)} if server_date else {}
            body: dict[str, Any] = {"status": status, "request_id": "req-1"}
            if status == "bound":
                body["serverID"] = "44444444-5555-4666-8777-888888888884"
                body["serverToken"] = "tok-fresh"
            return httpx.Response(200, json=body, headers=headers)

        return VaultbeatCloudClient("https://api.test/functions/v1", transport=httpx.MockTransport(handler))

    # 1. Server returns "pending" and server Date says TTL has NOT elapsed -> stay pending (resist local clock skew).
    s1 = VaultbeatLocalService(store, _make_client("pending", future_server_now))
    s1.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    store.update(pairing_code_expires_at=past_iso)
    res1 = asyncio.run(s1.poll_once())
    assert res1.status == "pending"
    assert store.load() is not None and store.load().poll_id is not None  # type: ignore[union-attr]

    # 2. Server returns "pending" and server Date says TTL HAS elapsed -> expired, clears poll_id only.
    s2 = VaultbeatLocalService(store, _make_client("pending", datetime.now(UTC)))
    res2 = asyncio.run(s2.poll_once())
    assert res2.status == "expired"
    after_exp = store.load()
    assert after_exp is not None
    assert after_exp.poll_id is None
    assert after_exp.pairing_code_expires_at is None
    # Existing working binding MUST stay untouched (Invariant 54(a)).
    assert after_exp.server_id == VALID_SERVER_UUID
    assert after_exp.server_token == "tok-live"

    # 3. User approved right before expiry: server returns "bound" even when local time > expires_at.
    s3 = VaultbeatLocalService(store, _make_client("bound", datetime.now(UTC)))
    s3.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    store.update(pairing_code_expires_at=past_iso)
    res3 = asyncio.run(s3.poll_once())
    assert res3.status == "bound"
    assert store.load() is not None and store.load().server_token == "tok-fresh"  # type: ignore[union-attr]

    # 4. QR-only session (no pairing_code_expires_at) NEVER invents a hardcoded client-side TTL.
    s4 = VaultbeatLocalService(store, _make_client("pending", datetime.now(UTC)))
    s4.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    res4 = asyncio.run(s4.poll_once())
    assert res4.status == "pending"


def test_handle_poll_returns_exit_3_on_expired_with_latest_guidance(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = ConfigStore(tmp_path / "config.json")

    def _stub_service(status: str) -> Any:
        class _Svc:
            def __init__(self) -> None:
                self.store = store

            async def poll_once(self) -> PollBindingResult:
                return PollBindingResult(status=status, request_id="req-poll-1")

            async def aclose(self) -> None:
                return None

        return _Svc()

    monkeypatch.setattr(cli, "_service", lambda _args: _stub_service("expired"))
    rc_exp = cli.main(["--config", str(tmp_path / "config.json"), "poll"])
    io_exp = capsys.readouterr()
    assert rc_exp == 3
    parsed = json.loads(io_exp.out)
    assert parsed["status"] == "expired"
    assert "uvx vaultbeat-apple-health@latest bind" in parsed["detail"]
    assert "uvx vaultbeat-apple-health@latest bind" in io_exp.err
    assert io_exp.out.isascii() and io_exp.err.isascii()

    monkeypatch.setattr(cli, "_service", lambda _args: _stub_service("pending"))
    rc_pend = cli.main(["--config", str(tmp_path / "config.json"), "poll"])
    capsys.readouterr()
    assert rc_pend == 2


# ── Fix 2: Consume-on-read race between live `bind` and agent `poll` ────────


def test_poll_until_bound_stops_without_http_when_poll_completed_externally(tmp_path: Path) -> None:
    store = ConfigStore(tmp_path / "config.json")
    http_calls = 0

    class _CountingCloud:
        async def poll_binding(self, _poll_id: str, **_: Any) -> PollBindingResult:
            nonlocal http_calls
            http_calls += 1
            return PollBindingResult(status="pending")

    service = VaultbeatLocalService(store, _CountingCloud())  # type: ignore[arg-type]
    session = service.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    baseline = service._credential_baseline(session.config)

    # Simulate another `poll` process consuming the token and clearing poll_id.
    store.update(
        server_id=VALID_SERVER_UUID,
        server_token="tok-from-poll",
        poll_id=None,
        pairing_code_expires_at=None,
        bound_at="2026-12-29T10:00:00Z",
    )

    result = asyncio.run(
        service.poll_until_bound(
            timeout_sec=5.0,
            interval_sec=0.1,
            expected_poll_id=session.poll_id,
            baseline_credentials=baseline,
        )
    )
    assert result.status == "bound"
    assert result.server_id == VALID_SERVER_UUID
    assert result.server_token is None  # never leaks stored token unnecessarily
    assert http_calls == 0
    saved = store.load()
    assert saved is not None and saved.server_token == "tok-from-poll" and saved.poll_id is None


def test_poll_once_handles_mid_flight_completion_without_overwriting_or_rotating(
    tmp_path: Path,
) -> None:
    for server_status in ("pending", "expired"):
        store = ConfigStore(tmp_path / f"mid-{server_status}.json")

        class _MidFlightCloud:
            def __init__(self, status: str, target_store: ConfigStore) -> None:
                self.status = status
                self.target_store = target_store

            async def poll_binding(self, _poll_id: str, **_: Any) -> PollBindingResult:
                # While bind's HTTP poll was in flight, agent `poll` won consume-on-read.
                self.target_store.update(
                    server_id=VALID_SERVER_UUID,
                    server_token="tok-winner",
                    poll_id=None,
                    pairing_code_expires_at=None,
                    bound_at="2026-12-29T10:00:00Z",
                )
                return PollBindingResult(status=self.status, request_id="req-race")

        svc = VaultbeatLocalService(store, _MidFlightCloud(server_status, store))  # type: ignore[arg-type]
        session = svc.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
        result = asyncio.run(svc.poll_once(expected_poll_id=session.poll_id))
        assert result.status == "bound"
        assert result.server_id == VALID_SERVER_UUID
        saved = store.load()
        assert saved is not None and saved.server_token == "tok-winner" and saved.poll_id is None


@pytest.mark.parametrize("new_poll_id", [None, "poll-newer-session"])
def test_handle_bind_exits_0_without_rotating_when_other_process_bound_or_superseded(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    new_poll_id: str | None,
) -> None:
    cfg_path = tmp_path / f"cfg-{'none' if new_poll_id is None else 'newer'}.json"
    store = ConfigStore(cfg_path)
    starts: list[str] = []

    class _RaceBindService:
        def __init__(self) -> None:
            self.store = store

        def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
            pid = f"poll-round-{len(starts) + 1}"
            starts.append(pid)
            cfg = store.ensure_initialized(server_name=server_name, api_base_url=api_base_url)
            cfg = store.update(poll_id=pid, pairing_code_expires_at=None)
            payload = {"pollID": pid, "publicKeyBase64": cfg.public_key_base64, "serverName": server_name}
            return BindingSession(
                poll_id=pid,
                qr_payload=payload,
                qr_payload_json=json.dumps(payload, separators=(",", ":"), sort_keys=True),
                config=cfg,
            )

        async def create_pairing_session(self, _session: BindingSession, **_: Any) -> PairingSessionCode:
            return PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z")

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            # Simulate `poll` winning during cycle 1 and leaving config bound.
            store.update(
                server_id=VALID_SERVER_UUID,
                server_token="tok-external",
                poll_id=new_poll_id,
                pairing_code_expires_at=None,
            )
            return PollBindingResult(status="expired")

        async def aclose(self) -> None:
            return None

    svc = _RaceBindService()
    monkeypatch.setattr(cli, "_service", lambda _args: svc)
    monkeypatch.setattr(cli, "detect_clients", list)
    rc = cli.main(["--config", str(cfg_path), "bind", "--no-qr", "--no-browser", "--no-setup"])
    out = capsys.readouterr().out
    assert rc == 0
    assert starts == ["poll-round-1"], "bind must never rotate after external bind completed"
    assert "[rotate]" not in out
    assert VALID_SERVER_UUID in out
    saved = store.load()
    assert saved is not None
    assert saved.server_token == "tok-external"
    assert saved.poll_id == new_poll_id


# ── Fix 3: Clamp `poll_binding` HTTP timeout inside `bind --timeout <N>` ────


def test_poll_binding_clamps_timeout_override_end_to_end(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    seen_timeouts: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/mcp-pairing-session"):
            exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
            return httpx.Response(200, json={"code": "K8M-4P2", "expiresAt": exp})
        seen_timeouts.append(dict(request.extensions.get("timeout") or {}))
        return httpx.Response(200, json={"status": "pending", "request_id": "req-t"})

    store = ConfigStore(tmp_path / "timeout.json")
    client = VaultbeatCloudClient(
        "https://api.test/functions/v1",
        transport=httpx.MockTransport(handler),
    )
    service = VaultbeatLocalService(store, client)
    monkeypatch.setattr(cli, "_service", lambda _args: service)

    # Direct client clamp checks
    asyncio.run(client.poll_binding("p1", timeout_override=14.2))
    assert seen_timeouts[-1]["read"] == pytest.approx(14.2)
    assert seen_timeouts[-1]["connect"] == pytest.approx(10.0)

    asyncio.run(client.poll_binding("p1", timeout_override=0.2))
    assert seen_timeouts[-1]["read"] == pytest.approx(1.0)
    assert seen_timeouts[-1]["connect"] == pytest.approx(1.0)

    asyncio.run(client.poll_binding("p1", timeout_override=500.0))
    assert seen_timeouts[-1]["read"] == pytest.approx(VaultbeatCloudClient.DEFAULT_TIMEOUT_SECONDS)

    # End-to-end `bind --timeout 15` must clamp poll_binding well below 90.0s.
    seen_timeouts.clear()
    clock = [100.0]
    monkeypatch.setattr(cli, "_monotonic", lambda: clock[0])

    orig_sleep = asyncio.sleep

    async def _fast_sleep(sec: float) -> None:
        clock[0] += sec
        await orig_sleep(0)

    real_poll_until = service.poll_until_bound

    # Also advance loop deadline simulation cleanly via monkeypatching poll_binding caller
    captured_budget: list[float | None] = []
    orig_poll = client.poll_binding

    async def _spy_poll(poll_id: str, *, timeout_override: float | None = None) -> PollBindingResult:
        captured_budget.append(timeout_override)
        return await orig_poll(poll_id, timeout_override=timeout_override)

    monkeypatch.setattr(client, "poll_binding", _spy_poll)
    monkeypatch.setattr(asyncio, "sleep", _fast_sleep)

    # Run via direct poll_until_bound with short timeout (real loop deadline advances fast)
    captured_budget.clear()
    service.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    asyncio.run(service.poll_until_bound(timeout_sec=0.3, interval_sec=0.05))
    assert captured_budget
    assert all(b is not None and 0.0 < b <= 0.3 for b in captured_budget)

    # And via `cli.main(["bind", "--timeout", "15", ...])`
    captured_budget.clear()
    seen_timeouts.clear()

    async def _stop_after_first(poll_id: str, *, timeout_override: float | None = None) -> PollBindingResult:
        captured_budget.append(timeout_override)
        return PollBindingResult(status="expired", request_id="req-stop")

    monkeypatch.setattr(client, "poll_binding", _stop_after_first)
    monkeypatch.setattr(service, "poll_until_bound", real_poll_until)
    monkeypatch.setattr(cli.time, "sleep", lambda _s: None)
    monkeypatch.setattr(cli, "_MAX_CONSECUTIVE_EXPIRED_ROTATIONS", 1)
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--config", str(tmp_path / "timeout.json"), "bind", "--timeout", "15", "--no-qr", "--no-browser"])
    assert exc_info.value.code == 1
    capsys.readouterr()
    assert captured_budget
    assert captured_budget[0] is not None and 1.0 <= captured_budget[0] <= 15.0


# ── Fix 4: Surface pairing-session failures & bounded `code_printed` flush ──


@pytest.mark.parametrize(
    ("status_code", "error_body", "expected_reason", "expected_text"),
    [
        (429, {"error": "rate_limited"}, "rate_limited", "rate limited"),
        (503, {"error": "pairing_session_unavailable"}, "pairing_session_unavailable", "unavailable"),
    ],
)
def test_bind_surfaces_pairing_session_failure_in_output_and_telemetry(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    status_code: int,
    error_body: dict[str, str],
    expected_reason: str,
    expected_text: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/mcp-pairing-session"):
            return httpx.Response(status_code, json=error_body)
        return httpx.Response(
            200,
            json={
                "status": "bound",
                "serverID": VALID_SERVER_UUID,
                "serverToken": "tok-ok",
            },
        )

    store = ConfigStore(tmp_path / f"fail-{status_code}.json")
    client = VaultbeatCloudClient("https://api.test/functions/v1", transport=httpx.MockTransport(handler))
    service = VaultbeatLocalService(store, client)
    monkeypatch.setattr(cli, "_service", lambda _args: service)
    monkeypatch.setattr(cli, "detect_clients", list)

    emitted: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(cli, "emit_bind_cli_event", lambda stage, **kw: emitted.append((stage, kw)) or True)

    rc = cli.main(["--config", str(tmp_path / f"fail-{status_code}.json"), "bind", "--no-qr", "--no-browser", "--no-setup"])
    out = capsys.readouterr().out
    assert rc == 0
    assert out.isascii()
    assert "6-character pairing code unavailable" in out
    assert expected_text in out.lower()

    code_printed = next(kw for stage, kw in emitted if stage == "code_printed")
    assert code_printed["has_pairing_code"] is False
    assert code_printed["pairing_code_unavailable"] is True
    assert code_printed["pairing_code_reason"] == expected_reason
    assert 0.0 < code_printed["wait_timeout_sec"] <= 0.25


def test_bind_clamps_code_printed_flush_timeout_under_tight_deadline(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clock = [200.0]
    monkeypatch.setattr(cli, "_monotonic", lambda: clock[0])
    emitted: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(cli, "emit_bind_cli_event", lambda stage, **kw: emitted.append((stage, kw)) or True)

    class _FastSvc:
        def __init__(self) -> None:
            self.store = ConfigStore(tmp_path / "tight.json")

        def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
            # Consume 13.9s of a 15s timeout -> 1.1s remaining (only 0.1s above 1.0s poll reserve).
            clock[0] += 13.9
            cfg = self.store.ensure_initialized(server_name=server_name, api_base_url=api_base_url)
            cfg = self.store.update(poll_id="p-tight")
            return BindingSession(
                poll_id="p-tight",
                qr_payload={"pollID": "p-tight", "publicKeyBase64": cfg.public_key_base64, "serverName": server_name},
                qr_payload_json='{"pollID":"p-tight"}',
                config=cfg,
            )

        async def create_pairing_session(self, _session: BindingSession, **_: Any) -> None:
            return None

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            return PollBindingResult(status="pending")

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr(cli, "_service", lambda _args: _FastSvc())
    args = argparse.Namespace(
        config=str(tmp_path / "tight.json"),
        server_name="Test",
        api_base_url="https://api.test/functions/v1",
        setup_code=None,
        timeout=15,
        interval=1.0,
        no_browser=True,
        no_qr=True,
        no_setup=True,
        demo=False,
        windows_system_python=False,
        standard_uvx=False,
    )
    rc = cli.handle_bind(args)
    capsys.readouterr()
    assert rc == 2
    code_printed = next(kw for stage, kw in emitted if stage == "code_printed")
    assert 0.0 < code_printed["wait_timeout_sec"] <= 0.11


def test_handle_bind_stops_without_overwriting_when_unbound_session_superseded(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_path = tmp_path / "unbound-superseded.json"
    store = ConfigStore(cfg_path)
    service = VaultbeatLocalService(store, object())  # type: ignore[arg-type]
    starts: list[str] = []

    def _start(*, server_name: str, api_base_url: str) -> BindingSession:
        pid = f"unbound-{len(starts) + 1}"
        starts.append(pid)
        cfg = store.ensure_initialized(server_name=server_name, api_base_url=api_base_url)
        cfg = store.update(poll_id=pid, pairing_code_expires_at=None)
        payload = {"pollID": pid, "publicKeyBase64": cfg.public_key_base64, "serverName": server_name}
        return BindingSession(
            poll_id=pid,
            qr_payload=payload,
            qr_payload_json=json.dumps(payload),
            config=cfg,
        )

    async def _poll_until(**_: Any) -> PollBindingResult:
        store.update(poll_id="poll-brand-new")
        return PollBindingResult(status="pending")

    async def _no_code(*_a: Any, **_kw: Any) -> None:
        return None

    monkeypatch.setattr(service, "start_binding", _start)
    monkeypatch.setattr(service, "create_pairing_session", _no_code)
    monkeypatch.setattr(service, "poll_until_bound", _poll_until)
    monkeypatch.setattr(cli, "_service", lambda _args: service)
    rc = cli.main(["--config", str(cfg_path), "bind", "--no-qr", "--no-browser", "--no-setup"])
    out = capsys.readouterr().out
    assert rc == 2
    assert starts == ["unbound-1"]
    assert "newer bind session" in out.lower()
    saved = store.load()
    assert saved is not None and saved.poll_id == "poll-brand-new"


def test_version_staged_at_0_9_8() -> None:
    pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    uvlock = (Path(__file__).resolve().parents[1] / "uv.lock").read_text(encoding="utf-8")
    assert 'version = "0.9.8"' in pyproject
    assert 'name = "vaultbeat-apple-health"\nversion = "0.9.8"' in uvlock


def test_already_bound_machine_does_not_fake_bound_on_expiry_or_superseded_rebind(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """B1: Under Invariant 54(a), an already-bound machine keeps its old token across
    `start_binding`. Self-expiry or another `bind` starting a newer session must NEVER
    synthesize a fake `bound` (exit 0) from those unchanged old credentials."""
    # Case 1: self-expiry during re-bind rotates cleanly instead of exiting 0 as "bound".
    cfg1 = tmp_path / "rebind-expiry.json"
    store1 = _make_bound_store(tmp_path / "b1-self", token="tok-revoked")
    cfg1 = store1.path
    calls1 = 0

    class _ExpiryThenBindCloud:
        async def create_pairing_session(self, **_: Any) -> PairingSessionCode:
            return PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z")

        async def poll_binding(self, _poll_id: str, **_: Any) -> PollBindingResult:
            nonlocal calls1
            calls1 += 1
            if calls1 == 1:
                return PollBindingResult(status="expired", request_id="req-exp")
            return PollBindingResult(
                status="bound",
                server_id=VALID_SERVER_UUID,
                server_token="tok-repaired",
                request_id="req-ok",
            )

    svc1 = VaultbeatLocalService(store1, _ExpiryThenBindCloud())  # type: ignore[arg-type]
    monkeypatch.setattr(cli, "_service", lambda _args: svc1)
    monkeypatch.setattr(cli, "detect_clients", list)
    monkeypatch.setattr(cli.time, "sleep", lambda _s: None)
    rc1 = cli.main(["--config", str(cfg1), "bind", "--no-qr", "--no-browser", "--no-setup"])
    out1 = capsys.readouterr().out
    assert rc1 == 0
    assert calls1 == 2, "re-bind must rotate after expiry instead of faking bound on old creds"
    assert "[rotate]" in out1
    saved1 = store1.load()
    assert saved1 is not None and saved1.server_token == "tok-repaired"

    # Case 2: manual re-bind started by Process B while already bound stops Process A
    # cleanly (exit 2, NOT fake bound exit 0, NOT timeout telemetry) without clobbering B.
    store2 = _make_bound_store(tmp_path / "b1-superseded", token="tok-old")
    emitted2: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(cli, "emit_bind_cli_event", lambda stage, **kw: emitted2.append((stage, kw)) or True)

    class _SupersededCloud:
        async def create_pairing_session(self, **_: Any) -> PairingSessionCode:
            return PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z")

        async def poll_binding(self, _poll_id: str, **_: Any) -> PollBindingResult:
            # Process B starts a newer re-bind session (keeps old creds per Invariant 54(a)).
            store2.update(poll_id="sess-b-newer")
            return PollBindingResult(status="pending", request_id="req-pend")

    svc2 = VaultbeatLocalService(store2, _SupersededCloud())  # type: ignore[arg-type]
    monkeypatch.setattr(cli, "_service", lambda _args: svc2)
    rc2 = cli.main(["--config", str(store2.path), "bind", "--no-qr", "--no-browser", "--no-setup"])
    out2 = capsys.readouterr().out
    assert rc2 == 2
    assert "newer bind session" in out2.lower()
    assert "[3/3] Bound" not in out2
    assert all(stage not in {"bound", "timeout"} for stage, _ in emitted2)
    saved2 = store2.load()
    assert saved2 is not None and saved2.poll_id == "sess-b-newer" and saved2.server_token == "tok-old"


def test_external_poll_clearing_poll_id_on_expiry_does_not_crash_live_bind(
    tmp_path: Path,
) -> None:
    """B2: If external `poll` sees `expired` and clears `poll_id=None`, live `bind`'s
    `poll_once(expected_poll_id=...)` must return `expired` instead of crashing with RuntimeError."""
    store = ConfigStore(tmp_path / "b2.json")
    service = VaultbeatLocalService(store, object())  # type: ignore[arg-type]
    session = service.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    baseline = service._credential_baseline(session.config)
    store.update(poll_id=None, pairing_code_expires_at=None)

    res_once = asyncio.run(
        service.poll_once(expected_poll_id=session.poll_id, baseline_credentials=baseline)
    )
    assert res_once.status == "expired"

    res_loop = asyncio.run(
        service.poll_until_bound(
            timeout_sec=2.0,
            interval_sec=0.1,
            expected_poll_id=session.poll_id,
            baseline_credentials=baseline,
        )
    )
    assert res_loop.status == "expired"


def test_poll_until_bound_enforces_wall_clock_deadline_without_post_deadline_poll(
    tmp_path: Path,
) -> None:
    """B3(a) & B3(b): Never fire an extra poll after deadline expires, and wrap hanging
    `poll_binding` calls in `asyncio.wait_for` so per-phase httpx timeouts cannot stall."""
    # B3(a): No post-deadline poll when sleep lands at deadline.
    store_a = ConfigStore(tmp_path / "b3a.json")
    attempts_a = 0

    class _PendingCloud:
        async def poll_binding(self, _poll_id: str, **_: Any) -> PollBindingResult:
            nonlocal attempts_a
            attempts_a += 1
            return PollBindingResult(status="pending", request_id=f"req-{attempts_a}")

    svc_a = VaultbeatLocalService(store_a, _PendingCloud())  # type: ignore[arg-type]
    sess_a = svc_a.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    res_a = asyncio.run(
        svc_a.poll_until_bound(timeout_sec=0.15, interval_sec=0.2, expected_poll_id=sess_a.poll_id)
    )
    assert res_a.status == "pending"
    assert attempts_a == 1, f"expected 1 poll inside 0.15s deadline, got {attempts_a}"

    # B3(b): Hanging poll_binding is cancelled strictly at deadline via asyncio.wait_for.
    store_b = ConfigStore(tmp_path / "b3b.json")

    class _HangingPollCloud:
        async def poll_binding(self, _poll_id: str, **_: Any) -> PollBindingResult:
            await asyncio.sleep(30.0)
            return PollBindingResult(status="pending")

    svc_b = VaultbeatLocalService(store_b, _HangingPollCloud())  # type: ignore[arg-type]
    sess_b = svc_b.start_binding(server_name="Test Mac", api_base_url="https://api.test/functions/v1")
    import time as _time

    t0 = _time.monotonic()
    with pytest.raises(TimeoutError):
        asyncio.run(
            svc_b.poll_until_bound(timeout_sec=0.2, interval_sec=0.05, expected_poll_id=sess_b.poll_id)
        )
    assert (_time.monotonic() - t0) < 1.0


def test_handle_bind_does_not_stack_flush_after_terminal_telemetry(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """B3(c): Once `timeout`/`cancelled`/`failed`/`bound` already waited, `finally`
    must not call `flush_bind_cli_events` and stack another 0.25s delay."""
    flushes: list[float] = []
    monkeypatch.setattr(cli, "flush_bind_cli_events", lambda timeout_sec=0.25: flushes.append(timeout_sec))
    monkeypatch.setattr(cli, "emit_bind_cli_event", lambda *_a, **_kw: True)

    class _ImmediateTimeoutSvc:
        def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
            store = ConfigStore(tmp_path / "b3c.json")
            cfg = store.ensure_initialized(server_name=server_name, api_base_url=api_base_url)
            cfg = store.update(poll_id="p-b3c")
            return BindingSession(
                poll_id="p-b3c",
                qr_payload={"pollID": "p-b3c"},
                qr_payload_json='{"pollID":"p-b3c"}',
                config=cfg,
            )

        async def create_pairing_session(self, _s: Any, **_: Any) -> None:
            return None

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            return PollBindingResult(status="pending")

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr(cli, "_service", lambda _args: _ImmediateTimeoutSvc())
    rc = cli.main(["--config", str(tmp_path / "b3c.json"), "bind", "--timeout", "15", "--no-qr", "--no-browser"])
    capsys.readouterr()
    assert rc == 2
    assert flushes == []


def test_known_error_codes_and_non_json_status_code() -> None:
    """M1 + nit: KNOWN_ERROR_CODES covers `mcp-sync` 429 codes and non-JSON errors carry status_code."""
    from vaultbeat_mcp_local.client import KNOWN_ERROR_CODES, VaultbeatCloudError

    assert "too_many_concurrent_requests" in KNOWN_ERROR_CODES
    assert "sync_rate_limited" in KNOWN_ERROR_CODES

    html_resp = httpx.Response(502, text="<html>Bad Gateway</html>")
    with pytest.raises(VaultbeatCloudError) as exc_info:
        VaultbeatCloudClient._decode_response(html_resp)
    assert exc_info.value.status_code == 502


def test_emit_bind_cli_event_includes_pairing_code_unavailable_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import vaultbeat_mcp_local.telemetry as telemetry_mod

    monkeypatch.setattr(telemetry_mod, "telemetry_disabled_reason", lambda *, demo: None)
    sent: list[dict[str, Any]] = []
    ok = emit_bind_cli_event(
        "code_printed",
        has_pairing_code=False,
        pairing_code_unavailable=True,
        pairing_code_reason="rate_limited",
        wait_timeout_sec=1.0,
        post=sent.extend,
    )
    assert ok is True
    props = sent[0]["properties"]
    assert props["pairing_code_unavailable"] is True
    assert props["pairing_code_reason"] == "rate_limited"
