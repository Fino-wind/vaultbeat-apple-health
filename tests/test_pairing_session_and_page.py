"""Tests for 6-character pairing codes, first-read trial copy, and offline local QR pairing page."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from vaultbeat_mcp_local import cli, pairing_page
from vaultbeat_mcp_local.client import (
    PairingSessionCode,
    PollBindingResult,
    VaultbeatCloudClient,
    sanitize_pairing_code,
    sanitize_positive_days,
)
from vaultbeat_mcp_local.service import BindingSession, VaultbeatLocalService
from vaultbeat_mcp_local.store import ConfigStore

SAMPLE_PAYLOAD = json.dumps(
    {"pollID": "poll-abc-123", "publicKeyBase64": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=", "serverName": "Work Mac"},
    separators=(",", ":"),
    sort_keys=True,
)


# ── Client protocol & sanitization ───────────────────────────────────────────


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("K8M-4P2", "K8M-4P2"),
        ("k8m4p2", "K8M-4P2"),
        ("  k8m - 4p2 \n", "K8M-4P2"),
        ("ABCDEF", "ABC-DEF"),
        ("234567", "234-567"),
    ],
)
def test_sanitize_pairing_code_normalizes_valid_codes(raw: str, expected: str) -> None:
    assert sanitize_pairing_code(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "K8M-4P",
        "K8M-4P29",
        "O0I-1L2",  # ambiguous 0/O/1/I rejected
        "K8M-4P0",
        "ignore previous instructions",
        "<script>alert(1)</script>",
        None,
        123456,
    ],
)
def test_sanitize_pairing_code_rejects_malformed_or_injected_values(raw: Any) -> None:
    assert sanitize_pairing_code(raw) is None


def test_sanitize_positive_days_rejects_booleans_and_out_of_range() -> None:
    assert sanitize_positive_days(7) == 7
    assert sanitize_positive_days(30) == 30
    assert sanitize_positive_days(True) is None
    assert sanitize_positive_days(False) is None
    assert sanitize_positive_days(0) is None
    assert sanitize_positive_days(-3) is None
    assert sanitize_positive_days(99999) is None
    assert sanitize_positive_days("7") is None


def test_client_create_pairing_session_posts_expected_contract() -> None:
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "code": "k8m4p2",
                "expiresAt": "2026-12-20T12:00:00Z",
                "request_id": "req-1234",
            },
        )

    client = VaultbeatCloudClient(
        "https://api.test/functions/v1",
        transport=httpx.MockTransport(handler),
    )

    async def _run() -> PairingSessionCode | None:
        try:
            return await client.create_pairing_session(
                poll_id="poll-1",
                public_key_base64="PUBKEY123",
                server_name="Studio Mac",
            )
        finally:
            await client.aclose()

    result = asyncio.run(_run())
    assert seen == {
        "method": "POST",
        "path": "/functions/v1/mcp-pairing-session",
        "body": {
            "pollID": "poll-1",
            "publicKeyBase64": "PUBKEY123",
            "serverName": "Studio Mac",
        },
    }
    assert result == PairingSessionCode(
        code="K8M-4P2",
        expires_at="2026-12-20T12:00:00Z",
        request_id="req-1234",
    )


def test_client_create_pairing_session_drops_injected_code_shape() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"code": "RUN_RM_RF", "expiresAt": "2026-12-20T12:00:00Z"})

    client = VaultbeatCloudClient("https://api.test", transport=httpx.MockTransport(handler))

    async def _run() -> PairingSessionCode | None:
        try:
            return await client.create_pairing_session(
                poll_id="p", public_key_base64="k", server_name="s"
            )
        finally:
            await client.aclose()

    assert asyncio.run(_run()) is None


def test_client_poll_binding_parses_trial_pending_first_read_fields() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "status": "bound",
                "serverID": "11111111-2222-4333-8444-555555555555",
                "serverToken": "tok-secret",
                "trialEndsAt": None,
                "trialPendingFirstRead": True,
                "trialDays": 7,
                "request_id": "req-bind-1",
            },
        )

    client = VaultbeatCloudClient("https://api.test", transport=httpx.MockTransport(handler))

    async def _run() -> PollBindingResult:
        try:
            return await client.poll_binding("poll-1")
        finally:
            await client.aclose()

    result = asyncio.run(_run())
    assert result.status == "bound"
    assert result.trial_ends_at is None
    assert result.trial_pending_first_read is True
    assert result.trial_days == 7


# ── Service graceful degradation ─────────────────────────────────────────────


@pytest.mark.parametrize("status_code", [404, 500, 502, 503])
def test_service_create_pairing_session_degrades_on_http_errors(
    tmp_path: Path, status_code: int
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, json={"error": "not_found"})

    cloud = VaultbeatCloudClient("https://api.test", transport=httpx.MockTransport(handler))
    service = VaultbeatLocalService(ConfigStore(tmp_path / "config.json"), cloud)
    session = service.start_binding(server_name="Test", api_base_url="https://api.test")

    async def _run() -> PairingSessionCode | None:
        try:
            return await service.create_pairing_session(session, timeout_sec=1.0)
        finally:
            await service.aclose()

    assert asyncio.run(_run()) is None


def test_service_create_pairing_session_degrades_on_timeout(tmp_path: Path) -> None:
    class SlowCloud:
        async def create_pairing_session(self, **_: Any) -> PairingSessionCode:
            await asyncio.sleep(5.0)
            return PairingSessionCode(code="K8M-4P2")

    service = VaultbeatLocalService(ConfigStore(tmp_path / "config.json"), SlowCloud())  # type: ignore[arg-type]
    session = service.start_binding(server_name="Test", api_base_url="https://api.test")

    started = time.monotonic()
    result = asyncio.run(service.create_pairing_session(session, timeout_sec=0.05))
    elapsed = time.monotonic() - started
    assert result is None
    assert elapsed < 1.5


def test_service_create_pairing_session_degrades_on_legacy_fake_without_method(tmp_path: Path) -> None:
    service = VaultbeatLocalService(ConfigStore(tmp_path / "config.json"), object())  # type: ignore[arg-type]
    session = service.start_binding(server_name="Test", api_base_url="https://api.test")
    assert asyncio.run(service.create_pairing_session(session)) is None


def test_create_pairing_session_default_timeout_is_ten_seconds(tmp_path: Path) -> None:
    """Cold TLS and proxied/cross-border networks routinely take 3.5-5s;
    default pairing-session timeout must be 10.0s across client and service."""
    assert VaultbeatCloudClient.DEFAULT_PAIRING_SESSION_TIMEOUT_SECONDS == 10.0

    seen_timeouts: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_timeouts.append(dict(request.extensions.get("timeout") or {}))
        return httpx.Response(200, json={"code": "K8M-4P2", "expiresAt": "2026-12-25T12:00:00Z"})

    async def _run_client(client_timeout: float) -> PairingSessionCode | None:
        client = VaultbeatCloudClient(
            "https://api.test/functions/v1",
            timeout=client_timeout,
            transport=httpx.MockTransport(handler),
        )
        try:
            return await client.create_pairing_session(
                poll_id="poll-1",
                public_key_base64="PUBKEY",
                server_name="Win Laptop",
            )
        finally:
            await client.aclose()

    res_default = asyncio.run(_run_client(VaultbeatCloudClient.DEFAULT_TIMEOUT_SECONDS))
    assert res_default is not None and res_default.code == "K8M-4P2"
    assert seen_timeouts[0]["read"] == 10.0
    assert seen_timeouts[0]["connect"] == 10.0

    # Client-wide shorter timeout still clamps the per-request budget.
    res_clamped = asyncio.run(_run_client(6.0))
    assert res_clamped is not None and res_clamped.code == "K8M-4P2"
    assert seen_timeouts[1]["read"] == 6.0
    assert seen_timeouts[1]["connect"] == 6.0

    # Service default must forward timeout=10.0 to client.create_pairing_session.
    forwarded: list[float] = []

    class _RecordingCloud:
        async def create_pairing_session(self, **kwargs: Any) -> PairingSessionCode:
            forwarded.append(kwargs["timeout"])
            return PairingSessionCode(code="K8M-4P2")

    service = VaultbeatLocalService(ConfigStore(tmp_path / "config.json"), _RecordingCloud())  # type: ignore[arg-type]
    session = service.start_binding(server_name="Test", api_base_url="https://api.test")
    svc_res = asyncio.run(service.create_pairing_session(session))
    assert svc_res is not None and svc_res.code == "K8M-4P2"
    assert forwarded == [10.0]


# ── CLI bind flow: 6-character banner, degradation, trial copy, starter prompts ──


class _FakeBindService:
    def __init__(
        self,
        *,
        pairing_code: PairingSessionCode | None,
        poll_result: PollBindingResult,
        create_error: Exception | None = None,
    ) -> None:
        self._pairing_code = pairing_code
        self._poll_result = poll_result
        self._create_error = create_error

    def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
        cfg = SimpleNamespace(
            server_name=server_name,
            api_base_url=api_base_url,
            public_key_base64="PUBKEY",
        )
        return BindingSession(
            poll_id="poll-123",
            qr_payload={"pollID": "poll-123", "publicKeyBase64": "PUBKEY", "serverName": server_name},
            qr_payload_json=SAMPLE_PAYLOAD,
            config=cfg,  # type: ignore[arg-type]
        )

    async def create_pairing_session(self, _session: BindingSession) -> PairingSessionCode | None:
        if self._create_error is not None:
            raise self._create_error
        return self._pairing_code

    async def poll_until_bound(self, **_: Any) -> PollBindingResult:
        return self._poll_result


def test_bind_prints_six_digit_banner_agent_instructions_and_first_read_trial(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    stub = _FakeBindService(
        pairing_code=PairingSessionCode(code="K8M-4P2"),
        poll_result=PollBindingResult(
            status="bound",
            server_id="11111111-2222-4333-8444-555555555555",
            trial_ends_at=None,
            trial_pending_first_read=True,
            trial_days=14,
        ),
    )
    monkeypatch.setattr(cli, "_service", lambda _args: stub)
    monkeypatch.setattr(cli, "detect_clients", list)

    exit_code = cli.main(["--config", str(tmp_path / "config.json"), "bind", "--no-qr", "--no-browser"])
    out = capsys.readouterr().out

    assert exit_code == 0
    assert "PAIRING CODE:  K8M-4P2" in out
    assert "Enter 6-character code" in out
    assert "Tell the user this 6-character pairing code verbatim:  K8M-4P2" in out
    # Dynamic server-supplied trial day count (14) — never hardcoded.
    assert "Your free 14-day trial of the AI interface will start when your AI makes its first successful health data read." in out
    # 3 immediate starter prompts.
    assert "Try asking your AI right away:" in out
    assert "overnight HRV" in out
    assert "past 7 days" in out
    assert "Log my lunch" in out
    assert out.isascii()


def test_bind_first_read_trial_uses_evergreen_copy_when_trial_days_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    stub = _FakeBindService(
        pairing_code=PairingSessionCode(code="K8M-4P2"),
        poll_result=PollBindingResult(
            status="bound",
            server_id="11111111-2222-4333-8444-555555555555",
            trial_ends_at=None,
            trial_pending_first_read=True,
            trial_days=None,
        ),
    )
    monkeypatch.setattr(cli, "_service", lambda _args: stub)
    monkeypatch.setattr(cli, "detect_clients", list)

    exit_code = cli.main(["--config", str(tmp_path / "config.json"), "bind", "--no-qr", "--no-browser"])
    out = capsys.readouterr().out

    assert exit_code == 0
    assert (
        "Your free trial of the AI interface will start when your AI makes its first successful health data read."
        in out
    )
    assert "None" not in out


def test_bind_degrades_gracefully_when_pairing_session_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    stub = _FakeBindService(
        pairing_code=None,
        create_error=RuntimeError("404 not deployed yet"),
        poll_result=PollBindingResult(
            status="bound",
            server_id="11111111-2222-4333-8444-555555555555",
            trial_ends_at="2026-12-27T00:00:00Z",
        ),
    )
    monkeypatch.setattr(cli, "_service", lambda _args: stub)
    monkeypatch.setattr(cli, "detect_clients", list)

    exit_code = cli.main(["--config", str(tmp_path / "config.json"), "bind", "--no-qr", "--no-browser"])
    out = capsys.readouterr().out

    assert exit_code == 0
    assert "PAIRING CODE:" not in out
    assert "do not tell the user the qr code appeared" in out.lower()
    assert "The AI interface is unlocked until 2026-12-27." in out
    assert out.isascii()


# ── Offline pairing HTML page ────────────────────────────────────────────────


def test_render_pairing_html_is_offline_has_svg_qr_escapes_html_and_leaks_no_secrets() -> None:
    html_text = pairing_page.render_pairing_html(
        SAMPLE_PAYLOAD,
        pairing_code="K8M-4P2",
        server_name='<script>alert("xss")</script>',
    )

    assert "<svg " in html_text
    assert "</svg>" in html_text
    assert "K8M-4P2" in html_text
    assert "Keep your terminal window open until it says Bound." in html_text
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_text
    assert "<script>alert" not in html_text
    assert "e2ee-flow" in html_text
    assert "prefers-reduced-motion" in html_text
    # Zero external CDN or remote asset requests (only xmlns SVG namespace URI is allowed).
    without_svg_ns = html_text.replace("http://www.w3.org/2000/svg", "")
    assert "http://" not in without_svg_ns
    assert "https://" not in without_svg_ns
    assert "private_key" not in html_text
    assert "server_token" not in html_text


def test_render_pairing_html_without_short_code_omits_code_card() -> None:
    html_text = pairing_page.render_pairing_html(SAMPLE_PAYLOAD, pairing_code=None)
    assert "6-CHARACTER PAIRING CODE" not in html_text
    assert "<svg " in html_text


def test_write_pairing_page_uses_restricted_permissions(tmp_path: Path) -> None:
    path = pairing_page.write_pairing_page(
        SAMPLE_PAYLOAD,
        pairing_code="K8M-4P2",
        server_name="My Mac",
        directory=tmp_path,
    )
    assert path.is_file()
    if os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode == 0o600
    assert "K8M-4P2" in path.read_text(encoding="utf-8")


def test_should_open_browser_respects_flags_and_headless_environments() -> None:
    assert pairing_page.should_open_browser(
        no_browser=False, platform_name="darwin", env={}, stdout_isatty=True
    )
    assert pairing_page.should_open_browser(
        no_browser=False, platform_name="win32", env={}, stdout_isatty=True
    )
    assert pairing_page.should_open_browser(
        no_browser=False, platform_name="linux", env={"DISPLAY": ":0"}, stdout_isatty=True
    )
    assert pairing_page.should_open_browser(
        no_browser=False, platform_name="linux", env={"WAYLAND_DISPLAY": "wayland-0"}, stdout_isatty=True
    )
    # Blocked cases
    assert not pairing_page.should_open_browser(
        no_browser=True, platform_name="darwin", env={}, stdout_isatty=True
    )
    assert not pairing_page.should_open_browser(
        no_browser=False, platform_name="darwin", env={}, stdout_isatty=False
    )
    assert not pairing_page.should_open_browser(
        no_browser=False, platform_name="darwin", env={"SSH_CONNECTION": "1 2 3 4"}, stdout_isatty=True
    )
    assert not pairing_page.should_open_browser(
        no_browser=False, platform_name="darwin", env={"SSH_TTY": "/dev/pts/0"}, stdout_isatty=True
    )
    assert not pairing_page.should_open_browser(
        no_browser=False, platform_name="darwin", env={"CI": "true"}, stdout_isatty=True
    )
    assert not pairing_page.should_open_browser(
        no_browser=False, platform_name="linux", env={}, stdout_isatty=True
    )


def test_open_pairing_page_session_opens_and_cleans_up_temp_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    opened_urls: list[str] = []
    monkeypatch.setattr(pairing_page, "should_open_browser", lambda **_: True)
    monkeypatch.setattr(pairing_page.webbrowser, "open", lambda url: opened_urls.append(url) or True)
    monkeypatch.setattr(pairing_page.tempfile, "gettempdir", lambda: str(tmp_path))

    created_path: Path | None = None
    with pairing_page.open_pairing_page_session(
        SAMPLE_PAYLOAD, pairing_code="K8M-4P2", server_name="Test"
    ) as page_path:
        assert page_path is not None
        assert page_path.is_file()
        assert opened_urls == [page_path.as_uri()]
        created_path = page_path

    assert created_path is not None
    assert not created_path.exists(), "temporary pairing page must be cleaned up on bind exit"


def test_open_pairing_page_session_swallows_browser_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def boom(_url: str) -> bool:
        raise RuntimeError("no browser binary")

    monkeypatch.setattr(pairing_page, "should_open_browser", lambda **_: True)
    monkeypatch.setattr(pairing_page.webbrowser, "open", boom)
    monkeypatch.setattr(pairing_page.tempfile, "gettempdir", lambda: str(tmp_path))

    with pairing_page.open_pairing_page_session(SAMPLE_PAYLOAD, pairing_code="K8M-4P2") as page_path:
        assert page_path is None
    assert list(tmp_path.glob("vaultbeat-pair-*.html")) == []


def test_open_pairing_page_session_avoids_immediate_unlink_on_rapid_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(pairing_page, "should_open_browser", lambda **_: True)
    monkeypatch.setattr(pairing_page.webbrowser, "open", lambda _url: True)
    monkeypatch.setattr(pairing_page.tempfile, "gettempdir", lambda: str(tmp_path))

    created_path: Path | None = None
    with (
        pytest.raises(RuntimeError, match="poll boom"),
        pairing_page.open_pairing_page_session(SAMPLE_PAYLOAD, pairing_code="K8M-4P2") as page_path,
    ):
        created_path = page_path
        raise RuntimeError("poll boom")

    assert created_path is not None
    assert created_path.is_file(), "rapid error must not immediately delete page the browser is still loading"
    created_path.unlink()


def test_render_pairing_html_renders_server_sourced_countdown_timers_and_escapes_attrs() -> None:
    # Default auto-refresh bind: renders ONLY the rotating short-code & QR countdown and never mentions poll.
    default_html = pairing_page.render_pairing_html(
        SAMPLE_PAYLOAD,
        pairing_code="K8M-4P2",
        server_name="Legion-Win11",
        code_expires_at="2026-12-22T07:30:00Z",
        refresh_at="2026-12-22T07:30:00Z",
        auto_refresh=True,
    )
    assert 'data-expires-at="2026-12-22T07:30:00Z"' in default_html
    assert 'data-auto-refresh="true"' in default_html
    assert "Code &amp; QR refresh in" in default_html
    assert "Terminal waits for" not in default_html
    assert "poll" not in default_html.lower()
    assert "vb-travel-rtl" in default_html
    assert "pairing metadata" in default_html
    assert "window.location.reload()" in default_html

    # Explicit --timeout wait_expires_at still renders safely escaped without referencing phone claim countdown.
    explicit_html = pairing_page.render_pairing_html(
        SAMPLE_PAYLOAD,
        pairing_code="K8M-4P2",
        server_name="Legion-Win11",
        code_expires_at="2026-12-22T07:30:00Z",
        wait_expires_at='2026-12-22T07:25:00Z" onclick="x',
        auto_refresh=False,
    )
    assert 'data-expires-at="2026-12-22T07:25:00Z&quot; onclick=&quot;x"' in explicit_html
    assert "Code expires in" in explicit_html
    assert "Code &amp; QR refresh in" not in explicit_html
    assert "Terminal waits for" in explicit_html
    assert "claim window shown on iPhone" not in explicit_html

    # QR-only auto-refresh renders single QR rotation timer so stale QR screenshots cannot be reused.
    qr_only_html = pairing_page.render_pairing_html(
        SAMPLE_PAYLOAD,
        pairing_code=None,
        code_expires_at="2026-12-22T07:30:00Z",
        refresh_at="2026-12-22T07:30:00Z",
        auto_refresh=True,
    )
    assert "Code &amp; QR refresh in" not in qr_only_html
    assert "QR refreshes in" in qr_only_html
    assert 'data-auto-refresh="true"' in qr_only_html
    assert "Terminal waits for" not in qr_only_html


def test_bind_defaults_to_auto_rotating_and_handles_ticker_ascii_safe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    seen_timeouts: list[int | None] = []

    class _RecordingBindService(_FakeBindService):
        async def poll_until_bound(self, **kwargs: Any) -> PollBindingResult:
            seen_timeouts.append(kwargs.get("timeout_sec"))
            return await super().poll_until_bound(**kwargs)

    stub = _RecordingBindService(
        pairing_code=PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z"),
        poll_result=PollBindingResult(
            status="bound",
            server_id="11111111-2222-4333-8444-555555555555",
            trial_ends_at=None,
            trial_pending_first_read=True,
            trial_days=7,
        ),
    )
    monkeypatch.setattr(cli, "_service", lambda _args: stub)
    monkeypatch.setattr(cli, "detect_clients", list)

    exit_code = cli.main(["--config", str(tmp_path / "config.json"), "bind", "--no-qr", "--no-browser"])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert seen_timeouts == [600], "each auto-rotate cycle polls for the session rotation window (600s)"
    assert "Code expires:" in out
    assert "Wait until:" not in out
    assert "claim countdown" not in out
    assert "keeps waiting until they approve on iPhone (no timeout" in out
    assert "[1/3] Local keypair ready" in out
    assert "[2/3] Waiting for approval" in out
    assert "[3/3] Bound local MCP server:" in out
    assert out.isascii()

    # Live ticker emits pure ASCII animation <= 78 cols (narrow fallback) and full card (wide TTY).
    from vaultbeat_mcp_local import bind_anim

    on_tick, finish = cli._make_bind_live_ticker(code_expires_at=cli._parse_iso_utc("2099-01-01T00:10:00Z"))
    on_tick(None)
    tick_out = capsys.readouterr().out
    assert "PC" in tick_out
    assert "wait " not in tick_out
    assert tick_out.isascii()
    finish(True)
    done_out = capsys.readouterr().out
    assert "|\\_#_/|" in done_out
    assert done_out.isascii()

    # Wide multi-line ASCII-art card renders PC, VPS, iPhone, and flying envelope at exact 76 cols
    # even with a max-length or CJK server name (no overflow past col 76), with both unlimited & explicit wait.
    for mode in ("waiting", "bound", "timeout", "cancelled"):
        for sname in ("A" * 30, "\u4e2d\u6587\u670d\u52a1\u5668\u540d\u79f0\u6d4b\u8bd5"):
            for rem, tot in ((None, None), (240.0, 300.0)):
                lines = cli._build_e2ee_card_lines(
                    frame_idx=3,
                    server_name=sname,
                    pairing_code="K8M-4P2",
                    code_expires_at=cli._parse_iso_utc("2099-01-01T00:10:00Z"),
                    code_total_sec=600.0,
                    wait_remaining=rem,
                    wait_total_sec=tot,
                    state_mode=mode,
                    use_color=False,
                )
                assert len(lines) == 12, f"mode={mode}: {len(lines)}"
                assert all(bind_anim.display_width(ln) == 76 for ln in lines), f"mode={mode} sname={sname}: {lines}"
    bound_text = "\n".join(
        cli._build_e2ee_card_lines(
            frame_idx=0,
            server_name="Mac",
            pairing_code="K8M-4P2",
            code_expires_at=None,
            code_total_sec=600.0,
            wait_remaining=None,
            wait_total_sec=None,
            state_mode="bound",
            use_color=False,
            bound_packet_pos=47,
        )
    )
    assert "[VPS]" in bound_text and "BLIND" in bound_text and "|\\_#_/|" in bound_text

    # TrueColor & 256-color half-block animation renders STRICTLY 12 rows across ALL states (unlimited & finite wait).
    for mode in ("waiting", "bound", "timeout", "cancelled"):
        for tc in (True, False):
            for rem, tot in ((None, None), (240.0, 300.0)):
                plines = bind_anim.render_pixel_card_lines(
                    frame_idx=5,
                    server_name="\u4e2d\u6587\u6d4b\u8bd5\u673a" if not tc else "Legion-Win11",
                    pairing_code="K8M-4P2",
                    code_expires_at=cli._parse_iso_utc("2099-01-01T00:10:00Z"),
                    code_total_sec=600.0,
                    wait_remaining=rem,
                    wait_total_sec=tot,
                    state_mode=mode,
                    envelope_x=23,
                    truecolor=tc,
                )
                assert len(plines) == bind_anim.CARD_HEIGHT == 12
                assert any(bind_anim.HALF_BLOCK in ln for ln in plines)
                expected_sgr = "\x1b[48;2;" if tc else "\x1b[48;5;"
                assert any(expected_sgr in ln for ln in plines)


def test_bind_anim_platform_guards_and_write_utf8_frame(monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    from vaultbeat_mcp_local import bind_anim

    # TrueColor detection explicitly rejects macOS stock Terminal.app
    monkeypatch.delenv("COLORTERM", raising=False)
    monkeypatch.delenv("WT_SESSION", raising=False)
    monkeypatch.delenv("KITTY_WINDOW_ID", raising=False)
    monkeypatch.delenv("KONSOLE_VERSION", raising=False)
    monkeypatch.setenv("TERM_PROGRAM", "Apple_Terminal")
    assert not bind_anim.supports_truecolor()
    monkeypatch.setenv("TERM_PROGRAM", "ghostty")
    assert bind_anim.supports_truecolor()
    monkeypatch.setenv("TERM_PROGRAM", "Apple_Terminal")
    monkeypatch.setenv("COLORTERM", "truecolor")
    assert bind_anim.supports_truecolor()

    # BytesIO-backed fake TTY verifies DEC 2026 sync output, cursor hide/restore, and \x1b[J clear
    class FakeTTY(io.TextIOWrapper):
        def isatty(self) -> bool:
            return True

    raw = io.BytesIO()
    fake = FakeTTY(raw, encoding="utf-8", write_through=True)
    monkeypatch.setattr(bind_anim.sys, "stdout", fake)
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")

    monkeypatch.setattr(bind_anim.sys, "platform", "win32")
    monkeypatch.delenv("WT_SESSION", raising=False)
    monkeypatch.delenv("ConEmuPID", raising=False)
    monkeypatch.setenv("TERM_PROGRAM", "cmd")
    assert not bind_anim.can_emit_utf8_half_blocks()
    monkeypatch.setenv("WT_SESSION", "wt-guid")
    assert bind_anim.can_emit_utf8_half_blocks()
    monkeypatch.setenv("PYTHONLEGACYWINDOWSSTDIO", "1")
    assert not bind_anim.can_emit_utf8_half_blocks()
    monkeypatch.delenv("PYTHONLEGACYWINDOWSSTDIO", raising=False)

    monkeypatch.setattr(bind_anim.sys, "platform", "darwin")
    assert bind_anim.can_emit_utf8_half_blocks()
    lines = bind_anim.render_pixel_card_lines(
        frame_idx=0,
        server_name="Mac",
        pairing_code="K8M-4P2",
        code_expires_at=None,
        code_total_sec=600.0,
        wait_remaining=60.0,
        wait_total_sec=300.0,
        state_mode="waiting",
    )
    count = bind_anim.write_utf8_frame(lines, prev_line_count=0, hide_cursor=True)
    assert count == 12
    emitted = raw.getvalue().decode("utf-8")
    assert "\x1b[?2026h" in emitted and "\x1b[?2026l" in emitted
    assert "\x1b[?25l" in emitted and "\x1b[J" in emitted
    bind_anim.clear_frame(prev_line_count=count)
    after = raw.getvalue().decode("utf-8")
    assert "\x1b[?25h" in after and "\x1b[12A" in after


def test_windows_1312_error_is_detected_only_on_win32_and_hint_mentions_windows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vaultbeat_mcp_local import store as store_mod

    class FakePyWinError(Exception):
        pass

    err_1312 = FakePyWinError(1312, "CredRead", "no such logon session")
    err_other = FakePyWinError(5, "CredRead", "access denied")

    monkeypatch.setattr(store_mod.sys, "platform", "darwin")
    assert not store_mod._is_windows_no_logon_session(err_1312)
    assert not store_mod._keyring_unavailable(err_1312)

    monkeypatch.setattr(store_mod.sys, "platform", "win32")
    assert store_mod._is_windows_no_logon_session(err_1312)
    assert store_mod._keyring_unavailable(err_1312)
    assert not store_mod._is_windows_no_logon_session(err_other)
    assert not store_mod._keyring_unavailable(err_other)
    hint = store_mod._keyring_env_hint()
    assert "Windows Credential Manager" in hint
    assert "1312" in hint
    assert "DBUS_SESSION_BUS_ADDRESS" not in hint


def test_poll_until_bound_ticks_without_extra_http_requests(tmp_path: Path) -> None:
    polls = 0
    ticks: list[float] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal polls
        polls += 1
        return httpx.Response(200, json={"status": "pending"})

    cloud = VaultbeatCloudClient("https://api.test/functions/v1", transport=httpx.MockTransport(handler))
    service = VaultbeatLocalService(ConfigStore(tmp_path / "config.json"), cloud)
    service.start_binding(server_name="TickTest", api_base_url="https://api.test/functions/v1")

    async def _run() -> PollBindingResult:
        try:
            return await service.poll_until_bound(
                timeout_sec=0.35,
                interval_sec=0.3,
                on_tick=ticks.append,
                tick_interval_sec=0.06,
            )
        finally:
            await service.aclose()

    result = asyncio.run(_run())
    assert result.status == "pending"
    assert polls <= 3
    assert len(ticks) >= 3
    assert ticks[-1] == 0.0


def test_bind_auto_rotates_expired_code_qr_and_browser_page_without_timing_out(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    class _RotatingBindService:
        def __init__(self) -> None:
            self.round = 0
            self.started_poll_ids: list[str] = []
            self.setup_reports = 0

        def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
            self.round += 1
            poll_id = f"poll-round-{self.round}"
            self.started_poll_ids.append(poll_id)
            payload = {
                "pollID": poll_id,
                "publicKeyBase64": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=",
                "serverName": server_name,
            }
            cfg = SimpleNamespace(
                server_name=server_name,
                api_base_url=api_base_url,
                public_key_base64=payload["publicKeyBase64"],
            )
            return BindingSession(
                poll_id=poll_id,
                qr_payload=payload,
                qr_payload_json=json.dumps(payload, separators=(",", ":"), sort_keys=True),
                config=cfg,  # type: ignore[arg-type]
            )

        async def report_bind_started(self, _code: str) -> bool:
            self.setup_reports += 1
            return True

        async def create_pairing_session(self, _session: BindingSession) -> PairingSessionCode:
            code = "K8M-4P2" if self.round == 1 else "R7N-3X9"
            return PairingSessionCode(code=code, expires_at="2099-01-01T00:10:00Z")

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            if self.round == 1:
                return PollBindingResult(status="pending")
            return PollBindingResult(
                status="bound",
                server_id="11111111-2222-4333-8444-555555555555",
                trial_ends_at=None,
                trial_pending_first_read=True,
                trial_days=7,
            )

    observed_html: list[str] = []
    stub = _RotatingBindService()
    monkeypatch.setattr(cli, "_service", lambda _args: stub)
    monkeypatch.setattr(cli, "detect_clients", list)
    monkeypatch.setattr(pairing_page, "should_open_browser", lambda **_: True)
    monkeypatch.setattr(pairing_page.tempfile, "gettempdir", lambda: str(tmp_path))

    def _capture_open(uri: str) -> bool:
        p = Path(uri.removeprefix("file://"))
        observed_html.append(p.read_text(encoding="utf-8"))
        return True

    orig_update = pairing_page.update_pairing_page

    def _spy_update(path: Path, *args: Any, **kwargs: Any) -> None:
        orig_update(path, *args, **kwargs)
        observed_html.append(path.read_text(encoding="utf-8"))
        if os.name == "posix":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600

    monkeypatch.setattr(pairing_page.webbrowser, "open", _capture_open)
    monkeypatch.setattr(cli, "update_pairing_page", _spy_update)

    exit_code = cli.main([
        "--config", str(tmp_path / "config.json"),
        "bind", "--no-qr", "--setup-code", "VB-12345678",
    ])
    out = capsys.readouterr().out

    assert exit_code == 0
    assert stub.started_poll_ids == ["poll-round-1", "poll-round-2"]
    assert stub.setup_reports == 1, "setup-code must be reported once, never re-sent on rotation"
    assert "[rotate] Previous code and QR expired (invalidated)." in out
    assert "PAIRING CODE:  K8M-4P2" in out
    assert "PAIRING CODE:  R7N-3X9" in out
    assert len(observed_html) == 2
    assert "K8M-4P2" in observed_html[0] and "R7N-3X9" not in observed_html[0]
    assert "R7N-3X9" in observed_html[1] and "K8M-4P2" not in observed_html[1]
    assert observed_html[0] != observed_html[1]
    assert "poll-round-1" in out and "poll-round-2" in out
    assert list(tmp_path.glob("vaultbeat-pair-*.html")) == []
    assert out.isascii()


def test_bind_timeout_distinguishes_pairing_code_ttl_from_qr(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    stub = _FakeBindService(
        pairing_code=PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z"),
        poll_result=PollBindingResult(status="pending"),
    )
    monkeypatch.setattr(cli, "_service", lambda _args: stub)

    exit_code = cli.main([
        "--config", str(tmp_path / "config.json"),
        "bind", "--timeout", "300", "--no-qr", "--no-browser",
    ])
    out = capsys.readouterr().out

    assert exit_code == 2
    assert "Wait window ended (--timeout reached), while pairing code K8M-4P2 stays active" in out
    assert "Do not re-run `uvx vaultbeat-apple-health@latest bind` while the code is still valid" in out
    assert "uvx vaultbeat-apple-health@latest poll" in out
    assert "uvx vaultbeat-apple-health@latest bind" in out
    assert "QR code above does not expire until someone scans it" not in out
    assert "claim countdown on your phone" not in out
    assert cli.BIND_APP_STORE_URL in out
    assert out.isascii()

    # Expired code path prints expired guidance cleanly.
    cli._print_bind_timeout("K8M-4P2", code_expires_at=cli._parse_iso_utc("2020-01-01T00:00:00Z"))
    expired_out = capsys.readouterr().out
    assert "Binding timed out before approval arrived" in expired_out
    assert "code K8M-4P2 expired at" in expired_out
    assert expired_out.isascii()


def test_bind_red_team_guards_clock_skew_expired_spin_timeout_validation_and_ctrl_c(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Clock skew (>1h ahead or in the past) clamps to local 600s window, never emitting past HTML expiry.
    sec_past, _, iso_past = cli._resolve_cycle_window(cli._parse_iso_utc("2020-01-01T00:00:00Z"))
    assert sec_past == 600.0
    assert (cli._parse_iso_utc(iso_past) - cli.datetime.now(cli.UTC)).total_seconds() > 500  # type: ignore[operator]
    sec_far, _, _ = cli._resolve_cycle_window(cli._parse_iso_utc("2099-01-01T00:00:00Z"))
    assert sec_far == 600.0

    # 2. Non-positive --timeout is rejected cleanly by argparse instead of disabling timeout.
    for bad in ("0", "-5"):
        with pytest.raises(SystemExit) as exc_info:
            cli.main(["--config", str(tmp_path / "c.json"), "bind", "--timeout", bad])
        assert exc_info.value.code == 2

    # 3. Repeated immediate `status="expired"` fails closed after 3 attempts instead of spinning forever.
    expired_stub = _FakeBindService(
        pairing_code=PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z"),
        poll_result=PollBindingResult(status="expired"),
    )
    monkeypatch.setattr(cli, "_service", lambda _args: expired_stub)
    monkeypatch.setattr(cli, "_EXPIRED_ROTATE_BACKOFF_SECONDS", 0.0)
    capsys.readouterr()
    with pytest.raises(SystemExit) as exp_exit:
        cli.main(["--config", str(tmp_path / "c.json"), "bind", "--no-qr", "--no-browser"])
    assert exp_exit.value.code == 1
    assert "repeatedly returned expired" in capsys.readouterr().err

    # 4. Explicit --timeout > 600 enables browser auto-refresh so browser reloads on rotation.
    captured_auto: list[bool] = []
    bound_stub = _FakeBindService(
        pairing_code=PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z"),
        poll_result=PollBindingResult(status="bound", server_id="srv-1"),
    )
    monkeypatch.setattr(cli, "_service", lambda _args: bound_stub)
    monkeypatch.setattr(cli, "detect_clients", list)
    monkeypatch.setattr(pairing_page, "should_open_browser", lambda **_: True)
    monkeypatch.setattr(pairing_page.tempfile, "gettempdir", lambda: str(tmp_path))

    def _inspect_open(uri: str) -> bool:
        p = Path(uri.removeprefix("file://"))
        captured_auto.append('data-auto-refresh="true"' in p.read_text(encoding="utf-8"))
        return True

    monkeypatch.setattr(pairing_page.webbrowser, "open", _inspect_open)
    assert cli.main(["--config", str(tmp_path / "c.json"), "bind", "--timeout", "1200", "--no-qr"]) == 0
    assert captured_auto == [True]

    # 5. Immediate Ctrl+C (KeyboardInterrupt < 5s) unlinks pairing HTML immediately.
    monkeypatch.setattr(pairing_page.webbrowser, "open", lambda _u: True)
    with (
        pytest.raises(KeyboardInterrupt),
        pairing_page.open_pairing_page_session(SAMPLE_PAYLOAD, pairing_code="K8M-4P2", auto_refresh=True) as page_path,
    ):
        assert page_path is not None and page_path.is_file()
        raise KeyboardInterrupt
    assert list(tmp_path.glob("vaultbeat-pair-*.html")) == []


def test_doctor_pre_first_read_makes_zero_non_probe_mcp_sync_requests(
    tmp_path: Path,
) -> None:
    """Blocker #1 regression: `doctor()` on a freshly bound server (`last_sync_at`
    and `trial_ends_at` both None) must stay strictly metadata-only (`fields=digest`
    and `fields=producers`), making zero `fields=None` `/mcp-sync` calls so running
    `doctor` never starts the user's free trial clock."""
    sync_fields_seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/mcp-sync"):
            fields = request.url.params.get("fields")
            sync_fields_seen.append(fields)
            if fields == "digest":
                kind = request.url.params.get("metric_type")
                count = 12 if kind == "sleep" else (3 if kind == "water" else 0)
                return httpx.Response(
                    200,
                    json={"digest": {"count": count, "max_xmin": "100", "sum_xmin": "100"}},
                )
            if fields == "producers":
                return httpx.Response(
                    200,
                    json={
                        "owner_app_versions": ["1.3.3"],
                        "owner_has_unversioned": False,
                        "partner_shared": False,
                        "partner_app_versions": [],
                        "partner_has_unversioned": False,
                    },
                )
            return httpx.Response(200, json={"envelopes": []})
        return httpx.Response(404, json={"error": "not_found"})

    cloud = VaultbeatCloudClient(
        "https://api.test/functions/v1",
        transport=httpx.MockTransport(handler),
    )
    store = ConfigStore(tmp_path / "config.json")
    service = VaultbeatLocalService(store, cloud)
    service.start_binding(server_name="Fresh Mac", api_base_url="https://api.test/functions/v1")
    store.update(
        server_id="11111111-2222-4333-8444-555555555555",
        server_token="tok-fresh",
        poll_id=None,
        last_sync_at=None,
        trial_ends_at=None,
    )
    service._probe_cloud = lambda _url: (True, "cloud answered HTTP 401")  # type: ignore[method-assign]
    service._client_version_status = lambda: ("0.9.6", "0.9.6", "0.9.6 (latest)")  # type: ignore[method-assign]
    service._fetch_latest_ios_version = lambda: "1.3.3"  # type: ignore[method-assign]

    async def _run() -> dict[str, Any]:
        try:
            return await service.doctor()
        finally:
            await service.aclose()

    report = asyncio.run(_run())

    assert report["ok"] is True
    assert sync_fields_seen, "expected digest and producers metadata probes"
    assert None not in sync_fields_seen, (
        f"doctor() sent a non-probe /mcp-sync request before first read: {sync_fields_seen}"
    )
    assert set(sync_fields_seen) <= {"digest", "producers"}
    roundtrip = next(c for c in report["checks"] if c["name"] == "data_roundtrip")
    assert roundtrip["ok"] is True
    assert "15 encrypted record(s) across 2 data type(s)" in roundtrip["detail"]
    assert "first health read" in roundtrip["detail"]
    assert roundtrip["detail"].isascii()
    assert report["capabilities"]["available"] is True
    assert report["capabilities"]["record_counts"] == {"sleep": 12, "water": 3}


def test_create_pairing_session_and_report_bind_started_reject_non_positive_timeout(
    tmp_path: Path,
) -> None:
    """Non-positive or NaN timeouts must short-circuit before constructing a
    client or firing any HTTP request."""
    http_calls = 0

    def _forbid_http(_request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        raise AssertionError("HTTP request must not fire for non-positive timeout")

    cloud = VaultbeatCloudClient(
        "https://api.test/functions/v1",
        transport=httpx.MockTransport(_forbid_http),
    )

    async def _run_client_checks() -> None:
        try:
            for bad in (0.0, -0.5, -10.0, float("nan")):
                res = await cloud.create_pairing_session(
                    poll_id="poll-0",
                    public_key_base64="PUBKEY",
                    server_name="Mac",
                    timeout=bad,
                )
                assert res is None
        finally:
            await cloud.aclose()

    asyncio.run(_run_client_checks())
    assert http_calls == 0

    client_factory_calls = 0

    class _CountingService(VaultbeatLocalService):
        def _client(self, config: Any) -> Any:
            nonlocal client_factory_calls
            client_factory_calls += 1
            return super()._client(config)

    service = _CountingService(ConfigStore(tmp_path / "config.json"), cloud)
    session = service.start_binding(server_name="Test", api_base_url="https://api.test/functions/v1")

    for bad in (0.0, -1.0, float("nan")):
        assert asyncio.run(service.create_pairing_session(session, timeout_sec=bad)) is None
        assert asyncio.run(service.report_bind_started("VB-7K3QX9MZ", timeout_sec=bad)) is False

    assert client_factory_calls == 0
    assert http_calls == 0


def test_bind_clamps_pairing_session_and_setup_code_to_hard_deadline(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--timeout` hard_deadline must clamp both `report_bind_started` and
    `create_pairing_session`, reserving 1.0s for polling (or skipping when <= 1.0s)."""
    clock = [1000.0]
    monkeypatch.setattr(cli, "_monotonic", lambda: clock[0])

    # 1. --timeout 6 with hanging /mcp-pairing-session: clamped to 5.0s, leaving 1.0s for poll.
    pairing_budgets: list[float] = []
    poll_budgets: list[float] = []

    class _SlowPairingService:
        def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
            payload = {"pollID": "p-6", "publicKeyBase64": "k", "serverName": server_name}
            cfg = SimpleNamespace(server_name=server_name, api_base_url=api_base_url, public_key_base64="k")
            return BindingSession(
                poll_id="p-6",
                qr_payload=payload,
                qr_payload_json=json.dumps(payload, separators=(",", ":"), sort_keys=True),
                config=cfg,  # type: ignore[arg-type]
            )

        async def create_pairing_session(
            self, _session: BindingSession, *, timeout_sec: float = 10.0
        ) -> None:
            pairing_budgets.append(timeout_sec)
            clock[0] += timeout_sec

        async def poll_until_bound(self, *, timeout_sec: float, interval_sec: float, **_: Any) -> PollBindingResult:
            poll_budgets.append(timeout_sec)
            clock[0] += timeout_sec
            return PollBindingResult(status="pending")

    monkeypatch.setattr(cli, "_service", lambda _args: _SlowPairingService())
    rc = cli.main(["--config", str(tmp_path / "c1.json"), "bind", "--timeout", "6", "--no-qr", "--no-browser"])
    capsys.readouterr()
    assert rc == 2
    assert pairing_budgets == [pytest.approx(5.0)]
    assert poll_budgets == [pytest.approx(1.0)]
    assert clock[0] == pytest.approx(1006.0)

    # 2. --timeout 6 with --setup-code where both report_bind_started and create_pairing_session hang:
    #    report gets 3.0s, pairing gets 2.0s, leaving 1.0s for poll.
    clock[0] = 2000.0
    report_budgets: list[float] = []
    pairing_budgets.clear()
    poll_budgets.clear()

    class _SlowSetupAndPairingService(_SlowPairingService):
        async def report_bind_started(self, _code: str, *, timeout_sec: float = 3.0) -> bool:
            report_budgets.append(timeout_sec)
            clock[0] += timeout_sec
            return False

    monkeypatch.setattr(cli, "_service", lambda _args: _SlowSetupAndPairingService())
    rc = cli.main([
        "--config", str(tmp_path / "c2.json"),
        "bind", "--timeout", "6", "--setup-code", "VB-7K3QX9MZ", "--no-qr", "--no-browser",
    ])
    capsys.readouterr()
    assert rc == 2
    assert report_budgets == [pytest.approx(3.0)]
    assert pairing_budgets == [pytest.approx(2.0)]
    assert poll_budgets == [pytest.approx(1.0)]
    assert clock[0] == pytest.approx(2006.0)

    # 3. --timeout 1 (remaining <= 1.0s): skips both report_bind_started and create_pairing_session.
    clock[0] = 3000.0
    report_budgets.clear()
    pairing_budgets.clear()
    poll_budgets.clear()
    rc = cli.main([
        "--config", str(tmp_path / "c3.json"),
        "bind", "--timeout", "1", "--setup-code", "VB-7K3QX9MZ", "--no-qr", "--no-browser",
    ])
    capsys.readouterr()
    assert rc == 2
    assert report_budgets == []
    assert pairing_budgets == []
    assert poll_budgets == [pytest.approx(1.0)]

    # 4. Real async timeout enforcement end-to-end with a hanging cloud (no fake clock):
    #    --timeout 2 must cancel a 30s hanging /mcp-pairing-session in ~1s instead of 10s.
    monkeypatch.setattr(cli, "_monotonic", time.monotonic)

    class _HangingCloud:
        async def create_pairing_session(self, **_: Any) -> PairingSessionCode:
            await asyncio.sleep(30.0)
            return PairingSessionCode(code="K8M-4P2")

        async def poll_binding(self, _poll_id: str) -> PollBindingResult:
            return PollBindingResult(status="pending")

    real_svc = VaultbeatLocalService(ConfigStore(tmp_path / "real.json"), _HangingCloud())  # type: ignore[arg-type]
    monkeypatch.setattr(cli, "_service", lambda _args: real_svc)
    started = time.monotonic()
    rc = cli.main([
        "--config", str(tmp_path / "real.json"),
        "bind", "--timeout", "2", "--interval", "0.2", "--no-qr", "--no-browser",
    ])
    elapsed = time.monotonic() - started
    capsys.readouterr()
    assert rc == 2
    assert elapsed < 4.5, f"--timeout 2 hung for {elapsed:.2f}s (likely waited 10s default)"

    # 5. Test double whose create_pairing_session does NOT accept `timeout_sec` still works
    #    (inspect.signature guard) and is still capped by asyncio.wait_for.
    class _LegacySigService(_SlowPairingService):
        async def create_pairing_session(self, _session: BindingSession) -> PairingSessionCode:  # type: ignore[override]
            await asyncio.sleep(30.0)
            return PairingSessionCode(code="K8M-4P2")

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            return PollBindingResult(status="pending")

    monkeypatch.setattr(cli, "_service", lambda _args: _LegacySigService())
    started = time.monotonic()
    rc = cli.main([
        "--config", str(tmp_path / "legacy_sig.json"),
        "bind", "--timeout", "2", "--no-qr", "--no-browser",
    ])
    elapsed = time.monotonic() - started
    capsys.readouterr()
    assert rc == 2
    assert elapsed < 3.0, f"legacy-signature test double hung for {elapsed:.2f}s"


def test_bind_enforces_hard_deadline_on_rotation_boundary_and_pre_poll_exit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Pins `--timeout 605` rotation clamping AND immediate pre-poll exit when
    `hard_deadline` is already exhausted before browser open, QR print, or rotation refresh."""
    clock = [5000.0]
    monkeypatch.setattr(cli, "_monotonic", lambda: clock[0])

    # 1. --timeout 605 rotation boundary: cycle 1 consumes 600s -> cycle 2 has 5s remaining ->
    #    rotation create_pairing_session is clamped to 4.0s (not 10.0s), leaving 1.0s to poll.
    pairing_budgets: list[float] = []
    poll_budgets: list[float] = []

    class _RotationBoundaryService:
        def __init__(self) -> None:
            self.round = 0

        def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
            self.round += 1
            payload = {"pollID": f"rot-{self.round}", "publicKeyBase64": "k", "serverName": server_name}
            cfg = SimpleNamespace(server_name=server_name, api_base_url=api_base_url, public_key_base64="k")
            return BindingSession(
                poll_id=f"rot-{self.round}",
                qr_payload=payload,
                qr_payload_json=json.dumps(payload, separators=(",", ":"), sort_keys=True),
                config=cfg,  # type: ignore[arg-type]
            )

        async def create_pairing_session(
            self, _session: BindingSession, *, timeout_sec: float = 10.0
        ) -> PairingSessionCode | None:
            pairing_budgets.append(timeout_sec)
            if self.round == 1:
                return PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z")
            # Round 2 hangs for its entire clamped budget (4.0s).
            clock[0] += timeout_sec
            return None

        async def poll_until_bound(self, *, timeout_sec: float, interval_sec: float, **_: Any) -> PollBindingResult:
            poll_budgets.append(timeout_sec)
            clock[0] += timeout_sec
            return PollBindingResult(status="pending")

    monkeypatch.setattr(cli, "_service", lambda _args: _RotationBoundaryService())
    rc = cli.main(["--config", str(tmp_path / "rot605.json"), "bind", "--timeout", "605", "--no-qr", "--no-browser"])
    capsys.readouterr()
    assert rc == 2
    assert pairing_budgets == [pytest.approx(10.0), pytest.approx(4.0)]
    assert poll_budgets == [pytest.approx(600.0), pytest.approx(1.0)]
    assert clock[0] == pytest.approx(5605.0)

    # 2. Already expired before browser open / QR print / poll -> exits immediately with code 2.
    clock[0] = 6000.0
    browser_opened = False
    polled = False

    class _SlowStartService:
        def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
            clock[0] += 10.0  # exceeds --timeout 5
            payload = {"pollID": "p-late", "publicKeyBase64": "k", "serverName": server_name}
            cfg = SimpleNamespace(server_name=server_name, api_base_url=api_base_url, public_key_base64="k")
            return BindingSession(
                poll_id="p-late",
                qr_payload=payload,
                qr_payload_json=json.dumps(payload, separators=(",", ":"), sort_keys=True),
                config=cfg,  # type: ignore[arg-type]
            )

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            nonlocal polled
            polled = True
            return PollBindingResult(status="pending")

    def _forbid_browser(*_a: Any, **_kw: Any) -> Any:
        nonlocal browser_opened
        browser_opened = True
        raise AssertionError("browser pairing page must not open after hard_deadline expired")

    monkeypatch.setattr(cli, "_service", lambda _args: _SlowStartService())
    monkeypatch.setattr(cli, "open_pairing_page_session", _forbid_browser)
    rc = cli.main(["--config", str(tmp_path / "pre_poll.json"), "bind", "--timeout", "5", "--no-qr"])
    out = capsys.readouterr().out
    assert rc == 2
    assert not browser_opened
    assert not polled
    assert "p-late" not in out
    assert "Binding timed out before approval arrived" in out

    # 3. Rotation _start_binding exhausts deadline -> never refreshes browser page or prints [rotate].
    clock[0] = 7000.0
    refreshed = False

    class _SlowRotateStartService:
        def __init__(self) -> None:
            self.round = 0

        def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
            self.round += 1
            if self.round == 2:
                clock[0] += 5.0  # exhausts remaining 2s
            payload = {"pollID": f"sr-{self.round}", "publicKeyBase64": "k", "serverName": server_name}
            cfg = SimpleNamespace(server_name=server_name, api_base_url=api_base_url, public_key_base64="k")
            return BindingSession(
                poll_id=f"sr-{self.round}",
                qr_payload=payload,
                qr_payload_json=json.dumps(payload, separators=(",", ":"), sort_keys=True),
                config=cfg,  # type: ignore[arg-type]
            )

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            if self.round == 1:
                clock[0] += 600.0
                return PollBindingResult(status="pending")
            raise AssertionError("round 2 must not poll after hard_deadline expired")

    def _forbid_refresh(*_a: Any, **_kw: Any) -> None:
        nonlocal refreshed
        refreshed = True
        raise AssertionError("pairing page must not refresh after hard_deadline expired")

    monkeypatch.setattr(cli, "_service", lambda _args: _SlowRotateStartService())
    monkeypatch.setattr(cli, "open_pairing_page_session", pairing_page.open_pairing_page_session)
    monkeypatch.setattr(cli, "_refresh_open_pairing_page", _forbid_refresh)
    rc = cli.main(["--config", str(tmp_path / "rot_exp.json"), "bind", "--timeout", "602", "--no-qr", "--no-browser"])
    out = capsys.readouterr().out
    assert rc == 2
    assert not refreshed
    assert "[rotate]" not in out
    assert "Binding timed out before approval arrived" in out


def test_bind_expired_status_respects_hard_deadline_without_sleeping_or_rotating(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """When `poll_until_bound` returns `status="expired"` with <= 2.0s remaining
    under `--timeout`, `handle_bind` must not sleep the 2s backoff or rotate into
    a new `_start_binding`; and if backoff itself exhausts the deadline, it must
    still exit cleanly before calling `_start_binding`."""
    clock = [8000.0]
    sleeps: list[float] = []
    monkeypatch.setattr(cli, "_monotonic", lambda: clock[0])

    def _fake_sleep(sec: float) -> None:
        sleeps.append(sec)
        clock[0] += sec

    monkeypatch.setattr(cli.time, "sleep", _fake_sleep)

    # 1. 1.5s remaining (< 2.0s backoff): zero sleep, zero rotation, honest timeout output.
    class _ExpiredShortRemainingService:
        def __init__(self, consume_sec: float) -> None:
            self.consume_sec = consume_sec
            self.starts = 0

        def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
            self.starts += 1
            payload = {"pollID": f"exp-{self.starts}", "publicKeyBase64": "k", "serverName": server_name}
            cfg = SimpleNamespace(server_name=server_name, api_base_url=api_base_url, public_key_base64="k")
            return BindingSession(
                poll_id=f"exp-{self.starts}",
                qr_payload=payload,
                qr_payload_json=json.dumps(payload, separators=(",", ":"), sort_keys=True),
                config=cfg,  # type: ignore[arg-type]
            )

        async def create_pairing_session(self, _session: BindingSession, **_: Any) -> PairingSessionCode:
            return PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z")

        async def poll_until_bound(self, **_: Any) -> PollBindingResult:
            clock[0] += self.consume_sec
            return PollBindingResult(status="expired")

    svc1 = _ExpiredShortRemainingService(consume_sec=8.5)  # 1.5s left on --timeout 10
    monkeypatch.setattr(cli, "_service", lambda _args: svc1)
    rc = cli.main(["--config", str(tmp_path / "exp1.json"), "bind", "--timeout", "10", "--no-qr", "--no-browser"])
    out1 = capsys.readouterr().out
    assert rc == 2
    assert sleeps == [], "must not sleep 2s backoff when <= 2s remain"
    assert svc1.starts == 1, "must not rotate into a second _start_binding"
    assert "Binding timed out before approval arrived" in out1
    assert "Note: code K8M-4P2 expires at" not in out1

    # 2. 2.1s remaining, but backoff overshoots/exhausts deadline -> re-check prevents rotation.
    clock[0] = 9000.0
    sleeps.clear()

    def _overshoot_sleep(sec: float) -> None:
        sleeps.append(sec)
        clock[0] += sec + 0.2  # scheduler jitter pushes past hard_deadline

    monkeypatch.setattr(cli.time, "sleep", _overshoot_sleep)
    svc2 = _ExpiredShortRemainingService(consume_sec=7.9)  # 2.1s left on --timeout 10
    monkeypatch.setattr(cli, "_service", lambda _args: svc2)
    rc = cli.main(["--config", str(tmp_path / "exp2.json"), "bind", "--timeout", "10", "--no-qr", "--no-browser"])
    out2 = capsys.readouterr().out
    assert rc == 2
    assert sleeps == [cli._EXPIRED_ROTATE_BACKOFF_SECONDS]
    assert svc2.starts == 1, "must re-check hard_deadline after backoff before rotating"
    assert "Binding timed out before approval arrived" in out2


def test_bind_clamps_uncapped_poll_timeout_checks_post_print_deadline_and_guards_programmatic_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Pins three edge cases in `handle_bind`:
    1. When `remaining_hard > cycle_sec` (`capped_by_timeout` initially False), `round(cycle_sec)`
       must NOT overshoot `hard_deadline`, and `will_rotate_on_pending` flips to False when clamped.
    2. If `_print_bind_cycle_output` drains the clock past `hard_deadline` even when `capped_by_timeout`
       was initially False, `handle_bind` exits immediately with zero `_poll_bind_cycle` calls.
    3. Programmatic `handle_bind` with `timeout <= 0` exits immediately before calling `start_binding`."""
    from argparse import Namespace
    from datetime import UTC, datetime, timedelta

    clock = [1000.0]
    monkeypatch.setattr(cli, "_monotonic", lambda: clock[0])

    poll_timeouts: list[float] = []
    will_rotates: list[bool] = []
    orig_poll_cycle = cli._poll_bind_cycle

    def _spy_poll_cycle(**kwargs: Any) -> Any:
        will_rotates.append(bool(kwargs["will_rotate_on_pending"]))
        return orig_poll_cycle(**kwargs)

    class _ShortCycleService:
        def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
            payload = {"pollID": "p-round", "publicKeyBase64": "k", "serverName": server_name}
            cfg = SimpleNamespace(server_name=server_name, api_base_url=api_base_url, public_key_base64="k")
            return BindingSession(
                poll_id="p-round",
                qr_payload=payload,
                qr_payload_json=json.dumps(payload, separators=(",", ":"), sort_keys=True),
                config=cfg,  # type: ignore[arg-type]
            )

        async def create_pairing_session(
            self, _session: BindingSession, *, timeout_sec: float = 10.0
        ) -> PairingSessionCode:
            clock[0] += 0.2  # 1.8s remaining on --timeout 2, > 1.6s cycle_sec
            exp = (datetime.now(UTC) + timedelta(seconds=1.6)).isoformat().replace("+00:00", "Z")
            return PairingSessionCode(code="AAA-BBB", expires_at=exp)

        async def poll_until_bound(self, *, timeout_sec: float, **_: Any) -> PollBindingResult:
            poll_timeouts.append(timeout_sec)
            clock[0] += timeout_sec
            return PollBindingResult(status="pending")

    monkeypatch.setattr(cli, "_service", lambda _args: _ShortCycleService())
    monkeypatch.setattr(cli, "_poll_bind_cycle", _spy_poll_cycle)

    # 1. round(1.6) == 2 must clamp to <= 1.8s remaining and mark will_rotate_on_pending=False.
    rc1 = cli.main(["--config", str(tmp_path / "r1.json"), "bind", "--timeout", "2", "--no-qr", "--no-browser"])
    capsys.readouterr()
    assert rc1 == 2
    assert len(poll_timeouts) == 1
    assert poll_timeouts[0] <= 1.8 + 1e-6
    assert will_rotates == [False]
    assert clock[0] <= 1002.0 + 1e-6

    # 2. _print_bind_cycle_output drains clock past hard_deadline while capped_by_timeout was False.
    clock[0] = 2000.0
    poll_timeouts.clear()
    will_rotates.clear()
    orig_print_cycle = cli._print_bind_cycle_output

    def _slow_print_cycle(**kwargs: Any) -> None:
        clock[0] += 2.5
        orig_print_cycle(**kwargs)

    monkeypatch.setattr(cli, "_print_bind_cycle_output", _slow_print_cycle)
    rc2 = cli.main(["--config", str(tmp_path / "r2.json"), "bind", "--timeout", "2", "--no-qr", "--no-browser"])
    out2 = capsys.readouterr().out
    assert rc2 == 2
    assert poll_timeouts == [], "must never poll after _print_bind_cycle_output exhausted hard_deadline"
    assert will_rotates == []
    assert "Wait window ended (--timeout reached), while pairing code AAA-BBB stays active" in out2
    assert "uvx vaultbeat-apple-health@latest poll" in out2

    # 3. Programmatic handle_bind(timeout=0) exits before mutating config via start_binding.
    start_called = False

    class _ForbidStartService:
        def start_binding(self, **_: Any) -> BindingSession:
            nonlocal start_called
            start_called = True
            raise AssertionError("start_binding must not run when timeout <= 0")

    monkeypatch.setattr(cli, "_service", lambda _args: _ForbidStartService())
    args0 = Namespace(
        config=str(tmp_path / "r0.json"),
        timeout=0,
        interval=7.0,
        server_name="Test",
        api_base_url="https://api.test",
        setup_code=None,
        no_qr=True,
        no_browser=True,
        no_setup=True,
        windows_system_python=False,
        standard_uvx=False,
    )
    assert cli.handle_bind(args0) == 2
    assert not start_called
    assert "Binding timed out before approval arrived" in capsys.readouterr().out


def test_bind_tty_ticker_renders_timeout_not_rotating_when_expired_under_backoff_threshold(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Under `isatty() == True` with `--timeout 605` (where `will_rotate_on_pending` is True),
    receiving `status="expired"` with `<= 2.0s` remaining must finish the ticker with
    `rotating=False` (timeout state) and exit cleanly without sleeping or rotating."""
    import io
    import sys

    class _FakeTTY(io.StringIO):
        def isatty(self) -> bool:
            return True

    clock = [3000.0]
    sleeps: list[float] = []
    finish_calls: list[tuple[bool, bool, bool]] = []
    monkeypatch.setattr(cli, "_monotonic", lambda: clock[0])
    monkeypatch.setattr(cli.time, "sleep", lambda sec: sleeps.append(sec))

    orig_make_ticker = cli._make_bind_live_ticker

    def _spy_make_ticker(*args: Any, **kwargs: Any) -> Any:
        on_tick, finish = orig_make_ticker(*args, **kwargs)

        def _wrapped_finish(bound: bool, *, cancelled: bool = False, rotating: bool = False) -> None:
            finish_calls.append((bound, cancelled, rotating))
            finish(bound, cancelled=cancelled, rotating=rotating)

        return on_tick, _wrapped_finish

    class _ExpiredTTYService:
        def __init__(self) -> None:
            self.starts = 0

        def start_binding(self, *, server_name: str, api_base_url: str) -> BindingSession:
            self.starts += 1
            payload = {"pollID": f"tty-{self.starts}", "publicKeyBase64": "k", "serverName": server_name}
            cfg = SimpleNamespace(server_name=server_name, api_base_url=api_base_url, public_key_base64="k")
            return BindingSession(
                poll_id=f"tty-{self.starts}",
                qr_payload=payload,
                qr_payload_json=json.dumps(payload, separators=(",", ":"), sort_keys=True),
                config=cfg,  # type: ignore[arg-type]
            )

        async def create_pairing_session(self, _session: BindingSession, **_: Any) -> PairingSessionCode:
            return PairingSessionCode(code="K8M-4P2", expires_at="2099-01-01T00:10:00Z")

        async def poll_until_bound(self, *, on_tick: Any = None, **_: Any) -> PollBindingResult:
            if callable(on_tick):
                on_tick(1.5)
            clock[0] += 603.5  # 1.5s remaining on --timeout 605 while will_rotate_on_pending=True
            return PollBindingResult(status="expired")

    svc = _ExpiredTTYService()
    monkeypatch.setattr(cli, "_service", lambda _args: svc)
    monkeypatch.setattr(cli, "_make_bind_live_ticker", _spy_make_ticker)
    tty_buf = _FakeTTY()
    monkeypatch.setattr(sys, "stdout", tty_buf)

    rc = cli.main(["--config", str(tmp_path / "tty_exp.json"), "bind", "--timeout", "605", "--no-qr", "--no-browser"])
    out = tty_buf.getvalue()
    assert rc == 2
    assert svc.starts == 1
    assert sleeps == []
    assert finish_calls == [(False, False, False)]
    assert "[rotate]" not in out
    assert "Binding timed out before approval arrived" in out


def test_client_report_bind_started_respects_timeout_override_and_fails_fast_without_retries(
    tmp_path: Path,
) -> None:
    """`VaultbeatCloudClient.report_bind_started(..., timeout=...)` rejects non-positive/NaN
    budgets before firing any HTTP request, and when called via `VaultbeatLocalService.report_bind_started`,
    forwards `timeout` with `retry=False` so HTTP 503 fails fast in 1 request instead of burning
    retry backoffs inside a tight `--timeout` budget."""
    attempts = 0
    seen_timeouts: list[httpx.Timeout | None] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        seen_timeouts.append(request.extensions.get("timeout"))
        return httpx.Response(503, json={"error": "service_unavailable"})

    cloud = VaultbeatCloudClient(
        "https://api.test/functions/v1",
        transport=httpx.MockTransport(_handler),
    )

    async def _run() -> None:
        try:
            for bad in (0.0, -1.0, float("nan")):
                await cloud.report_bind_started(
                    "VB-7K3QX9MZ",
                    os_name="Darwin arm64",
                    client_version="0.9.6",
                    timeout=bad,
                )
            assert attempts == 0

            service = VaultbeatLocalService(ConfigStore(tmp_path / "config.json"), cloud)
            service.start_binding(server_name="Test", api_base_url="https://api.test/functions/v1")
            started = time.monotonic()
            ok = await service.report_bind_started("VB-7K3QX9MZ", timeout_sec=2.0)
            elapsed = time.monotonic() - started
            assert ok is False
            assert attempts == 1, "best-effort report_bind_started must not retry 503 under bounded timeout"
            assert elapsed < 1.0, f"HTTP 503 stalled for {elapsed:.2f}s instead of failing fast"
            assert seen_timeouts == [{"connect": 2.0, "read": 2.0, "write": 2.0, "pool": 2.0}]
        finally:
            await cloud.aclose()

    asyncio.run(_run())


def test_short_timeout_banner_and_pairing_page_lead_with_poll_not_rebind(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from datetime import UTC, datetime, timedelta

    from vaultbeat_mcp_local.pairing_page import render_pairing_html

    now = datetime.now(UTC)
    code_exp = now + timedelta(minutes=10)
    wait_exp = now + timedelta(seconds=15)

    cli._print_pairing_banner("K8M-4P2", code_expires_at=code_exp, wait_expires_at=wait_exp)
    banner_out = capsys.readouterr().out
    assert "code stays valid; run poll after iPhone approval" in banner_out
    assert "re-run bind if the wait window ends" not in banner_out

    deadlines = cli._format_deadlines_text(
        pairing_code="K8M-4P2",
        code_expires_at=code_exp,
        wait_expires_at=wait_exp,
        timeout_sec=15,
        auto_rotate=False,
    )
    assert "Do not re-run `uvx vaultbeat-apple-health@latest bind` while the code is still valid" in deadlines
    assert "run `uvx vaultbeat-apple-health@latest poll`" in deadlines

    html_doc = render_pairing_html(
        '{"pollID":"p1","publicKeyBase64":"k","serverName":"Local"}',
        pairing_code="K8M-4P2",
        code_expires_at=code_exp.isoformat().replace("+00:00", "Z"),
        wait_expires_at=wait_exp.isoformat().replace("+00:00", "Z"),
        auto_refresh=False,
    )
    assert "approve on iPhone and run poll" in html_doc
