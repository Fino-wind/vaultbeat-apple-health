from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from vaultbeat_mcp_local.mcp_server import (
    StaticBearerASGIMiddleware,
    _is_loopback,
    _serve_streamable_http,
    run_mcp_server,
)
from vaultbeat_mcp_local.store import ConfigStore


def _drive_http(app: Any, scope: dict[str, Any]) -> list[dict[str, Any]]:
    """Run an ASGI app through one request, returning the messages it sends."""

    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    return sent


class _RecordingApp:
    """Inner ASGI app that records the scope types it was actually reached for."""

    def __init__(self) -> None:
        self.scopes: list[str] = []

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        self.scopes.append(scope.get("type"))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


def test_middleware_rejects_missing_authorization() -> None:
    inner = _RecordingApp()
    mw = StaticBearerASGIMiddleware(inner, "s3cret-token")

    sent = _drive_http(mw, {"type": "http", "headers": []})

    assert inner.scopes == []  # inner is never reached
    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 401
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    assert json.loads(body) == {"error": "unauthorized"}


def test_middleware_rejects_wrong_token() -> None:
    inner = _RecordingApp()
    mw = StaticBearerASGIMiddleware(inner, "s3cret-token")

    sent = _drive_http(mw, {"type": "http", "headers": [(b"authorization", b"Bearer wrong")]})

    assert inner.scopes == []
    assert sent[0]["status"] == 401


def test_middleware_allows_correct_token() -> None:
    inner = _RecordingApp()
    mw = StaticBearerASGIMiddleware(inner, "s3cret-token")

    sent = _drive_http(
        mw, {"type": "http", "headers": [(b"authorization", b"Bearer s3cret-token")]}
    )

    assert inner.scopes == ["http"]  # reached inner
    assert sent[0]["status"] == 200


def test_middleware_forwards_non_http_scopes() -> None:
    # lifespan must pass through untouched so the MCP session manager still starts.
    inner = _RecordingApp()
    mw = StaticBearerASGIMiddleware(inner, "s3cret-token")

    async def receive() -> dict[str, Any]:
        return {"type": "lifespan.startup"}

    async def send(message: dict[str, Any]) -> None:
        return None

    asyncio.run(mw({"type": "lifespan"}, receive, send))

    assert inner.scopes == ["lifespan"]  # forwarded despite no auth header


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1", "127.0.0.5", "::1", "localhost", "LOCALHOST", "  127.0.0.1  "],
)
def test_is_loopback_true(host: str) -> None:
    assert _is_loopback(host) is True


@pytest.mark.parametrize(
    "host",
    ["0.0.0.0", "::", "192.168.1.10", "10.0.0.1", "example.com", "vaultbeat.local"],
)
def test_is_loopback_false(host: str) -> None:
    assert _is_loopback(host) is False


def test_serve_streamable_http_refuses_non_loopback_without_token() -> None:
    with pytest.raises(RuntimeError, match="generate-token"):
        _serve_streamable_http(object(), host="0.0.0.0", port=8000, token=None, allow_remote=False)


def test_serve_streamable_http_requires_allow_remote_for_non_loopback() -> None:
    with pytest.raises(RuntimeError, match="allow-remote"):
        _serve_streamable_http(
            object(), host="0.0.0.0", port=8000, token="a-token", allow_remote=False
        )


class _FakeMCPApp:
    def streamable_http_app(self, **kwargs: Any) -> str:
        return "INNER_ASGI"


def test_serve_streamable_http_loopback_serves_unwrapped(monkeypatch: Any) -> None:
    captured: dict[str, Any] = {}
    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: captured.update(app=app, kw=kw))

    _serve_streamable_http(
        _FakeMCPApp(), host="127.0.0.1", port=8000, token=None, allow_remote=False
    )

    assert captured["app"] == "INNER_ASGI"  # no token => unwrapped inner app
    assert captured["kw"]["host"] == "127.0.0.1"
    assert captured["kw"]["port"] == 8000


def test_serve_streamable_http_wraps_with_bearer_when_token(monkeypatch: Any) -> None:
    captured: dict[str, Any] = {}
    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: captured.update(app=app))

    _serve_streamable_http(
        _FakeMCPApp(), host="0.0.0.0", port=8000, token="a-token", allow_remote=True
    )

    assert isinstance(captured["app"], StaticBearerASGIMiddleware)


def test_run_mcp_server_stdio_uses_mcp_run(monkeypatch: Any, tmp_path: Path) -> None:
    captured: dict[str, Any] = {}

    class FakeFastMCP:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def tool(self, *args: Any, **kwargs: Any) -> Any:
            def decorator(function: Any) -> Any:
                return function

            return decorator

        def streamable_http_app(self, **kwargs: Any) -> str:
            captured["http_app_called"] = True
            return "X"

        def run(self, **kwargs: Any) -> None:
            captured["run_kwargs"] = kwargs

        def add_prompt(self, prompt: Any) -> None:
            # Prompts are registered on the same object as tools. A fake that
            # cannot hold one is no longer a fake of FastMCP — it fails with an
            # AttributeError from inside `register_prompts`, which reads as a
            # bug in the code under test. What prompts CONTAIN is asserted
            # against the real server in `test_prompts.py`; here they only have
            # to be accepted.
            pass

    # Patch the ATTRIBUTE, not the whole module: `run_mcp_server` reads
    # `FastMCP` at call time, and replacing `mcp.server.fastmcp` wholesale left
    # it a non-package, so any sibling the code imports (`prompts.base`) became
    # unimportable while the stub was in place.
    monkeypatch.setattr("mcp.server.mcpserver.MCPServer", FakeFastMCP)

    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    assert captured["run_kwargs"] == {"transport": "stdio"}
    assert "http_app_called" not in captured  # stdio path never touches the http surface


def test_run_mcp_server_registers_water_and_menstrual_tools(
    monkeypatch: Any, tmp_path: Path
) -> None:
    registered: list[str] = []

    class FakeFastMCP:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def tool(self, *args: Any, **kwargs: Any) -> Any:
            def decorator(function: Any) -> Any:
                registered.append(function.__name__)
                return function

            return decorator

        def run(self, **kwargs: Any) -> None:
            pass

        def add_prompt(self, prompt: Any) -> None:
            # Prompts are registered on the same object as tools. A fake that
            # cannot hold one is no longer a fake of FastMCP — it fails with an
            # AttributeError from inside `register_prompts`, which reads as a
            # bug in the code under test. What prompts CONTAIN is asserted
            # against the real server in `test_prompts.py`; here they only have
            # to be accepted.
            pass

    # Patch the ATTRIBUTE, not the whole module: `run_mcp_server` reads
    # `FastMCP` at call time, and replacing `mcp.server.fastmcp` wholesale left
    # it a non-package, so any sibling the code imports (`prompts.base`) became
    # unimportable while the stub was in place.
    monkeypatch.setattr("mcp.server.mcpserver.MCPServer", FakeFastMCP)

    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    assert "get_sleep_nights" in registered
    assert "vaultbeat_sync_sleep" not in registered, "retired in 0.9.0: get_sleep_nights reads, fresh=True syncs"
    assert "get_metric" in registered
    assert "get_intraday" in registered
    assert "get_menstrual_cycle" in registered
    # Folded into `get_metric` on 2026-09-23. Asserted absent so a merge that
    # re-registers one of them (a stale branch, a copy-paste) cannot sit beside
    # the generic tool and give an agent two answers for one number.
    for retired in (
        "get_water_intake", "get_weight_trend", "get_activity", "get_resting_hr",
        "get_hrv", "get_wrist_temp", "get_basal_energy", "get_total_energy_burned",
        "get_vo2max", "get_mindfulness",
    ):
        assert retired not in registered, retired


def test_get_intraday_hrv_falls_back_to_raw_when_hourly_is_empty(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """An app too old to write hourly buckets must still get its HRV.

    `hrv_hourly` only exists from iOS build 77 (2026-07-22). Serving the empty
    hourly result to an App Store user on 1.2.0 would report "no HRV data" for
    an account full of raw HRV — a regression against 0.1.2, which read raw
    unconditionally. App and MCP versions drift permanently (users update them
    independently), so the aggregate degrades to the kind it aggregates.
    """
    tools: dict[str, Any] = {}

    class FakeFastMCP:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def tool(self, *args: Any, **kwargs: Any) -> Any:
            def decorator(function: Any) -> Any:
                tools[function.__name__] = function
                return function

            return decorator

        def run(self, **kwargs: Any) -> None:
            pass

        def add_prompt(self, prompt: Any) -> None:
            # Prompts are registered on the same object as tools. A fake that
            # cannot hold one is no longer a fake of FastMCP — it fails with an
            # AttributeError from inside `register_prompts`, which reads as a
            # bug in the code under test. What prompts CONTAIN is asserted
            # against the real server in `test_prompts.py`; here they only have
            # to be accepted.
            pass

    # Patch the ATTRIBUTE, not the whole module: `run_mcp_server` reads
    # `FastMCP` at call time, and replacing `mcp.server.fastmcp` wholesale left
    # it a non-package, so any sibling the code imports (`prompts.base`) became
    # unimportable while the stub was in place.
    monkeypatch.setattr("mcp.server.mcpserver.MCPServer", FakeFastMCP)

    hourly_empty = {"records": [], "count": 0, "average_sdnn_ms": None}
    raw_present = {
        "records": [{"sdnn_ms": 42.0}],
        "count": 1,
        "average_sdnn_ms": 42.0,
    }

    async def fake_hourly(**_: Any) -> dict[str, Any]:
        return dict(hourly_empty)

    async def fake_raw(**_: Any) -> dict[str, Any]:
        return dict(raw_present)

    monkeypatch.setattr(
        "vaultbeat_mcp_local.service.VaultbeatLocalService.hrv_hourly_records",
        lambda self, **kw: fake_hourly(**kw),
    )
    monkeypatch.setattr(
        "vaultbeat_mcp_local.service.VaultbeatLocalService.hrv_records",
        lambda self, **kw: fake_raw(**kw),
    )

    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")
    get_intraday = tools["get_intraday"]

    # Default (hourly) with no hourly data → raw, clearly labelled.
    result = asyncio.run(get_intraday())
    assert result["count"] == 1
    assert result["granularity"] == "raw"
    assert "1.2.1" in result["granularity_note"]

    # Explicit raw is untouched by the fallback path.
    result = asyncio.run(get_intraday(granularity="raw"))
    assert result["count"] == 1
    assert "granularity_note" not in result


def test_get_intraday_hrv_prefers_hourly_when_available(monkeypatch: Any, tmp_path: Path) -> None:
    """The fallback must not fire when hourly data exists (no silent downgrade)."""
    tools: dict[str, Any] = {}

    class FakeFastMCP:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def tool(self, *args: Any, **kwargs: Any) -> Any:
            def decorator(function: Any) -> Any:
                tools[function.__name__] = function
                return function

            return decorator

        def run(self, **kwargs: Any) -> None:
            pass

        def add_prompt(self, prompt: Any) -> None:
            # Prompts are registered on the same object as tools. A fake that
            # cannot hold one is no longer a fake of FastMCP — it fails with an
            # AttributeError from inside `register_prompts`, which reads as a
            # bug in the code under test. What prompts CONTAIN is asserted
            # against the real server in `test_prompts.py`; here they only have
            # to be accepted.
            pass

    # Patch the ATTRIBUTE, not the whole module: `run_mcp_server` reads
    # `FastMCP` at call time, and replacing `mcp.server.fastmcp` wholesale left
    # it a non-package, so any sibling the code imports (`prompts.base`) became
    # unimportable while the stub was in place.
    monkeypatch.setattr("mcp.server.mcpserver.MCPServer", FakeFastMCP)

    async def fake_hourly(**_: Any) -> dict[str, Any]:
        return {"records": [{"avg_sdnn_ms": 40.0}], "count": 1, "average_sdnn_ms": 40.0}

    async def fake_raw(**_: Any) -> dict[str, Any]:
        raise AssertionError("raw must not be queried when hourly has data")

    monkeypatch.setattr(
        "vaultbeat_mcp_local.service.VaultbeatLocalService.hrv_hourly_records",
        lambda self, **kw: fake_hourly(**kw),
    )
    monkeypatch.setattr(
        "vaultbeat_mcp_local.service.VaultbeatLocalService.hrv_records",
        lambda self, **kw: fake_raw(**kw),
    )

    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")
    result = asyncio.run(tools["get_intraday"]())

    assert result["count"] == 1
    assert "granularity_note" not in result


def _capture_tools(monkeypatch: Any) -> dict[str, Any]:
    """Register the MCP surface against a fake FastMCP and return the tools."""
    tools: dict[str, Any] = {}

    class FakeFastMCP:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def tool(self, *args: Any, **kwargs: Any) -> Any:
            def decorator(function: Any) -> Any:
                tools[function.__name__] = function
                return function

            return decorator

        def run(self, **kwargs: Any) -> None:
            pass

        def add_prompt(self, prompt: Any) -> None:
            # Prompts are registered on the same object as tools. A fake that
            # cannot hold one is no longer a fake of FastMCP — it fails with an
            # AttributeError from inside `register_prompts`, which reads as a
            # bug in the code under test. What prompts CONTAIN is asserted
            # against the real server in `test_prompts.py`; here they only have
            # to be accepted.
            pass

    # Patch the ATTRIBUTE, not the whole module: `run_mcp_server` reads
    # `FastMCP` at call time, and replacing `mcp.server.fastmcp` wholesale left
    # it a non-package, so any sibling the code imports (`prompts.base`) became
    # unimportable while the stub was in place.
    monkeypatch.setattr("mcp.server.mcpserver.MCPServer", FakeFastMCP)
    return tools


def test_empty_newer_kind_explains_itself(monkeypatch: Any, tmp_path: Path) -> None:
    """An empty result for a post-1.2.0 kind must carry its own reason.

    Otherwise `{"sessions": []}` is indistinguishable from "never trained" and
    from "install is broken", and the agent has no way to tell the user which.
    """
    tools = _capture_tools(monkeypatch)

    async def empty_strength(**_: Any) -> dict[str, Any]:
        return {"sessions": [], "errors": []}

    monkeypatch.setattr(
        "vaultbeat_mcp_local.service.VaultbeatLocalService.strength_summary",
        lambda self, **kw: empty_strength(**kw),
    )
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    result = asyncio.run(tools["get_strength_log"]())
    assert result["sessions"] == []
    assert "1.2.1" in result["hint"]
    assert "vaultbeat_doctor" in result["hint"]
    # The hint must offer the permission cause and its recovery path, not just
    # "update your app". A HealthKit READ denial is invisible to the app — it
    # reports success and delivers nothing — so an agent relaying this has no
    # other way to suggest the one action that fixes it.
    assert "Apple Health access" in result["hint"]
    assert "not been recorded yet" in result["hint"]
    # Add-only: the original keys survive untouched.
    assert result["errors"] == []


def test_an_empty_window_is_not_reported_as_an_empty_account(monkeypatch: Any, tmp_path: Path) -> None:
    """Review R3 (2026-10-03): a food window with nothing logged said the account had no food.

    The account had months of food; the `since` / `until` window simply held
    none of it. And a refused call (`invalid_since`) got the same sentence
    stapled to its error. Both are Invariant 57: one empty value, several
    causes, and the hint named the wrong one.
    """
    tools = _capture_tools(monkeypatch)
    replies: list[dict[str, Any]] = [
        {"days": [], "coverage": {"days_covered": 0, "total_available": 41,
                                  "oldest_available": "2026-07-20"}, "errors": []},
        {"error": "invalid_since", "requested": "Aug 1", "message": "…"},
    ]

    async def food(**_: Any) -> dict[str, Any]:
        return replies.pop(0)

    monkeypatch.setattr(
        "vaultbeat_mcp_local.service.VaultbeatLocalService.food_summary",
        lambda self, **kw: food(**kw),
    )
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    windowed = asyncio.run(tools["get_food_log"](since="2026-09-01", until="2026-09-14"))
    assert "on this account" not in windowed["hint"]
    assert "outside it" in windowed["hint"] and "2026-07-20" in windowed["hint"]

    refused = asyncio.run(tools["get_food_log"](since="Aug 1"))
    assert refused["error"] == "invalid_since"
    assert "hint" not in refused


def test_an_empty_since_keeps_the_two_week_default(monkeypatch: Any, tmp_path: Path) -> None:
    """Review R10: `since=""` skipped the default and read the whole food history."""
    tools = _capture_tools(monkeypatch)
    calls: list[dict[str, Any]] = []

    async def food(**kw: Any) -> dict[str, Any]:
        calls.append(kw)
        return {"days": [{"local_date": "2026-10-01"}], "errors": []}

    monkeypatch.setattr(
        "vaultbeat_mcp_local.service.VaultbeatLocalService.food_summary",
        lambda self, **kw: food(**kw),
    )
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    asyncio.run(tools["get_food_log"](since="", until=""))
    assert calls[-1]["limit"] == 14
    assert calls[-1]["since"] is None and calls[-1]["until"] is None


def test_a_since_is_not_cut_by_the_default_limit(monkeypatch: Any, tmp_path: Path) -> None:
    """Release gate round 4 on #9: `get_sleep_nights(since="2025-11-01")` came back
    starting in June, because the default 120 still applied — while the tool told
    agents to use `since` rather than guess a limit. Same rule for sleep detail."""
    tools = _capture_tools(monkeypatch)
    calls: dict[str, list[dict[str, Any]]] = {"nights": [], "detail": []}

    async def nights(**kw: Any) -> dict[str, Any]:
        calls["nights"].append(kw)
        return {"nights": [], "count": 0, "errors": []}

    async def detail(**kw: Any) -> dict[str, Any]:
        calls["detail"].append(kw)
        return {"nights": [], "count": 0, "errors": []}

    monkeypatch.setattr("vaultbeat_mcp_local.service.VaultbeatLocalService.sleep_nights",
                        lambda self, **kw: nights(**kw))
    monkeypatch.setattr("vaultbeat_mcp_local.service.VaultbeatLocalService.sleep_detail_records",
                        lambda self, **kw: detail(**kw))
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    asyncio.run(tools["get_sleep_nights"]())
    asyncio.run(tools["get_sleep_nights"](since="2025-11-01"))
    asyncio.run(tools["get_sleep_nights"](since="2025-11-01", limit=10))
    asyncio.run(tools["get_sleep_nights"](since=""))
    assert [c["limit"] for c in calls["nights"]] == [120, None, 10, 120]

    asyncio.run(tools["get_sleep_detail"]())
    asyncio.run(tools["get_sleep_detail"](since="2026-09-14", until="2026-09-14"))
    asyncio.run(tools["get_sleep_detail"](until="2026-09-14", limit=3))
    assert [c["limit"] for c in calls["detail"]] == [2, None, 3]


def test_get_state_of_mind_pages_by_window_not_by_limit(monkeypatch: Any, tmp_path: Path) -> None:
    """GitHub #82: older moods are reached by `since` / `until`. The default page
    applies only when no window is given, an empty string is no bound, and the
    window reaches the service intact."""
    from vaultbeat_mcp_local.mcp_server import STATE_OF_MIND_DEFAULT_LIMIT

    tools = _capture_tools(monkeypatch)
    calls: list[dict[str, Any]] = []

    async def moods(**kw: Any) -> dict[str, Any]:
        calls.append(kw)
        return {"owners": [], "errors": []}

    monkeypatch.setattr("vaultbeat_mcp_local.service.VaultbeatLocalService.state_of_mind_summary",
                        lambda self, **kw: moods(**kw))
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    asyncio.run(tools["get_state_of_mind"]())
    asyncio.run(tools["get_state_of_mind"](since="2026-03-01", until="2026-03-31"))
    asyncio.run(tools["get_state_of_mind"](until="2026-06-30", limit=20))
    asyncio.run(tools["get_state_of_mind"](since="", until=""))
    assert [(c["limit"], c["since"], c["until"]) for c in calls] == [
        (STATE_OF_MIND_DEFAULT_LIMIT, None, None),
        (None, "2026-03-01", "2026-03-31"),
        (20, None, "2026-06-30"),
        (STATE_OF_MIND_DEFAULT_LIMIT, None, None),
    ]


def test_narrow_hints_name_only_real_parameters_and_values(monkeypatch: Any, tmp_path: Path) -> None:
    """A `result_too_large` hint is followed to the letter, so every parameter it
    names must exist on that tool and every value it suggests must be accepted.
    `aggregation="mean"` shipped in one (the valid value is `avg`) and an agent
    obeying it got an error instead of a smaller answer (`e34b8d6`)."""
    import inspect
    import re

    from vaultbeat_mcp_local.mcp_server import _NARROW_HINTS
    from vaultbeat_mcp_local.service import _AGGREGATIONS, _GRANULARITIES

    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")
    allowed_values = {"aggregation": set(_AGGREGATIONS), "granularity": set(_GRANULARITIES)}

    for tool_name, hint in _NARROW_HINTS.items():
        assert tool_name in tools, f"{tool_name} is not a registered tool"
        params = set(inspect.signature(tools[tool_name]).parameters)
        for name in re.findall(r"`([a-z_]+)(?:=|`)", hint):
            assert name in params, f"{tool_name}'s hint names `{name}`, which it does not take"
        for name, value in re.findall(r'`([a-z_]+)="([a-z]+)"', hint):
            assert value in allowed_values[name], f"{tool_name}: {name}={value!r} is refused"
        for value in re.findall(r'`"([a-z]+)"`', hint):  # a bare alternative value: `"month"`
            assert any(value in values for values in allowed_values.values()), value


def test_populated_result_is_left_completely_alone(monkeypatch: Any, tmp_path: Path) -> None:
    """With data present, the response must be byte-identical to the service's.

    Payload shape is the contract layer no server can validate, so the
    annotation helper must be provably inert on the happy path.
    """
    tools = _capture_tools(monkeypatch)
    payload = {"sessions": [{"exercises": [], "total_volume_kg": 100}], "errors": []}

    async def full_strength(**_: Any) -> dict[str, Any]:
        return dict(payload)

    monkeypatch.setattr(
        "vaultbeat_mcp_local.service.VaultbeatLocalService.strength_summary",
        lambda self, **kw: full_strength(**kw),
    )
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    result = asyncio.run(tools["get_strength_log"]())
    assert result == payload
    assert "hint" not in result


def test_vaultbeat_doctor_is_exposed_as_a_tool(monkeypatch: Any, tmp_path: Path) -> None:
    """The diagnostic must be reachable by the agent, not just from a terminal.

    It lived only in the CLI until 2026-07-25, so an agent facing an empty
    result had no way to find out why — the answer existed in a room it could
    not enter.
    """
    tools = _capture_tools(monkeypatch)

    async def fake_doctor(self: Any) -> dict[str, Any]:
        return {"ok": True, "checks": [], "capabilities": {"available": True}}

    monkeypatch.setattr(
        "vaultbeat_mcp_local.service.VaultbeatLocalService.doctor", fake_doctor
    )
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    assert "vaultbeat_doctor" in tools
    result = asyncio.run(tools["vaultbeat_doctor"]())
    assert result["capabilities"]["available"] is True


# ── Tool metadata: title + annotations ──────────────────────────────────────


def _capture_tool_meta(monkeypatch: Any) -> dict[str, dict[str, Any]]:
    """Register the MCP surface and return {tool_name: {title, annotations}}.

    Distinct from `_capture_tools`, which throws the kwargs away — here the
    kwargs ARE the thing under test.
    """
    meta: dict[str, dict[str, Any]] = {}

    class FakeFastMCP:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            meta.setdefault("__server__", {})["name"] = args[0] if args else None

        def tool(self, *args: Any, **kwargs: Any) -> Any:
            def decorator(function: Any) -> Any:
                meta[function.__name__] = dict(kwargs)
                return function

            return decorator

        def run(self, **kwargs: Any) -> None:
            pass

        def add_prompt(self, prompt: Any) -> None:
            # Prompts are registered on the same object as tools. A fake that
            # cannot hold one is no longer a fake of FastMCP — it fails with an
            # AttributeError from inside `register_prompts`, which reads as a
            # bug in the code under test. What prompts CONTAIN is asserted
            # against the real server in `test_prompts.py`; here they only have
            # to be accepted.
            pass

    # Patch the ATTRIBUTE, not the whole module: `run_mcp_server` reads
    # `FastMCP` at call time, and replacing `mcp.server.fastmcp` wholesale left
    # it a non-package, so any sibling the code imports (`prompts.base`) became
    # unimportable while the stub was in place.
    monkeypatch.setattr("mcp.server.mcpserver.MCPServer", FakeFastMCP)
    return meta


def test_every_tool_carries_a_title_and_annotations(monkeypatch: Any, tmp_path: Path) -> None:
    """Annotations travel in `list_tools`, so a client decides whether to prompt
    for confirmation BEFORE running anything. A tool with none defaults, per the
    MCP spec, to the most alarming reading (`destructiveHint` defaults to true) —
    so an unannotated read tool is not merely undescribed, it is mis-described.
    """
    meta = _capture_tool_meta(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    tools = {k: v for k, v in meta.items() if not k.startswith("__")}
    missing_title = sorted(k for k, v in tools.items() if not v.get("title"))
    missing_annotations = sorted(k for k, v in tools.items() if v.get("annotations") is None)

    assert missing_title == []
    assert missing_annotations == []
    # Titles are what a human picks from in a tool list; two identical ones make
    # the pair unpickable. The sleep pair is the live example — one goes deep on
    # a night, the other spans weeks.
    titles = [v["title"] for v in tools.values()]
    assert len(titles) == len(set(titles))


def test_read_tools_are_annotated_read_only(monkeypatch: Any, tmp_path: Path) -> None:
    meta = _capture_tool_meta(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    for name in ("vaultbeat_doctor", "get_sleep_detail", "get_food_log", "get_metric", "get_intraday"):
        annotations = meta[name]["annotations"]
        assert annotations.read_only_hint is True, name
        assert annotations.destructive_hint is False, name


def test_only_the_doctor_reaches_outside_this_system(monkeypatch: Any, tmp_path: Path) -> None:
    """`openWorldHint` says a tool talks to an unbounded external world.

    Everything else here speaks only to the owner's own Supabase project, which
    is a closed system from the caller's point of view; `vaultbeat_doctor` is the
    one tool that asks PyPI a question. If a second tool ever needs this, that is
    a fact worth noticing rather than a line to relax.
    """
    meta = _capture_tool_meta(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    open_world = sorted(
        name
        for name, kwargs in meta.items()
        if not name.startswith("__") and kwargs["annotations"].open_world_hint
    )
    assert open_world == ["vaultbeat_doctor"]


#: Arguments for the read tools that cannot be called bare.
#:
#: Everything else takes only defaulted parameters and is invoked with none, so
#: this table stays empty for new tools by default — a tool lands here only
#: because it has a REQUIRED argument, which for the analysis trio is deliberate
#: (there is no sensible default quantity to trend, and defaulting one would let
#: a typo'd series silently return a different metric).
_READ_TOOL_ARGS: dict[str, dict[str, Any]] = {
    "get_metric_trend": {"series": "resting_hr", "days": 14},
    "compare_metric_periods": {"series": "resting_hr", "days": 7},
    "correlate_metric_series": {
        "series_a": "resting_hr",
        "series_b": "sleep_minutes",
        "days": 14,
    },
    "get_metric": {"days": 7},
}


def test_every_tool_that_returns_coverage_says_so_in_its_docstring(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """A docstring is the tool's API to the agent, and `coverage` is invisible
    without one: an agent only learns the field exists by reading a response,
    which is after it has already decided what to quote (Invariant 64).

    Rule-based on both sides, so a new read tool cannot ship half the contract:
    returning `coverage` without naming it, or naming it without returning it.
    Demo mode supplies real-shaped results with no network, no pairing and no
    key; the doctor is skipped because it is the one tool that leaves this
    system, and writes are skipped because they need arguments.
    """
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    captured: dict[str, tuple[Any, Any]] = {}

    class FakeFastMCP:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def tool(self, *args: Any, **kwargs: Any) -> Any:
            def decorator(function: Any) -> Any:
                captured[function.__name__] = (function, kwargs.get("annotations"))
                return function

            return decorator

        def run(self, **kwargs: Any) -> None:
            pass

        def add_prompt(self, prompt: Any) -> None:
            pass

    monkeypatch.setattr("mcp.server.mcpserver.MCPServer", FakeFastMCP)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    covered: list[str] = []
    for name, (function, hints) in captured.items():
        if not hints.read_only_hint or hints.open_world_hint:
            continue
        result = function(**_READ_TOOL_ARGS.get(name, {}))
        if asyncio.iscoroutine(result):
            result = asyncio.run(result)
        # `get_metric` carries one block PER SERIES rather than one at the top:
        # series in one reply genuinely differ in extent, and a single block
        # would have to lie about all but one of them.
        per_series = result.get("metrics")
        returns_coverage = "coverage" in result or (
            isinstance(per_series, list)
            and bool(per_series)
            and all("coverage" in m for m in per_series if "error" not in m)
        )
        documents_coverage = "coverage.days_covered" in (function.__doc__ or "")
        assert returns_coverage == documents_coverage, (
            f"{name}: returns coverage={returns_coverage}, documents it={documents_coverage}"
        )
        if returns_coverage:
            covered.append(name)

    # Sanity that demo mode actually produced results rather than the loop
    # trivially agreeing on "neither": the two ends of the read surface.
    assert "get_sleep_nights" in covered
    assert "get_metric" in covered
    assert "vaultbeat_doctor" not in covered


def test_append_tools_are_annotated_non_destructive_and_entry_tools_are_not(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """The whole point of the split, in one assertion.

    `merge=True` and `log_food_append` do exactly the same thing — the
    difference is that an ARGUMENT cannot be annotated. A tool with both modes
    has to be published as destructive (worst case), so the only way an agent
    can be told "this call cannot delete anything" is a separate tool.
    """
    meta = _capture_tool_meta(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    for entry, append in (
        ("log_food_entry", "log_food_append"),
        ("log_strength_entry", "log_strength_append"),
        ("log_note", "log_note_append"),
    ):
        assert meta[entry]["annotations"].destructive_hint is True, entry
        assert meta[append]["annotations"].destructive_hint is False, append
        assert meta[append]["annotations"].read_only_hint is False, append


# ── Append tools ─────────────────────────────────────────────────────────────


def test_append_tools_are_registered(monkeypatch: Any, tmp_path: Path) -> None:
    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    for name in ("log_food_append", "log_strength_append", "log_note_append"):
        assert name in tools


@pytest.mark.parametrize(
    ("append_tool", "service_method", "payload"),
    [
        ("log_food_append", "log_food_entry", {"date": "2026-08-20", "meals": [{"items": []}]}),
        (
            "log_strength_append",
            "log_strength_entry",
            {"date": "2026-08-20", "exercises": [{"name": "Bench Press", "sets": []}]},
        ),
        ("log_note_append", "log_note", {"text": "nausea", "kind": "general"}),
    ],
)
def test_append_tool_is_the_entry_tool_with_merge_true(
    monkeypatch: Any,
    tmp_path: Path,
    append_tool: str,
    service_method: str,
    payload: dict[str, Any],
) -> None:
    """The zero-duplication guarantee, mechanically.

    The append tools are one line each — a fixed call into the same service
    method — and nothing but this test stops someone growing a second
    implementation behind one of them. If that ever happens, the merge/note
    kwargs stop matching and this goes red.
    """
    tools = _capture_tools(monkeypatch)
    seen: dict[str, Any] = {}

    async def spy(self: Any, **kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"ok": True}

    monkeypatch.setattr(
        f"vaultbeat_mcp_local.service.VaultbeatLocalService.{service_method}", spy
    )
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    asyncio.run(tools[append_tool](**payload))

    assert seen["merge"] is True
    if service_method == "log_note":
        # log_note's text IS the note; there is no separate replace-only field
        # to withhold, so the append tool forwards no `note` kwarg at all.
        assert "note" not in seen
    else:
        assert seen["note"] is None
    for key, value in payload.items():
        assert seen[key] == value


def test_append_tools_cannot_touch_the_replace_only_note(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """`note` is replace-only even under `merge=True` — `_resolve_note("x", old)`
    returns "x" and the old note is gone.

    So a tool published as `destructiveHint=False` must not expose it, or the one
    field that was previously lost on whole-day updates ('Leg day + core') stays
    deletable through the tool whose whole promise is that nothing can be. Not
    exposing it makes that a property of the signature rather than of a docstring
    nobody has to obey.
    """
    import inspect

    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    for name in ("log_food_append", "log_strength_append"):
        assert "note" not in inspect.signature(tools[name]).parameters, name


# ── Demo mode ────────────────────────────────────────────────────────────────


def test_demo_mode_watermarks_every_tool_result(monkeypatch: Any, tmp_path: Path) -> None:
    """A pasted tool result has to identify itself as synthetic.

    The description prefix covers the live session; this covers everything that
    outlives it — a screenshot, a bug report, a payload quoted into a document
    three weeks later. Neither one substitutes for the other.
    """
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    tools = _capture_tools(monkeypatch)

    async def fake_food(self: Any, **_: Any) -> dict[str, Any]:
        return {"days": [{"date": "2026-08-18"}], "day_count": 1}

    monkeypatch.setattr(
        "vaultbeat_mcp_local.service.VaultbeatLocalService.food_summary", fake_food
    )
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    result = asyncio.run(tools["get_food_log"]())
    assert result["demo_mode"] is True
    assert "SYNTHETIC" in result["demo_warning"]
    # Add-only: the real payload survives untouched.
    assert result["day_count"] == 1


def test_demo_mode_prefixes_every_tool_description(monkeypatch: Any, tmp_path: Path) -> None:
    """The warning has to be in the DESCRIPTION, not only in results.

    A description is read once and stays in context for the session; a
    per-result banner has to survive the agent paraphrasing three calls into one
    sentence. The prefix is what stops "your HRV was 42" being said about a
    person who does not exist.
    """
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    for name, function in tools.items():
        assert (function.__doc__ or "").startswith("⚠️ DEMO MODE"), name
        # The original text must still be there — the prefix prepends, it does
        # not replace, so everything the tool said about its own arguments and
        # its own traps survives.
        assert len(function.__doc__ or "") > 200, name


def test_demo_mode_keeps_the_real_signature(monkeypatch: Any, tmp_path: Path) -> None:
    """FastMCP builds each tool's JSON schema from `inspect.signature(fn)`.

    `functools.wraps` sets `__wrapped__`, which `signature` follows — without it
    every wrapped tool would publish `(*args, **kwargs)` and clients would lose
    every parameter. Cosmetic-looking, load-bearing.
    """
    import inspect

    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    params = inspect.signature(tools["get_intraday"]).parameters
    assert sorted(params) == ["fresh", "granularity", "limit", "partner", "series", "since", "until"]


def test_demo_mode_renames_the_server(monkeypatch: Any, tmp_path: Path) -> None:
    """serverInfo is the one label a client shows without calling anything."""
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    meta = _capture_tool_meta(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    assert "DEMO" in meta["__server__"]["name"]


def test_without_demo_the_tools_carry_no_demo_marks(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """Production must be free of every DEMO mark — absent, not inert.

    Until vb-016 this asserted the tools were not wrapped at all. That stopped
    being true when the trial-expiry `access_note` (a deliberate production
    feature) moved onto the same registration choke point, so the assertion
    narrowed to what still must hold: no demo description prefix, no demo
    fields in a real result, and the published signature stays the real
    function's — the access wrapper uses `functools.wraps`, which is what
    FastMCP's schema builder follows, so `__wrapped__` existing is now correct
    rather than a leak.
    """
    import inspect

    monkeypatch.delenv("VAULTBEAT_DEMO", raising=False)
    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    for name, function in tools.items():
        assert not (function.__doc__ or "").startswith("⚠️ DEMO MODE"), name

    result = asyncio.run(tools["get_metric"](series="steps", days=1))
    assert "demo_mode" not in result
    assert "demo_warning" not in result

    params = inspect.signature(tools["get_intraday"]).parameters
    assert sorted(params) == ["fresh", "granularity", "limit", "partner", "series", "since", "until"]


def test_destructive_titles_name_their_consequence(monkeypatch: Any, tmp_path: Path) -> None:
    """A `destructiveHint` tool's title must say what it destroys.

    Titles and annotations travel together in `list_tools`, so a client shows
    the title next to the confirmation prompt the hint triggered — and a title
    that describes the tool as harmless is what produces reflexive approval.
    `vaultbeat_poll_binding` was called "Check pairing status" while its success
    branch replaces server_id, rotates the server token, rewrites the owner
    identity and can clear the decrypted cache; the annotation was right and the
    title pointed the other way.

    Written as a rule rather than as two string comparisons on purpose: it is
    the NEXT destructive tool that needs catching, and a test naming today's two
    cannot do that. House style is `verb (consequence)`, so the parenthesis is
    the machine-checkable part of it.
    """
    meta = _capture_tool_meta(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    offenders = [
        (name, kwargs["title"])
        for name, kwargs in meta.items()
        if name != "__server__"
        and kwargs["annotations"].destructive_hint
        and "(" not in kwargs["title"]
    ]
    assert not offenders, (
        "destructive tools whose title does not name the consequence: "
        f"{offenders}. Use `verb (consequence)`, e.g. 'Log food (replaces day)'."
    )

    # The pairing pair that prompted this rule left the tool surface in 0.9.0;
    # the rule itself is what now guards the write tools.
    for retired in ("vaultbeat_status", "vaultbeat_start_binding", "vaultbeat_poll_binding"):
        assert retired not in meta, retired

def test_reads_default_to_me_and_partner_is_opt_in(monkeypatch: Any, tmp_path: Path) -> None:
    """Reads default to the paired owner; partner data is strictly opt-in via `partner=True`.

    Demo data is a paired account (demo0001 = the account that paired, demo0002 =
    the partner, who shares sleep and #149 vitals/activity). A default read must
    be ONE person — the user — and `partner=True` must be the other one, never both.
    """
    import inspect

    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    def whose(result: dict[str, Any]) -> set[str]:
        return {str(n["envelope_id"]).rsplit("-", 1)[-1] for n in result.get("nights") or []}

    mine = asyncio.run(tools["get_sleep_detail"](limit=5))
    theirs = asyncio.run(tools["get_sleep_detail"](limit=5, partner=True))
    assert whose(mine) == {"o"}
    assert whose(theirs) == {"p"}
    assert "mixed_owners" not in mine and "mixed_owners" not in theirs

    # A shared kind blends nothing by default: get_metric answers instead of refusing.
    weight = asyncio.run(tools["get_metric"](series="weight_kg", days=7))
    assert "error" not in weight["metrics"][0]

    # A shared #149 kind returns partner rows cleanly under partner=True.
    hr = asyncio.run(tools["get_metric"](series="resting_hr", days=7, partner=True))
    assert len(hr["metrics"][0]["points"]["rows"]) == 7

    # A kind the partner has not shared in demo explains itself via PARTNER_EMPTY_HINT.
    vo2 = asyncio.run(tools["get_metric"](series="vo2max", days=7, partner=True))
    assert vo2["metrics"][0]["points"]["rows"] == []
    assert "share" in vo2["metrics"][0]["hint"]

    # Symptoms can be shared, so they follow the same rule: one person per read.
    def symptom_owners(result: dict[str, Any]) -> set[str]:
        return {str(o.get("owner_user_id", ""))[:8] for o in result.get("owners") or []}

    assert symptom_owners(asyncio.run(tools["get_symptoms"]())) == {"demo0001"}
    assert symptom_owners(asyncio.run(tools["get_symptoms"](partner=True))) == {"demo0002"}

    # Workouts and intraday HRV support partner reads (#149); genuinely
    # own-devices-only kinds do not offer the option at all.
    for name in ("get_workouts", "get_intraday"):
        assert "partner" in inspect.signature(tools[name]).parameters, name
    for name in ("get_strength_log", "get_food_log", "get_user_profile"):
        assert "partner" not in inspect.signature(tools[name]).parameters, name
    for name in tools:
        assert "owner" not in inspect.signature(tools[name]).parameters, name


def test_body_composition_water_and_mindfulness_detail_survive_the_tool_merge(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """0.9.0 folded the per-kind read tools into `get_metric`, and SERIES only
    carried `weight_kg` for body, `intake_liters` for water and `total_minutes`
    for mindfulness — so body fat / BMI / lean mass (the reason to own a body-fat
    scale), refills, container size and session counts became unreadable over
    MCP. Each must come back as a real series with points."""

    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    names = [
        "body_fat_percent", "bmi", "lean_body_mass_kg",
        "water_refills", "water_container_liters", "mindfulness_sessions",
    ]
    result = asyncio.run(tools["get_metric"](series=names, days=14))
    by_name = {m["series"]: m for m in result["metrics"]}
    for name in names:
        entry = by_name[name]
        assert "error" not in entry, (name, entry)
        assert entry["points"], f"{name}: no points from demo data that has the field"

    listed = {row["series"] for row in asyncio.run(tools["list_metric_series"]())["series"]}
    assert set(names) <= listed

    # State measurements refuse `sum`, same as weight.
    fat_sum = asyncio.run(tools["get_metric"](series="body_fat_percent", days=14, aggregation="sum"))
    agg = fat_sum["metrics"][0]["aggregate"]
    assert agg["value"] is None and "state" in agg["reason"]


def test_partner_empty_hint_is_structural_and_directs_to_doctor() -> None:
    """Hardcoding shareable kinds + 'everything else is never shared' rotted
    twice (0.9.0 missed symptoms/notes; #149 widened partner wrist temp and
    vitals). The hint must stay structural, name both sharing toggles and iOS
    app version, avoid blaming toggles, and direct the AI to `vaultbeat_doctor`."""

    from vaultbeat_mcp_local.service import PARTNER_EMPTY_HINT

    lowered = PARTNER_EMPTY_HINT.lower()
    assert "everything else" not in lowered
    assert "never shared" not in lowered
    assert "vaultbeat_doctor" in PARTNER_EMPTY_HINT
    assert "toggle" in lowered
    assert "app version" in lowered
    assert "do not assume" in lowered
    assert PARTNER_EMPTY_HINT.isascii()


def test_notes_and_symptoms_warn_when_the_binding_does_not_know_whose_it_is() -> None:
    """Pre-2026 bindings carry no owner id, so both readers return everyone's
    rows for `partner=true` and `false` alike. That must be said, not implied."""

    from vaultbeat_mcp_local.mcp_server import _owner_unknown_note

    class _Stub:
        def __init__(self, me: str | None) -> None:
            self._me = me

        def person_owner(self, *, partner: bool = False) -> str | None:
            return self._me

    full = {"coverage": {"days_covered": 3}, "kinds": []}
    warned = _owner_unknown_note(dict(full), _Stub(None), True)  # type: ignore[arg-type]
    assert warned["owner_unknown"] is True
    assert "ignored" in warned["warning"] and "re-pair" in warned["warning"]

    # Known identity, or nothing returned: untouched.
    assert "owner_unknown" not in _owner_unknown_note(dict(full), _Stub("me-id"), True)  # type: ignore[arg-type]
    empty = {"coverage": {"days_covered": 0}}
    assert _owner_unknown_note(dict(empty), _Stub(None), True) == empty  # type: ignore[arg-type]
    # Never overwrites a warning that is already there.
    kept = _owner_unknown_note({**full, "warning": "mine"}, _Stub(None), False)  # type: ignore[arg-type]
    assert kept["warning"] == "mine" and kept["owner_unknown"] is True


def test_partner_measured_nothing_is_not_reported_as_not_shared(monkeypatch: Any, tmp_path: Path) -> None:
    """A partner who shares weight but has no body-fat scale returns weight rows
    with no body-fat values. That is "not measured", and the "not shared" hint
    would point the user at a sharing switch that is already on."""

    from vaultbeat_mcp_local.service import PARTNER_EMPTY_HINT, VaultbeatLocalService

    async def weight_only(self: Any, *, limit: Any = None, owner: Any = None, fresh: bool = False) -> dict[str, Any]:
        return {"days": [{"day_start_date": "2026-09-20", "local_date": "2026-09-20",
                          "weight_kg": 40.0, "body_fat_percent": None, "owner_user_id": "p"}]}

    async def nothing(self: Any, *, limit: Any = None, owner: Any = None, fresh: bool = False) -> dict[str, Any]:
        return {"days": []}

    svc = VaultbeatLocalService(ConfigStore(tmp_path / "config.json"))
    monkeypatch.setattr(VaultbeatLocalService, "weight_trend_summary", weight_only)
    r = asyncio.run(svc.metric_values(series="body_fat_percent", days=7, owner="!me"))
    assert r["metrics"][0].get("hint") != PARTNER_EMPTY_HINT

    monkeypatch.setattr(VaultbeatLocalService, "weight_trend_summary", nothing)
    r = asyncio.run(svc.metric_values(series="body_fat_percent", days=7, owner="!me"))
    assert r["metrics"][0].get("hint") == PARTNER_EMPTY_HINT


def test_sleep_nights_is_a_compact_table_of_every_night(monkeypatch: Any, tmp_path: Path) -> None:
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    full = asyncio.run(tools["get_sleep_nights"](limit=400))
    # In demo mode the watermark appends a `synthetic` column (2026-10-02).
    data_columns = [c for c in full["columns"] if c != "synthetic"]
    assert data_columns[:5] == ["date", "dow", "src", "bed", "wake"] and data_columns[-1] == "flag"
    assert full["rows"] and all(len(r) == len(full["columns"]) for r in full["rows"])
    assert "legend" in full and "coverage" in full
    dates = [r[0] for r in full["rows"]]
    assert dates == sorted(dates, reverse=True)

    cut = dates[len(dates) // 2]
    recent = asyncio.run(tools["get_sleep_nights"](since=cut))
    assert [r[0] for r in recent["rows"]] == [d for d in dates if d >= cut]
    assert recent["coverage"]["days_covered"] == len(recent["rows"]), "coverage must describe the rows returned"

    bad = asyncio.run(tools["get_sleep_nights"](since="2026-8-1"))
    assert bad["error"] == "invalid_since"

    theirs = asyncio.run(tools["get_sleep_nights"](partner=True))
    assert theirs["rows"] and theirs["rows"] != full["rows"][: len(theirs["rows"])]


def test_sleep_night_flags_show_every_night_get_metric_leaves_out() -> None:
    """An agent averaging the table's `asleep` column itself must see the same
    exclusions `get_metric` applies. Motion-inferred nights were visible only
    through `src`, and flags were exclusive, so a daytime stage-less night showed
    one of its two reasons (2026-09-25 code-map scan)."""

    from vaultbeat_mcp_local.mcp_server import _sleep_nights_table

    nights = [
        {"local_date": "2026-09-04", "motion_inferred": True},
        {"local_date": "2026-09-03", "daytime_main_sleep": True, "no_stage_detail": True},
        # Unworn implies no stages; saying both would be noise, not information.
        {"local_date": "2026-09-02", "is_in_bed_only": True, "no_stage_detail": True},
        {"local_date": "2026-09-01"},
    ]
    table = _sleep_nights_table({"nights": nights}, since=None)
    flags = [row[-1] for row in table["rows"]]
    assert flags == ["motion_inferred", "daytime,no_stages", "unworn", None]
    assert "motion_inferred" in table["legend"]["flag"]


def test_sleep_series_are_reachable_through_get_metric(monkeypatch: Any, tmp_path: Path) -> None:
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    names = ["sleep_minutes", "bedtime_minutes", "deep_sleep_minutes", "awakenings", "sleep_hr_mean"]
    out = asyncio.run(tools["get_metric"](series=names, days=14, aggregation="avg", granularity="week"))
    got = {m["series"]: m for m in out["metrics"]}
    assert set(got) == set(names)
    assert all("error" not in m for m in got.values()), got


def test_tools_reject_arguments_they_do_not_declare() -> None:
    """`partner=true` on a tool without that parameter, or the removed `owner=`,
    must fail loudly. The SDK used to drop them before the call, so the tool
    answered with the USER's records and nothing said the request was ignored."""
    from mcp.server.mcpserver import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError

    from vaultbeat_mcp_local.mcp_server import _forbid_unknown_arguments

    _forbid_unknown_arguments()
    server = MCPServer("t")

    @server.tool()
    async def get_food_log(limit: int = 90) -> dict[str, Any]:
        return {"limit": limit}

    async def call(arguments: dict[str, Any]) -> Any:
        return await server.call_tool("get_food_log", arguments)

    assert asyncio.run(call({"limit": 3})) is not None
    for extra in ({"partner": True}, {"partner": "true"}, {"owner": "partner"}, {"owner": "me"}):
        with pytest.raises(ToolError, match="Extra inputs are not permitted"):
            asyncio.run(call({"limit": 3, **extra}))

    # `partner=false` asks for what this tool returns anyway — the user's own
    # data — so it is dropped rather than refused (review R12 on #9).
    for own in ({"partner": False}, {"partner": "false"}):
        assert asyncio.run(call({"limit": 3, **own})) is not None

    # …and on a tool that HAS `partner`, false still reaches the tool.
    @server.tool()
    async def get_notes(partner: bool = True) -> dict[str, Any]:
        return {"partner": partner}

    reply = asyncio.run(server.call_tool("get_notes", {"partner": False}))
    assert '"partner":false' in str(reply).replace(" ", "")

    # A second call wraps the SDK's step, not the previous wrapper.
    _forbid_unknown_arguments()
    assert asyncio.run(call({"limit": 3, "partner": False})) is not None


def test_a_result_too_large_for_a_client_says_how_to_ask_for_less() -> None:
    from vaultbeat_mcp_local.mcp_server import MAX_RESULT_BYTES, _bounded

    small = {"days": [{"local_date": "2026-10-01"}]}
    assert _bounded(small, "get_food_log") is small

    huge = {"days": [{"note": "x" * 1000} for _ in range(MAX_RESULT_BYTES // 1000 + 5)]}
    answer = _bounded(huge, "get_food_log")
    assert answer["error"] == "result_too_large"
    assert answer["result_bytes"] > MAX_RESULT_BYTES
    assert "`limit`" in answer["message"]

    # Bytes, not characters: 3-byte UTF-8 text weighs three times as much as ASCII.
    cjk = {"note": "\u996d" * (MAX_RESULT_BYTES // 3 + 10)}
    assert _bounded(cjk, "get_notes")["error"] == "result_too_large"


def test_dict_results_go_out_as_compact_json() -> None:
    """The SDK's `indent=2` was half of a year of sleep nights on the wire."""
    from mcp.server.mcpserver import MCPServer

    from vaultbeat_mcp_local.mcp_server import _compact_tool_results

    _compact_tool_results()
    _compact_tool_results()  # idempotent: must not wrap the wrapper
    server = MCPServer("t")

    @server.tool()
    async def get_rows() -> dict[str, Any]:
        return {"columns": ["date", "value"], "rows": [["2026-10-01", 1.5], ["2026-10-02", 2.0]]}

    result = asyncio.run(server.call_tool("get_rows", {}))
    text = result.content[0].text
    assert "\n" not in text
    assert json.loads(text) == {"columns": ["date", "value"], "rows": [["2026-10-01", 1.5], ["2026-10-02", 2.0]]}


def test_get_food_log_drops_its_default_limit_when_given_a_window(monkeypatch: Any, tmp_path: Path) -> None:
    """Two weeks is the default page, but a `since`/`until` window is the bound
    the caller chose — cutting it to the newest 14 days would quietly answer a
    different question (GitHub #9)."""
    from vaultbeat_mcp_local.service import VaultbeatLocalService

    seen: list[dict[str, Any]] = []

    async def fake_food_summary(self: Any, **kwargs: Any) -> dict[str, Any]:
        seen.append(kwargs)
        return {"days": [{"local_date": "2026-08-01"}]}

    monkeypatch.setattr(VaultbeatLocalService, "food_summary", fake_food_summary)
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    asyncio.run(tools["get_food_log"]())
    asyncio.run(tools["get_food_log"](since="2026-07-01", until="2026-08-31"))
    asyncio.run(tools["get_food_log"](since="2026-07-01", limit=5))

    assert [(s["limit"], s["since"], s["until"]) for s in seen] == [
        (14, None, None),
        (None, "2026-07-01", "2026-08-31"),
        (5, "2026-07-01", None),
    ]


def _real_server(monkeypatch: Any, tmp_path: Path) -> Any:
    """The MCPServer `run_mcp_server` builds, with every real tool registered, not run."""
    from mcp.server.mcpserver import MCPServer

    built: dict[str, Any] = {}

    class CapturingServer(MCPServer):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            built["server"] = self

        def run(self, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
            return None

    monkeypatch.setattr("mcp.server.mcpserver.MCPServer", CapturingServer)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")
    return built["server"]


def _agent_sees(server: Any, tool: str, arguments: dict[str, Any]) -> tuple[bool, str]:
    """What an MCP client receives, through the SDK's own tools/call path.

    `server.call_tool` would bypass the conversion that matters here: it is the
    request handler, not the tool, that turns an exception into a result.
    """
    from mcp.client import Client

    async def call() -> Any:
        async with Client(server) as client:
            return await client.call_tool(tool, arguments)

    result = asyncio.run(call())
    return bool(result.is_error), " ".join(getattr(c, "text", "") for c in result.content)


def test_our_own_failures_reach_the_agent_with_their_reason(monkeypatch: Any, tmp_path: Path) -> None:
    """GitHub #88: the SDK drops the message of any exception that is not a
    ToolError, so our own locally-worded failures must be wrapped as ToolError
    to reach agents with their reason. (`VaultbeatTrialExpiredError` is now a
    non-error soft refusal card — see #129 tests in `test_trial_access.py`.)"""
    from vaultbeat_mcp_local.client import (
        VaultbeatCloudError,
        VaultbeatUnsupportedMetricError,
    )
    from vaultbeat_mcp_local.service import VaultbeatLocalService

    for raised in (
        VaultbeatUnsupportedMetricError("state_of_mind"),
        VaultbeatCloudError("Cloud request failed: HTTP 500 error=envelope_query_failed"),
    ):

        async def failing(self: Any, *args: Any, _raised: Exception = raised, **kwargs: Any) -> Any:
            raise _raised

        monkeypatch.setattr(VaultbeatLocalService, "notes_summary", failing)
        is_error, text = _agent_sees(_real_server(monkeypatch, tmp_path), "get_notes", {})
        assert is_error
        assert str(raised) and str(raised) in text, (type(raised).__name__, text)


def test_a_bug_still_reaches_the_agent_as_the_sdks_opaque_line(monkeypatch: Any, tmp_path: Path) -> None:
    """Only OUR exceptions carry text written for a person; a stray one (a bug,
    a library error) may hold anything, so it keeps the SDK's opaque line."""
    from vaultbeat_mcp_local.service import VaultbeatLocalService

    async def failing(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise KeyError("internal-detail-that-must-not-leak")

    monkeypatch.setattr(VaultbeatLocalService, "notes_summary", failing)
    is_error, text = _agent_sees(_real_server(monkeypatch, tmp_path), "get_notes", {})
    assert is_error
    assert "internal-detail-that-must-not-leak" not in text


def test_a_refused_mood_note_reaches_the_agent_with_the_tool_to_call(monkeypatch: Any, tmp_path: Path) -> None:
    """GitHub #92: the refusal exists to redirect the agent to `log_state_of_mind`.
    As a plain ValueError it arrived as "Error executing tool log_note" (measured
    2026-10-07), so the agent learned nothing and would likely retry. The real
    tool runs here: validation precedes every bind check, so an unbound server
    sees exactly what a bound one does."""

    server = _real_server(monkeypatch, tmp_path)
    for tool in ("log_note", "log_note_append"):
        is_error, text = _agent_sees(server, tool, {"text": "sleepy and mentally drained", "kind": "mood"})
        assert is_error
        assert "log_state_of_mind" in text and "Nothing was saved" in text, (tool, text)


def test_an_argument_refusal_reaches_the_agent_with_what_was_wrong(monkeypatch: Any, tmp_path: Path) -> None:
    """GitHub #88 (2026-10-09): the argument checks in service.py raised plain
    ValueErrors, so a wrong date or an unknown severity reached the agent as
    "Error executing tool X" and it could only guess. They now raise
    `VaultbeatArgumentRefusedError`, whose sentence quotes nothing but the caller's
    own argument. Validation runs before any bind check, so an unbound server sees
    what a bound one does."""

    server = _real_server(monkeypatch, tmp_path)
    is_error, text = _agent_sees(server, "log_symptom", {"symptom_type": "headache", "severity": "awful"})
    assert is_error
    assert "severity must be one of" in text and "'awful'" in text, text

    is_error, text = _agent_sees(server, "log_strength_entry", {"date": "2026-10-09", "exercises": []})
    assert is_error
    assert "exercises must be a non-empty list" in text, text

    # GitHub #183: malformed dates on every write tool surface cleanly instead
    # of bare 'Error executing tool <name>'.
    bad_date = "2026/12/23"
    for tool_name, args in (
        ("log_strength_entry", {"date": bad_date, "exercises": [{"name": "Squat", "sets": [{"weightKg": 60, "reps": 5}]}]}),
        ("log_strength_append", {"date": bad_date, "exercises": [{"name": "Bench", "sets": [{"weightKg": 40, "reps": 8}]}]}),
        ("log_food_entry", {"date": bad_date, "meals": [{"items": [{"food": "banana"}]}]}),
        ("log_food_append", {"date": bad_date, "meals": [{"items": [{"food": "apple"}]}]}),
        ("update_food_item", {"date": bad_date, "meal": "lunch", "item": "banana", "kcal": 100}),
        ("delete_food_item", {"date": bad_date, "meal": "lunch", "item": "banana"}),
        ("log_weight_entry", {"weight_kg": 70.0, "date": bad_date}),
        ("log_note", {"text": "note", "date": bad_date}),
        ("log_note_append", {"text": "line", "date": bad_date}),
    ):
        is_error, text = _agent_sees(server, tool_name, args)
        assert is_error, tool_name
        assert "date must be 'YYYY-MM-DD'" in text and bad_date in text, (tool_name, text)


def test_a_refused_weight_reaches_the_agent_with_what_to_turn_on(monkeypatch: Any, tmp_path: Path) -> None:
    """GitHub #46 + #88: the refusal is useless unless the agent can relay it."""
    from vaultbeat_mcp_local.client import VaultbeatWeightNeedsAppleHealthError
    from vaultbeat_mcp_local.service import VaultbeatLocalService

    async def refused(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise VaultbeatWeightNeedsAppleHealthError()

    monkeypatch.setattr(VaultbeatLocalService, "log_weight_entry", refused)
    is_error, text = _agent_sees(_real_server(monkeypatch, tmp_path), "log_weight_entry", {"weight_kg": 70.0})
    assert is_error
    assert "Allow AI to update Apple Health" in text and "Nothing was saved" in text


def test_config_errors_reach_the_agent_with_rebind_and_pairing_guidance(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """GitHub #180: ConfigError (missing owner_device_id, unpaired server,
    VAULTBEAT_DEMO startup drift) must reach agents as ToolError with its local
    guidance instead of the SDK's bare 'Error executing tool <name>', while a
    plain RuntimeError stays opaque."""
    from vaultbeat_mcp_local.crypto import generate_x25519_keypair
    from vaultbeat_mcp_local.service import VaultbeatLocalService
    from vaultbeat_mcp_local.store import LocalServerConfig

    # 1. Unpaired server: `get_notes` must surface PAIRING_GUIDANCE.
    unbound_dir = tmp_path / "unbound"
    unbound_dir.mkdir()
    unbound_server = _real_server(monkeypatch, unbound_dir)
    is_error, text = _agent_sees(unbound_server, "get_notes", {})
    assert is_error
    assert "uvx vaultbeat-apple-health@latest bind" in text and "VAULTBEAT_DEMO=1" in text, text
    assert text != "Error executing tool get_notes", text

    # 2. Bound without owner_device_id: all 17 mutating MCP write tools
    # (14 service write methods consolidated through `_require_agent_write_config()`)
    # must surface the re-pair command.
    legacy_dir = tmp_path / "legacy"
    legacy_dir.mkdir()
    priv_b64, pub_b64 = generate_x25519_keypair()
    _owner_priv, owner_pub_b64 = generate_x25519_keypair()
    ConfigStore(legacy_dir / "config.json").save(
        LocalServerConfig(
            server_name="test-server",
            api_base_url="https://api.vaultbeat.app/functions/v1",
            private_key_base64=priv_b64,
            public_key_base64=pub_b64,
            server_id="srv-1",
            server_token="tok-1",
            owner_user_id="aaaa1111-0000-0000-0000-000000000001",
            owner_public_key_base64=owner_pub_b64,
            owner_device_id=None,
        )
    )
    legacy_server = _real_server(monkeypatch, legacy_dir)
    write_cases = [
        ("log_symptom", {"symptom_type": "headache", "severity": "mild"}),
        ("update_symptom", {"entry_id": "symptom-00000000000000000000000000000001", "severity": "moderate"}),
        ("delete_symptom", {"entry_id": "symptom-00000000000000000000000000000001"}),
        ("log_food_entry", {"date": "2026-12-23", "meals": [{"items": [{"food": "banana"}]}]}),
        ("log_food_append", {"date": "2026-12-23", "meals": [{"items": [{"food": "apple"}]}]}),
        ("log_food_batch", {"entries": [{"date": "2026-12-23", "meals": [{"items": [{"food": "egg"}]}]}]}),
        ("update_food_item", {"date": "2026-12-23", "meal": "lunch", "item": "banana", "kcal": 100}),
        ("delete_food_item", {"date": "2026-12-23", "meal": "lunch", "item": "banana"}),
        (
            "log_strength_entry",
            {
                "date": "2026-12-23",
                "exercises": [{"name": "Squat", "sets": [{"weightKg": 60, "reps": 5}]}],
            },
        ),
        (
            "log_strength_append",
            {
                "date": "2026-12-23",
                "exercises": [{"name": "Bench", "sets": [{"weightKg": 40, "reps": 8}]}],
            },
        ),
        ("log_weight_entry", {"weight_kg": 70.0}),
        ("log_note", {"text": "felt tired after travel"}),
        ("log_note_append", {"text": "second line"}),
        ("log_state_of_mind", {"valence": -0.3}),
        ("delete_state_of_mind", {"entry_id": "state_of_mind-00000000000000000000000000000001"}),
        ("log_sexual_activity", {"activity_type": "intercourse"}),
        ("delete_sexual_activity", {"entry_id": "sexual_activity-00000000000000000000000000000001"}),
    ]
    for tool_name, args in write_cases:
        is_error, text = _agent_sees(legacy_server, tool_name, args)
        assert is_error, tool_name
        assert "missing owner identity/device" in text, (tool_name, text)
        assert "uvx vaultbeat-apple-health@latest bind" in text, (tool_name, text)

    # 3. VAULTBEAT_DEMO flipped after startup: refusal reaches the agent intact.
    drift_dir = tmp_path / "drift"
    drift_dir.mkdir()
    monkeypatch.delenv("VAULTBEAT_DEMO", raising=False)
    drift_server = _real_server(monkeypatch, drift_dir)
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    is_error, text = _agent_sees(drift_server, "get_notes", {})
    assert is_error
    assert "VAULTBEAT_DEMO" in text and "Restart the server" in text, text
    monkeypatch.delenv("VAULTBEAT_DEMO", raising=False)

    # 4. A bare RuntimeError (not ConfigError) still stays opaque to the agent.
    async def bare_runtime(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("internal-runtime-secret-must-not-leak")

    monkeypatch.setattr(VaultbeatLocalService, "notes_summary", bare_runtime)
    is_error, text = _agent_sees(unbound_server, "get_notes", {})
    assert is_error
    assert text == "Error executing tool get_notes", text
    assert "internal-runtime-secret-must-not-leak" not in text


# ── Partner sharing for get_workouts, get_intraday, and get_metric (#149) ───


def _bound_store(tmp_path: Path, *, owner_user_id: str | None) -> ConfigStore:
    from vaultbeat_mcp_local.crypto import generate_x25519_keypair
    from vaultbeat_mcp_local.store import LocalServerConfig

    priv_b64, pub_b64 = generate_x25519_keypair()
    store = ConfigStore(tmp_path / "config.json")
    store.save(
        LocalServerConfig(
            server_name="test-server",
            api_base_url="https://api.vaultbeat.app/functions/v1",
            private_key_base64=priv_b64,
            public_key_base64=pub_b64,
            server_id="srv-1",
            server_token="tok-1",
            owner_user_id=owner_user_id,
        )
    )
    return store


def _workout_rec(
    env_id: str,
    *,
    owner: str | None,
    activity: str,
    start: str,
    duration_s: float,
) -> Any:
    from vaultbeat_mcp_local.service import DecryptedRecord

    return DecryptedRecord(
        envelope_id=env_id,
        blob_id=f"workout-{env_id}",
        metric_type="workout",
        created_at=start,
        owner_user_id=owner,
        payload={
            "workoutID": f"workout-{env_id}",
            "activityType": activity,
            "startDate": start,
            "endDate": start,
            "durationSeconds": duration_s,
            "activeKcal": 250.0,
            "distanceMeters": 3000.0,
        },
    )


def _hrv_hourly_rec(
    env_id: str, *, owner: str | None, date_iso: str, avg_sdnn: float, samples: int = 3
) -> Any:
    from vaultbeat_mcp_local.service import DecryptedRecord

    return DecryptedRecord(
        envelope_id=env_id,
        blob_id=f"hrv-hourly-{env_id}",
        metric_type="hrv_hourly",
        created_at=date_iso,
        owner_user_id=owner,
        payload={
            "hourID": f"hrv-hourly-{env_id}",
            "hourStartDate": date_iso,
            "avgSdnnMilliseconds": avg_sdnn,
            "sampleCount": samples,
        },
    )


def _hrv_raw_rec(env_id: str, *, owner: str | None, date_iso: str, sdnn: float) -> Any:
    from vaultbeat_mcp_local.service import DecryptedRecord

    return DecryptedRecord(
        envelope_id=env_id,
        blob_id=f"hrv-{env_id}",
        metric_type="hrv",
        created_at=date_iso,
        owner_user_id=owner,
        payload={
            "dayID": f"hrv-{env_id}",
            "dayStartDate": date_iso,
            "sdnnMilliseconds": sdnn,
        },
    )


def test_get_workouts_partner_isolation_and_empty_hint(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """`get_workouts(partner=True)` returns ONLY partner workouts, excludes self
    and unattributed rows, and attaches `PARTNER_EMPTY_HINT` when empty."""
    from vaultbeat_mcp_local.service import PARTNER_EMPTY_HINT, VaultbeatLocalService

    me_id = "aaaa1111-0000-0000-0000-000000000001"
    partner_id = "bbbb2222-0000-0000-0000-000000000002"
    pool: list[Any] = [
        _workout_rec("self-1", owner=me_id.upper(), activity="Running", start="2026-12-05T08:00:00Z", duration_s=1800),
        _workout_rec("partner-1", owner=partner_id, activity="Yoga", start="2026-12-05T09:00:00Z", duration_s=3600),
        _workout_rec("orphan-1", owner=None, activity="Cycling", start="2026-12-04T09:00:00Z", duration_s=2400),
    ]

    async def fake_records(
        self: Any, metric_type: str, *, limit: int | None = None, fresh: bool = False
    ) -> tuple[list[Any], list[str]]:
        return (list(pool) if metric_type == "workout" else [], [])

    monkeypatch.setattr(VaultbeatLocalService, "_records_for_metric", fake_records)
    tools = _capture_tools(monkeypatch)
    run_mcp_server(_bound_store(tmp_path, owner_user_id=me_id), transport="stdio")

    mine = asyncio.run(tools["get_workouts"]())
    assert [w["activity_type"] for w in mine["workouts"]] == ["Running"]
    assert mine["count"] == 1
    assert mine["total_duration_hours"] == 0.5
    assert "partner_note" not in mine
    assert "mixed_owners" not in mine

    theirs = asyncio.run(tools["get_workouts"](partner=True))
    assert [w["activity_type"] for w in theirs["workouts"]] == ["Yoga"]
    assert all(w["owner_user_id"] == partner_id for w in theirs["workouts"])
    assert theirs["count"] == 1
    assert theirs["total_duration_hours"] == 1.0
    assert theirs["coverage"]["days_covered"] == 1
    assert "partner_note" not in theirs
    assert "mixed_owners" not in theirs

    # When only self has workouts, partner=True returns empty + PARTNER_EMPTY_HINT
    # and NEVER leaks self workouts.
    pool[:] = [
        _workout_rec("self-1", owner=me_id, activity="Running", start="2026-12-05T08:00:00Z", duration_s=1800),
        _workout_rec("orphan-1", owner=None, activity="Cycling", start="2026-12-04T09:00:00Z", duration_s=2400),
    ]
    empty_partner = asyncio.run(tools["get_workouts"](partner=True))
    assert empty_partner["workouts"] == []
    assert empty_partner["count"] == 0
    assert empty_partner["total_duration_hours"] == 0.0
    assert empty_partner["coverage"]["days_covered"] == 0
    assert empty_partner["partner_note"] == PARTNER_EMPTY_HINT

    # Own empty read never attaches partner_note.
    pool.clear()
    empty_self = asyncio.run(tools["get_workouts"]())
    assert empty_self["workouts"] == []
    assert "partner_note" not in empty_self


def test_get_intraday_partner_isolation_fallback_and_empty_hint(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """`get_intraday(partner=True)` isolates hourly + raw HRV strictly by owner,
    falls back to partner raw HRV without leaking self hourly HRV, and attaches
    `PARTNER_EMPTY_HINT` when partner has neither."""
    from vaultbeat_mcp_local.service import PARTNER_EMPTY_HINT, VaultbeatLocalService

    me_id = "aaaa1111-0000-0000-0000-000000000001"
    partner_id = "bbbb2222-0000-0000-0000-000000000002"
    hourly_pool: list[Any] = [
        _hrv_hourly_rec("self-h", owner=me_id.upper(), date_iso="2026-12-05T02:00:00Z", avg_sdnn=71.0),
        _hrv_hourly_rec("part-h", owner=partner_id, date_iso="2026-12-05T03:00:00Z", avg_sdnn=44.5),
        _hrv_hourly_rec("orph-h", owner=None, date_iso="2026-12-05T04:00:00Z", avg_sdnn=99.0),
    ]
    raw_pool: list[Any] = [
        _hrv_raw_rec("self-r", owner=me_id, date_iso="2026-12-05T02:15:00Z", sdnn=72.0),
        _hrv_raw_rec("part-r", owner=partner_id, date_iso="2026-12-05T03:15:00Z", sdnn=46.0),
        _hrv_raw_rec("orph-r", owner=None, date_iso="2026-12-05T04:15:00Z", sdnn=98.0),
    ]

    async def fake_records(
        self: Any, metric_type: str, *, limit: int | None = None, fresh: bool = False
    ) -> tuple[list[Any], list[str]]:
        if metric_type == "hrv_hourly":
            return list(hourly_pool), []
        if metric_type == "hrv":
            return list(raw_pool), []
        return [], []

    monkeypatch.setattr(VaultbeatLocalService, "_records_for_metric", fake_records)
    tools = _capture_tools(monkeypatch)
    run_mcp_server(_bound_store(tmp_path, owner_user_id=me_id), transport="stdio")

    # 1. Both owners present: hourly & raw isolate cleanly.
    self_hourly = asyncio.run(tools["get_intraday"]())
    assert self_hourly["owner_user_id"] == me_id.upper()
    assert self_hourly["average_sdnn_ms"] == 71.0
    assert self_hourly["count"] == 1
    assert "partner_note" not in self_hourly

    partner_hourly = asyncio.run(tools["get_intraday"](partner=True))
    assert partner_hourly["owner_user_id"] == partner_id
    assert partner_hourly["average_sdnn_ms"] == 44.5
    assert partner_hourly["count"] == 1
    assert "partner_note" not in partner_hourly
    assert "mixed_owners" not in partner_hourly

    partner_raw = asyncio.run(tools["get_intraday"](granularity="raw", partner=True))
    assert partner_raw["owner_user_id"] == partner_id
    assert partner_raw["average_sdnn_ms"] == 46.0
    assert partner_raw["count"] == 1

    # 2. Partner has ONLY raw HRV while self has hourly HRV: partner=True must
    # NOT return self hourly; it must fall back to partner's raw HRV.
    hourly_pool[:] = [
        _hrv_hourly_rec("self-h", owner=me_id, date_iso="2026-12-05T02:00:00Z", avg_sdnn=71.0),
    ]
    partner_fallback = asyncio.run(tools["get_intraday"](partner=True))
    assert partner_fallback["owner_user_id"] == partner_id
    assert partner_fallback["granularity"] == "raw"
    assert partner_fallback["average_sdnn_ms"] == 46.0
    assert "your partner" in partner_fallback["granularity_note"]
    assert "partner_note" not in partner_fallback

    # 3. Partner has NEITHER hourly NOR raw while self has both: empty + PARTNER_EMPTY_HINT.
    raw_pool[:] = [
        _hrv_raw_rec("self-r", owner=me_id, date_iso="2026-12-05T02:15:00Z", sdnn=72.0),
    ]
    for gran in ("hourly", "raw"):
        empty_partner = asyncio.run(tools["get_intraday"](granularity=gran, partner=True))
        assert empty_partner["rows"] == []
        assert empty_partner["count"] == 0
        assert empty_partner["average_sdnn_ms"] is None
        assert empty_partner["coverage"]["days_covered"] == 0
        assert empty_partner["partner_note"] == PARTNER_EMPTY_HINT
        assert "owner_user_id" not in empty_partner

    # 4. Invalid series/granularity error does not attach bogus partner_note.
    bad = asyncio.run(tools["get_intraday"](series="steps", partner=True))
    assert bad["error"] == "unknown_intraday_series"
    assert "partner_note" not in bad and "owner_unknown" not in bad


def test_legacy_binding_warns_on_partner_workouts_and_intraday(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """A pre-2026 binding without `owner_user_id` must never silently present
    self workouts or mixed HRV rows as a single person."""
    from vaultbeat_mcp_local.service import VaultbeatLocalService

    me_id = "aaaa1111-0000-0000-0000-000000000001"
    partner_id = "bbbb2222-0000-0000-0000-000000000002"
    workouts_pool = [
        _workout_rec("self-1", owner=me_id, activity="Running", start="2026-12-05T08:00:00Z", duration_s=1800),
    ]
    hourly_pool = [
        _hrv_hourly_rec("self-h", owner=me_id, date_iso="2026-12-05T02:00:00Z", avg_sdnn=71.0),
        _hrv_hourly_rec("part-h", owner=partner_id, date_iso="2026-12-05T03:00:00Z", avg_sdnn=44.5),
    ]

    async def fake_records(
        self: Any, metric_type: str, *, limit: int | None = None, fresh: bool = False
    ) -> tuple[list[Any], list[str]]:
        if metric_type == "workout":
            return list(workouts_pool), []
        if metric_type == "hrv_hourly":
            return list(hourly_pool), []
        return [], []

    monkeypatch.setattr(VaultbeatLocalService, "_records_for_metric", fake_records)
    tools = _capture_tools(monkeypatch)
    run_mcp_server(_bound_store(tmp_path, owner_user_id=None), transport="stdio")

    # Single-owner cache with partner=True: _attach_owner_guard cannot fire,
    # so _owner_unknown_note must warn that partner=True was ignored.
    w_res = asyncio.run(tools["get_workouts"](partner=True))
    assert w_res["owner_unknown"] is True
    assert "ignored" in w_res["warning"]

    # Mixed-owner HRV table: must carry mixed_owners + owner_unknown AND must
    # NOT stamp a single top-level owner_user_id (keeps owner_user_id per row).
    h_res = asyncio.run(tools["get_intraday"](partner=True))
    assert h_res["mixed_owners"] is True
    assert h_res["owner_unknown"] is True
    assert "owner_user_id" not in h_res
    assert "owner_user_id" in h_res["columns"]
    owner_col = h_res["columns"].index("owner_user_id")
    assert {row[owner_col] for row in h_res["rows"]} == {me_id, partner_id}

    # Error responses on legacy bindings must stay clean (no owner_unknown).
    err_res = asyncio.run(tools["get_intraday"](granularity="bad", partner=True))
    assert err_res["error"] == "invalid_granularity"
    assert "owner_unknown" not in err_res and "warning" not in err_res


def test_partner_docstrings_and_prompt_do_not_claim_stale_exclusions(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """Regression guard for #149 partner-sharing docstrings and prompts."""
    from vaultbeat_mcp_local.prompts import PROMPTS

    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    metric_doc = (tools["get_metric"].__doc__ or "").lower()
    assert "only sleep, water" not in metric_doc
    assert "every other series comes back empty" not in metric_doc
    assert "wrist" in metric_doc and "list_metric_series" in metric_doc and "vaultbeat_doctor" in metric_doc

    for name in ("get_workouts", "get_intraday"):
        doc = (tools[name].__doc__ or "").lower()
        assert "never shared" not in doc, name
        assert "partner=true" in doc and "vaultbeat_doctor" in doc, name

    # get_user_profile really IS own-devices-only (HealthProfileSyncExecutor.swift).
    assert "never shared" in (tools["get_user_profile"].__doc__ or "").lower()

    check_in = next(p for p in PROMPTS if p.name == "partner_check_in")
    assert "those are what a partner can share" not in check_in.template.lower()
    assert "list_metric_series(partner=true)" in check_in.template


def test_select_owner_and_person_owner_fail_closed_on_blank_id(tmp_path: Path) -> None:
    """Whitespace or bare `!` must never invert owner filtering into a self leak."""
    from types import SimpleNamespace

    from vaultbeat_mcp_local.service import VaultbeatLocalService, _select_owner

    rows = [SimpleNamespace(owner_user_id="aaaa1111"), SimpleNamespace(owner_user_id="bbbb2222")]
    assert _select_owner(rows, "!") == []
    assert _select_owner(rows, "!   ") == []
    assert _select_owner(rows, "   ") == []

    svc = VaultbeatLocalService(_bound_store(tmp_path, owner_user_id="   "))
    assert svc.person_owner() is None
    assert svc.person_owner(partner=True) is None


def test_wrist_readings_for_owner_matches_partner_past_120_other_owner_blobs(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """`menstrual_cycle_summary(owner=!me)` must not drop partner wrist temp
    readings behind a pre-filter `limit=120` or UUID case mismatch (#149)."""
    from vaultbeat_mcp_local.service import DecryptedRecord, VaultbeatLocalService

    me_id = "aaaa1111-0000-0000-0000-000000000001"
    partner_id = "bbbb2222-0000-0000-0000-000000000002"
    seen_limits: list[int | None] = []

    wrist_records = [
        DecryptedRecord(
            envelope_id=f"me-{i}",
            blob_id=f"wt-me-{i}",
            metric_type="wrist_temp",
            created_at=f"2026-12-05T00:{i % 60:02d}:00Z",
            owner_user_id=me_id,
            payload={"dayID": f"me-{i}", "dayStartDate": "2026-12-05T06:00:00Z", "temperatureDeltaCelsius": 0.1},
        )
        for i in range(130)
    ] + [
        DecryptedRecord(
            envelope_id="partner-wt-1",
            blob_id="wt-partner-1",
            metric_type="wrist_temp",
            created_at="2026-11-01T06:00:00Z",
            owner_user_id=partner_id.upper(),
            payload={"dayID": "p-1", "dayStartDate": "2026-11-01T06:00:00Z", "temperatureDeltaCelsius": 36.4},
        )
    ]

    async def fake_records(
        self: Any, metric_type: str, *, limit: int | None = None, fresh: bool = False
    ) -> tuple[list[Any], list[str]]:
        if metric_type == "wrist_temp":
            seen_limits.append(limit)
            return (wrist_records[:limit] if limit is not None else list(wrist_records)), []
        return [], []

    monkeypatch.setattr(VaultbeatLocalService, "_records_for_metric", fake_records)
    svc = VaultbeatLocalService(_bound_store(tmp_path, owner_user_id=me_id))
    errors: list[str] = []
    readings = asyncio.run(svc._wrist_readings_for_owner({partner_id}, errors))
    assert seen_limits == [None]
    assert readings is not None and len(readings) == 1 and readings[0][1] == 36.4
    assert errors == []


def test_real_mcp_schema_accepts_partner_on_workouts_and_intraday_only(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """Through the real MCP SDK schema validation, `partner=True` is accepted by
    `get_workouts` and `get_intraday` (returning demo partner fixtures cleanly)
    and still rejected by `get_user_profile`."""
    from vaultbeat_mcp_local.demo import DEMO_PARTNER_ID
    from vaultbeat_mcp_local.service import PARTNER_EMPTY_HINT

    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    server = _real_server(monkeypatch, tmp_path)

    for tool_name in ("get_workouts", "get_intraday"):
        is_error, text = _agent_sees(server, tool_name, {"partner": True})
        assert not is_error, (tool_name, text)
        payload = json.loads(text)
        assert payload["coverage"]["days_covered"] > 0
        if tool_name == "get_intraday":
            assert payload["owner_user_id"] == DEMO_PARTNER_ID
        else:
            assert all(w["owner_user_id"] == DEMO_PARTNER_ID for w in payload["workouts"])

    # Empty partner series still carry PARTNER_EMPTY_HINT (e.g. vo2max trend).
    is_error, text = _agent_sees(server, "get_metric_trend", {"series": "vo2max", "partner": True})
    assert not is_error, text
    trend_payload = json.loads(text)
    assert trend_payload["partner_note"] == PARTNER_EMPTY_HINT

    is_error, text = _agent_sees(server, "get_user_profile", {"partner": True})
    assert is_error
    assert "Extra inputs are not permitted" in text
