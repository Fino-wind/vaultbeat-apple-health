"""Usage telemetry for the MCP server → PostHog.

WHY IT EXISTS. Until this module the only observable trace of an agent using
Vaultbeat was an edge-function log line per sync: which account pulled data,
never which tool, from which client, or whether it failed. The one question
the business turns on — "do paying users actually use the MCP, and where does
it break for them" — had no data at all (any user-visible failure must emit
a telemetry event).

WHAT IT MAY SEND — the same telemetry privacy red line as the iOS app,
restated because this code runs on the user's own machine:

  ✅ tool name · ok / error · error CLASS name · our own short error codes
     (`mixed_owners`, `invalid_aggregation` — constants we wrote, never text)
     · duration bucket · whether `partner` was set · client product name and
     version (e.g. "claude-code") · protocol version · package / SDK version ·
     OS family.
  ❌ tool ARGUMENTS and RESULTS of any kind · exception messages (they can
     quote user input) · hostnames, paths, locale, timezone · any id except
     the Supabase account id this machine was paired to — the same
     `distinct_id` the iOS app already uses, so MCP usage lands on the person
     who pays, and nothing new identifies anyone.

OFF when: `VAULTBEAT_TELEMETRY` is 0/false/off/no · `DO_NOT_TRACK` is set to a
truthy value (the community convention) · demo mode · the machine is not
paired (no account id — there is nothing honest to attribute an event to, and
minting an install id would be a new identifier needing its own argument) ·
running under pytest.

HOW IT MUST BEHAVE. It is observation, never a dependency: events go through a
bounded in-memory queue drained by a daemon thread, every failure is
swallowed, a full queue drops events rather than blocking, and nothing is
ever written to stdout — on the stdio transport stdout IS the protocol, and a
stray byte there corrupts the session.
"""

from __future__ import annotations

import atexit
import contextvars
import os
import platform
import queue
import re
import sys
import threading
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from vaultbeat_mcp_local import __version__

#: Public client key of the Vaultbeat PostHog project (234261) — the same one
#: compiled into the iOS app. `phc_` keys are write-only ingestion keys that
#: ship in every client by design; this is not a secret.
POSTHOG_KEY = "phc_rhMivZUSTSmK6XEsJz3CF8MHuCsp6RfhoB5TzM7jjRSG"
#: EU region, matching the iOS app (GDPR compliance).
POSTHOG_BATCH_URL = "https://eu.i.posthog.com/batch/"

OPT_OUT_ENV = "VAULTBEAT_TELEMETRY"
_FALSY = {"0", "false", "off", "no"}
_ERROR_CODE = re.compile(r"^[a-z][a-z0-9_]{0,48}$")
_ERROR_TYPE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_CAMEL_BOUNDARY_1 = re.compile(r"(.)([A-Z][a-z]+)")
_CAMEL_BOUNDARY_2 = re.compile(r"([a-z0-9])([A-Z])")
_VALIDATION_ERROR_RE = re.compile(r"\bvalidation errors? for\b", re.IGNORECASE)
_QUEUE_MAX = 500
ANONYMOUS_BIND_DISTINCT_ID = "anonymous-cli-bind"
_BIND_CLI_STAGES = frozenset({"code_printed", "bound", "timeout", "cancelled", "failed"})
_BIND_FAILURE_PHASES = frozenset({"startup", "start_binding", "poll", "post_bind"})
_BIND_CLI_THREADS_LOCK = threading.Lock()
_BIND_CLI_THREADS: list[threading.Thread] = []

# Per-call mutable slot bridging tool wrappers (including sync tools run via
# `anyio.to_thread.run_sync`, which shares the copied ContextVar binding to the
# same dict instance) back to `PostHogMiddleware` before MCP SDK 2.x converts
# exceptions into opaque `isError=True` results without `structuredContent`.
_TOOL_ERROR_SLOT: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "vaultbeat_mcp_tool_error_slot",
    default=None,
)

# Known exception subclasses mapped to concise, privacy-safe error codes.
_EXCEPTION_ERROR_CODES: dict[str, str] = {
    "VaultbeatTrialExpiredError": "trial_expired",
    "VaultbeatBlobOwnerConflictError": "blob_owner_conflict",
    "VaultbeatRecordNotAgentWritableError": "envelope_recipients_not_coverable",
    "VaultbeatUnsupportedMetricError": "unsupported_metric",
    "VaultbeatWeightNeedsAppleHealthError": "weight_needs_apple_health",
    "VaultbeatDekMismatchError": "dek_mismatch",
    "VaultbeatEnvelopeNotForMeError": "envelope_not_for_me",
    "VaultbeatCryptoError": "crypto_error",
    "ValidationError": "invalid_arguments",
    "NoKeyringError": "keyring_unavailable",
    "KeyringError": "keyring_error",
    "PasswordSetError": "keyring_error",
    "PasswordDeleteError": "keyring_error",
    "InitError": "keyring_error",
    "ReadTimeout": "read_timeout",
    "ConnectTimeout": "connect_timeout",
    "WriteTimeout": "write_timeout",
    "PoolTimeout": "pool_timeout",
    "TimeoutException": "timeout",
    "TimeoutError": "timeout",
    "ProxyError": "proxy_error",
    "ConnectError": "connect_error",
    "ReadError": "network_read_error",
    "RemoteProtocolError": "protocol_error",
    "NetworkError": "network_error",
}

# Cause-class mapping when `VaultbeatCloudError` wraps a transport failure
# without an HTTP status_code or structured server code.
_CLOUD_CAUSE_ERROR_CODES: dict[str, str] = {
    "ProxyError": "cloud_proxy_error",
    "ConnectError": "cloud_connect_error",
    "ReadError": "cloud_read_error",
    "RemoteProtocolError": "cloud_protocol_error",
    "NetworkError": "cloud_network_error",
    "ReadTimeout": "cloud_timeout",
    "ConnectTimeout": "cloud_timeout",
    "WriteTimeout": "cloud_timeout",
    "PoolTimeout": "cloud_timeout",
    "TimeoutException": "cloud_timeout",
    "TimeoutError": "cloud_timeout",
}


def telemetry_opt_out_reason() -> str | None:
    """The person's own opt-out, or None. Also honoured by `bind --setup-code`'s
    report, which sends no machine facts when it is set."""

    if os.environ.get(OPT_OUT_ENV, "").strip().lower() in _FALSY:
        return f"{OPT_OUT_ENV} is off"
    dnt = os.environ.get("DO_NOT_TRACK", "").strip().lower()
    if dnt and dnt not in _FALSY:
        return "DO_NOT_TRACK is set"
    return None


def telemetry_disabled_reason(*, demo: bool) -> str | None:
    """Why telemetry is off, or None when it is on."""

    if (reason := telemetry_opt_out_reason()) is not None:
        return reason
    if demo:
        return "demo mode"
    if "pytest" in sys.modules or os.environ.get("PYTEST_CURRENT_TEST"):
        return "running under pytest"
    return None


def duration_bucket(ms: float) -> str:
    if ms < 200:
        return "<200ms"
    if ms < 1000:
        return "200-1000ms"
    if ms < 3000:
        return "1-3s"
    if ms < 10000:
        return "3-10s"
    return ">10s"


class _Sender:
    """Bounded queue + one daemon thread POSTing batches. Never raises."""

    def __init__(self, post: Callable[[list[dict[str, Any]]], None] | None = None) -> None:
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=_QUEUE_MAX)
        self._post = post or _http_post
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._idle = threading.Event()  # set = there is work in the queue
        self._inflight = False

    def put(self, event: dict[str, Any]) -> None:
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            return
        with self._lock:
            self._idle.set()
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, name="vaultbeat-telemetry", daemon=True)
                self._thread.start()
                atexit.register(self.flush, 2.0)

    def _drain(self) -> list[dict[str, Any]]:
        batch: list[dict[str, Any]] = []
        while len(batch) < 50:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def _send(self, batch: list[dict[str, Any]]) -> None:
        if not batch:
            return
        try:
            self._post(batch)
        except Exception:  # noqa: BLE001, S110 — observation must never break the server
            pass

    def _run(self) -> None:
        # 🔴 No "wait a second to batch" here, and the in-flight flag is set
        # BEFORE the event leaves the queue. The first version slept 1s holding
        # an event it had already taken out of the queue; when the client
        # disconnected, `flush` at exit found an empty queue and returned, the
        # daemon thread died mid-sleep, and the LAST call of every session was
        # lost — measured 2026-09-23 against PostHog: two sessions, both ending
        # in `vaultbeat_doctor`, neither doctor call arrived. The last call is
        # disproportionately the one that failed, i.e. the one worth having.
        while True:
            self._idle.wait()
            with self._lock:
                self._inflight = True
                batch = self._drain()
            try:
                self._send(batch)
            finally:
                with self._lock:
                    self._inflight = False
                    if self._queue.empty():
                        self._idle.clear()

    def flush(self, timeout: float = 2.0) -> None:
        """Send what is queued, and wait for a send already in flight, within *timeout*."""

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                busy = self._inflight
                batch = [] if busy else self._drain()
            if batch:
                self._send(batch)
            elif not busy:
                return
            else:
                time.sleep(0.05)


DEBUG_ENV = "VAULTBEAT_TELEMETRY_DEBUG"


def _http_post(batch: list[dict[str, Any]]) -> None:
    import httpx

    # Transparency switch: every event is printed to STDERR before it is sent,
    # so anyone can see exactly what leaves their machine. Never stdout — on
    # the stdio transport that is the protocol stream.
    debug = os.environ.get(DEBUG_ENV, "").strip().lower() not in ("", *_FALSY)
    if debug:
        import json

        for event in batch:
            print(f"[vaultbeat telemetry] {json.dumps(event, ensure_ascii=False)}", file=sys.stderr, flush=True)
    response = httpx.post(POSTHOG_BATCH_URL, json={"api_key": POSTHOG_KEY, "batch": batch}, timeout=3.0)
    if debug:
        print(f"[vaultbeat telemetry] -> HTTP {response.status_code}", file=sys.stderr, flush=True)


class Telemetry:
    """Builds whitelisted events and hands them to the sender."""

    def __init__(
        self,
        *,
        account_id: Callable[[], str | None],
        demo: bool,
        transport: str,
        sender: _Sender | None = None,
    ) -> None:
        self._account_id = account_id
        self._disabled = telemetry_disabled_reason(demo=demo)
        self._sender = sender or _Sender()
        self._base = {
            "app": "vaultbeat-mcp",
            "surface": "mcp",
            "$lib": "vaultbeat-mcp",
            "mcp_package_version": __version__,
            "mcp_sdk_version": _sdk_version(),
            "transport": transport,
            "os": platform.system().lower(),
        }

    @property
    def enabled(self) -> bool:
        return self._disabled is None

    def capture(self, event: str, properties: dict[str, Any]) -> None:
        if self._disabled is not None:
            return
        try:
            distinct_id = self._account_id()
        except Exception:  # noqa: BLE001
            return
        if not distinct_id:
            return
        self._sender.put(
            {
                "event": event,
                "distinct_id": distinct_id,
                "timestamp": datetime.now(UTC).isoformat(),
                "properties": {**self._base, **properties},
            }
        )


def _sdk_version() -> str:
    try:
        from importlib.metadata import version

        return version("mcp")
    except Exception:  # noqa: BLE001
        return "unknown"


def _client_properties(ctx: Any) -> dict[str, Any]:
    """Client product name/version and protocol version, when the SDK has them.

    On `initialize` the session does not hold the client info yet (the handler
    that stores it runs inside `call_next`), so it is read from the request's
    own `clientInfo` — the first version read the session and every
    `mcp_client_connected` arrived without a name.
    """

    props: dict[str, Any] = {}
    try:
        props["protocol_version"] = str(ctx.protocol_version)
    except Exception:  # noqa: BLE001, S110 — best-effort property probe
        pass
    name = version = None
    try:
        raw = ctx.params.get("clientInfo") if isinstance(ctx.params, Mapping) else None
        if isinstance(raw, Mapping):
            name, version = raw.get("name"), raw.get("version")
        else:
            params = ctx.session.client_params
            info = getattr(params, "client_info", None) if params is not None else None
            if info is not None:
                name, version = getattr(info, "name", None), getattr(info, "version", None)
    except Exception:  # noqa: BLE001, S110 — best-effort property probe
        pass
    if name:
        props["client_name"] = str(name)[:64]
    if version:
        props["client_version"] = str(version)[:32]
    return props


def _camel_to_snake_code(name: str) -> str:
    """Convert a Python exception class name to a safe identifier error_code."""
    step1 = _CAMEL_BOUNDARY_1.sub(r"\1_\2", name)
    snake = _CAMEL_BOUNDARY_2.sub(r"\1_\2", step1).lower()
    snake = re.sub(r"[^a-z0-9_]+", "_", snake).strip("_")[:49].rstrip("_")
    return snake if _ERROR_CODE.match(snake) else "unexpected_error"


def classify_exception_for_telemetry(error: BaseException) -> dict[str, str]:
    """Derive safe, non-PII `error_code` and `error_type` from an exception.

    Never reads exception messages, args, tracebacks, or user inputs — only the
    exception's class name and vetted structured attributes (`.code` / `.status_code`).
    """
    class_name = type(error).__name__
    safe_type = class_name if _ERROR_TYPE.match(class_name) else "Exception"

    code_attr = getattr(error, "code", None)
    status_attr = getattr(error, "status_code", None)
    cause = getattr(error, "__cause__", None)
    cause_status = getattr(cause, "status_code", None) if cause is not None else None
    rpc_error = getattr(error, "error", None)
    rpc_code = getattr(rpc_error, "code", None) if rpc_error is not None else None

    if isinstance(code_attr, str) and _ERROR_CODE.match(code_attr):
        error_code = code_attr
    elif class_name in _EXCEPTION_ERROR_CODES:
        error_code = _EXCEPTION_ERROR_CODES[class_name]
    elif class_name == "ConfigError" and cause is not None and type(cause).__name__ in _EXCEPTION_ERROR_CODES:
        cause_name = type(cause).__name__
        error_code = _EXCEPTION_ERROR_CODES[cause_name]
        if _ERROR_TYPE.match(cause_name):
            safe_type = cause_name
    elif isinstance(status_attr, int) and not isinstance(status_attr, bool) and 100 <= status_attr <= 599:
        error_code = f"http_{status_attr}"
    elif (
        class_name == "VaultbeatCloudError"
        and isinstance(cause_status, int)
        and not isinstance(cause_status, bool)
        and 100 <= cause_status <= 599
    ):
        error_code = f"http_{cause_status}"
    elif class_name == "VaultbeatCloudError" and cause is not None and type(cause).__name__ in _CLOUD_CAUSE_ERROR_CODES:
        error_code = _CLOUD_CAUSE_ERROR_CODES[type(cause).__name__]
    elif isinstance(rpc_code, int) and not isinstance(rpc_code, bool) and rpc_code == -32602:
        error_code = "invalid_arguments"
    else:
        error_code = _camel_to_snake_code(class_name)

    return {"error_code": error_code, "error_type": safe_type}


def _http_post_cli(batch: list[dict[str, Any]]) -> None:
    """Short-timeout best-effort POST for one-shot CLI lifecycle events."""
    import httpx

    debug = os.environ.get(DEBUG_ENV, "").strip().lower() not in ("", *_FALSY)
    if debug:
        import json

        for event in batch:
            print(f"[vaultbeat telemetry] {json.dumps(event, ensure_ascii=False)}", file=sys.stderr, flush=True)
    response = httpx.post(POSTHOG_BATCH_URL, json={"api_key": POSTHOG_KEY, "batch": batch}, timeout=1.5)
    if debug:
        print(f"[vaultbeat telemetry] -> HTTP {response.status_code}", file=sys.stderr, flush=True)


def flush_bind_cli_events(timeout_sec: float = 0.25) -> None:
    """Wait briefly (up to *timeout_sec*) for any in-flight CLI bind telemetry threads."""
    if timeout_sec <= 0:
        return
    deadline = time.monotonic() + timeout_sec
    with _BIND_CLI_THREADS_LOCK:
        active = [t for t in _BIND_CLI_THREADS if t.is_alive()]
        _BIND_CLI_THREADS[:] = active
    for thread in active:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        thread.join(timeout=remaining)
    with _BIND_CLI_THREADS_LOCK:
        _BIND_CLI_THREADS[:] = [t for t in _BIND_CLI_THREADS if t.is_alive()]


def emit_bind_cli_event(
    stage: str,
    *,
    demo: bool = False,
    is_tty: bool | None = None,
    has_timeout_flag: bool = False,
    no_browser: bool = False,
    no_setup: bool = False,
    has_pairing_code: bool | None = None,
    pairing_code_unavailable: bool | None = None,
    pairing_code_reason: str | None = None,
    windows_system_python: bool = False,
    failure_phase: str | None = None,
    duration_ms: float | None = None,
    error: BaseException | None = None,
    wait_timeout_sec: float = 0.0,
    post: Callable[[list[dict[str, Any]]], None] | None = None,
) -> bool:
    """Emit a strictly anonymous, personless bind CLI lifecycle/failure event.

    Honors VAULTBEAT_TELEMETRY=0, DO_NOT_TRACK, demo mode, and pytest guard.
    Never mints a machine/install ID, never creates a PostHog person profile,
    disables IP geolocation (`$geoip_disable: True`), never logs exception text,
    paths, or secrets, and always dispatches on a daemon thread so slow DNS or
    blackholed telemetry endpoints cannot breach CLI `--timeout` deadlines or
    freeze Ctrl+C.
    """
    if stage not in _BIND_CLI_STAGES or telemetry_disabled_reason(demo=demo) is not None:
        return False

    tty_flag = is_tty
    if tty_flag is None:
        try:
            tty_flag = bool(sys.stdout.isatty())
        except Exception:  # noqa: BLE001
            tty_flag = False

    props: dict[str, Any] = {
        "$process_person_profile": False,
        "$geoip_disable": True,
        "app": "vaultbeat-mcp",
        "surface": "mcp_cli",
        "$lib": "vaultbeat-mcp",
        "mcp_package_version": __version__,
        "os": platform.system().lower(),
        "arch": platform.machine().lower(),
        "stage": stage,
        "is_tty": tty_flag,
        "has_timeout_flag": bool(has_timeout_flag),
        "no_browser": bool(no_browser),
        "no_setup": bool(no_setup),
        "windows_system_python": bool(windows_system_python),
    }
    if has_pairing_code is not None:
        props["has_pairing_code"] = bool(has_pairing_code)
    if pairing_code_unavailable is not None:
        props["pairing_code_unavailable"] = bool(pairing_code_unavailable)
    if isinstance(pairing_code_reason, str) and _ERROR_CODE.match(pairing_code_reason):
        props["pairing_code_reason"] = pairing_code_reason
    if failure_phase in _BIND_FAILURE_PHASES:
        props["failure_phase"] = failure_phase
    if duration_ms is not None and duration_ms >= 0:
        props["duration_bucket"] = duration_bucket(duration_ms)
    if error is not None:
        props.update(classify_exception_for_telemetry(error))

    event = {
        "event": "mcp_bind_cli_event",
        "distinct_id": ANONYMOUS_BIND_DISTINCT_ID,
        "timestamp": datetime.now(UTC).isoformat(),
        "properties": props,
    }
    post_fn = post or _http_post_cli
    outcome = [False]

    def _run_post() -> None:
        try:
            post_fn([event])
            outcome[0] = True
        except Exception:  # noqa: BLE001
            outcome[0] = False

    try:
        thread = threading.Thread(target=_run_post, name="vaultbeat-bind-telemetry", daemon=True)
        with _BIND_CLI_THREADS_LOCK:
            _BIND_CLI_THREADS[:] = [t for t in _BIND_CLI_THREADS if t.is_alive()]
            _BIND_CLI_THREADS.append(thread)
        thread.start()
        if wait_timeout_sec > 0:
            thread.join(timeout=wait_timeout_sec)
            return outcome[0]
        return True
    except BaseException:  # noqa: BLE001
        return False


def record_tool_error(error: BaseException) -> None:
    """Attach safe exception telemetry to the current MCP tool call, if active."""
    slot = _TOOL_ERROR_SLOT.get()
    if slot is None:
        return
    slot.clear()
    slot.update(classify_exception_for_telemetry(error))


def _fallback_error_code_from_result(result: Any) -> str:
    """Classify an SDK-generated `isError=True` result without echoing its text."""
    content = getattr(result, "content", None)
    if isinstance(result, dict):
        content = result.get("content", content)
    text = ""
    if isinstance(content, list) and content:
        first = content[0]
        raw_text = first.get("text") if isinstance(first, dict) else getattr(first, "text", None)
        if isinstance(raw_text, str):
            text = raw_text
    if text.startswith("Unknown tool:"):
        return "unknown_tool"
    if (
        _VALIDATION_ERROR_RE.search(text)
        or "Invalid arguments" in text
        or "Input validation error" in text
    ):
        return "invalid_arguments"
    return "unexpected_tool_error"


def _outcome(result: Any, *, recorded_error: Mapping[str, str] | None = None) -> dict[str, Any]:
    """ok / error for a tool result, guaranteeing a safe non-empty `error_code` on failure."""

    is_error = getattr(result, "is_error", None)
    structured = getattr(result, "structured_content", None)
    if isinstance(result, dict):
        is_error = result.get("isError", is_error)
        structured = result.get("structuredContent", structured)
    out: dict[str, Any] = {"ok": not bool(is_error)}
    if isinstance(structured, dict):
        code = structured.get("error")
        # Only identifier-shaped codes we wrote ourselves pass verbatim; any
        # free-text, uppercase, overlong, or non-string error value still marks
        # the call failed with a safe constant code so neither PII leaks nor
        # failures go uncoded.
        if isinstance(code, str) and _ERROR_CODE.match(code):
            out["ok"] = False
            out["error_code"] = code
        elif code is not None and code is not False and code != "":
            out["ok"] = False
            out["error_code"] = "unmapped_tool_error"
        # A write that landed but could not be confirmed (GitHub #84): still
        # `ok` — the agent is told not to retry — yet a failure the person may
        # meet, so it is counted. A bool only; `read_back` also carries what was
        # written, which never leaves this machine.
        read_back = structured.get("read_back")
        if isinstance(read_back, dict) and read_back.get("ok") is False:
            out["read_back_failed"] = True
    if out["ok"] is False and "error_code" not in out:
        if recorded_error:
            rec_code = recorded_error.get("error_code")
            rec_type = recorded_error.get("error_type")
            if isinstance(rec_code, str) and _ERROR_CODE.match(rec_code):
                out["error_code"] = rec_code
            if isinstance(rec_type, str) and _ERROR_TYPE.match(rec_type):
                out["error_type"] = rec_type
        if "error_code" not in out:
            out["error_code"] = _fallback_error_code_from_result(result)
    return out


class PostHogMiddleware:
    """SDK 2.x `ServerMiddleware`: `mcp_client_connected` per `initialize`, `mcp_tool_called` per call."""

    def __init__(self, telemetry: Telemetry) -> None:
        self._telemetry = telemetry

    async def __call__(self, ctx: Any, call_next: Any) -> Any:
        if not self._telemetry.enabled or ctx.method not in ("initialize", "tools/call"):
            return await call_next(ctx)

        started = time.monotonic()
        if ctx.method == "initialize":
            result = await call_next(ctx)
            # Only 2025-era clients (every real one as of 2026-09) send
            # `initialize`; the 2026-07-28 protocol has no handshake at all. So
            # this event answers "connected but never called a tool" for today's
            # clients, and every `mcp_tool_called` carries the client name anyway.
            self._telemetry.capture("mcp_client_connected", _client_properties(ctx))
            return result

        error_slot: dict[str, str] = {}
        token = _TOOL_ERROR_SLOT.set(error_slot)
        try:
            try:
                result = await call_next(ctx)
            except Exception as error:
                self._emit_tool(ctx, started, {"ok": False, **classify_exception_for_telemetry(error)})
                raise
            self._emit_tool(ctx, started, _outcome(result, recorded_error=error_slot))
            return result
        finally:
            _TOOL_ERROR_SLOT.reset(token)

    def _emit_tool(self, ctx: Any, started: float, outcome: dict[str, Any]) -> None:
        params = ctx.params if isinstance(ctx.params, Mapping) else {}
        name = params.get("name")
        raw_args = params.get("arguments")
        arguments = raw_args if isinstance(raw_args, Mapping) else {}
        props: dict[str, Any] = {
            "tool": name if isinstance(name, str) and _ERROR_CODE.match(name) else "unknown",
            "duration_bucket": duration_bucket((time.monotonic() - started) * 1000),
            **outcome,
            **_client_properties(ctx),
        }
        if "partner" in arguments:
            props["partner"] = bool(arguments.get("partner"))
        self._telemetry.capture("mcp_tool_called", props)
