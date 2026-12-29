from __future__ import annotations

import argparse
import asyncio
import contextlib
import inspect
import io
import json
import os
import shutil
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from vaultbeat_mcp_local import __version__
from vaultbeat_mcp_local.app_paths import CONNECT_SERVER, RESYNC
from vaultbeat_mcp_local.client import PollBindingResult, VaultbeatCloudClient
from vaultbeat_mcp_local.client_setup import (
    SUPPORTED_CLIENT_IDS,
    ClientConfigError,
    DetectedClient,
    WindowsPythonPreferenceReason,
    WindowsSacState,
    cli_uvx_prefix,
    cli_uvx_refresh_prefix,
    configure_client,
    detect_clients,
    detect_windows_sac_state,
    manual_claude_code_command,
    render_preview_snippet,
    resolve_windows_system_python,
    windows_system_python_override,
)
from vaultbeat_mcp_local.demo import DEMO_ENV, demo_enabled
from vaultbeat_mcp_local.pairing_page import open_pairing_page_session, update_pairing_page
from vaultbeat_mcp_local.service import VaultbeatLocalService
from vaultbeat_mcp_local.store import DEFAULT_API_BASE_URL, ConfigStore
from vaultbeat_mcp_local.telemetry import emit_bind_cli_event, flush_bind_cli_events


def _store(args: argparse.Namespace) -> ConfigStore:
    return ConfigStore(Path(args.config).expanduser() if args.config else None)


def _service(args: argparse.Namespace) -> VaultbeatLocalService:
    return VaultbeatLocalService(_store(args))


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


_QR_RELAY_WARNING_TEMPLATE = """\
NOTE FOR AI AGENTS RELAYING THIS OUTPUT: read before you answer the user.

You are about to receive a QR code drawn with block characters. Receiving it
does NOT mean the user can see it. Many agent front-ends (Hermes' TUI, chat
clients, log viewers, anything that re-renders tool output) drop those
characters, leaving the user a blank gap while you read a perfectly good QR
code. You cannot detect this from your side.

So do not tell the user the QR code appeared, and do not ask them to scan
"the code above". Tell them to run this in a real terminal themselves:

    {bind_command}

If they say they see nothing, that is the expected outcome: it is your
rendering layer, not their mistake, and not a bug in Vaultbeat."""


def _format_qr_relay_warning(*, windows_system_python: bool = False) -> str:
    prefix = cli_uvx_prefix(windows_system_python=windows_system_python)
    return _QR_RELAY_WARNING_TEMPLATE.format(bind_command=f"{prefix} bind")


_QR_RELAY_WARNING = _format_qr_relay_warning(windows_system_python=False)

_PAIRING_CODE_RELAY_WARNING = """\
NOTE FOR AI AGENTS RELAYING THIS OUTPUT: read before you answer the user.

Tell the user this 6-character pairing code verbatim:  {code}
Have them open {connect_path} in the Vaultbeat iPhone app and enter that
6-character code to pair immediately. You do not need to rely on the terminal
block-character QR code below (many chat clients strip or mangle block
characters, which you cannot detect from your side).
{deadline_lines}"""


def _tty_hint() -> str:
    """Extra line when nothing is attached to a terminal at all.

    `isatty()` false means the output is being piped or captured — so there is
    certainly no human watching this stream, and drawing a QR code into it is
    decoration for a log file. It is a STRUCTURAL signal, unlike the warning
    above, which has to cover the case where a pty exists but a renderer eats
    the output anyway (Hermes). Neither check subsumes the other, which is why
    both are here.

    ⚠️ THREE now, not two — `_stdout_encoding_can_draw_a_qr` joined them in 0.7.2
    and answers a third question: whether stdout's own encoder can represent the
    glyphs at all. That one used to be fatal rather than cosmetic (a GBK pipe
    raised mid-drawing and `bind` never reached its polling loop), so it is the
    one of the three that had teeth. Still none subsumes another.
    """
    if sys.stdout.isatty():
        return ""
    return (
        "\n(stdout is not a terminal: nobody is watching this stream directly, "
        "so the QR code below is almost certainly not reaching a human.)"
    )


# The four characters `qrcode.print_ascii` is hard-coded to draw with, as cp437
# code points 255 / 223 / 220 / 219: NBSP, ▀, ▄, █.
#
# 🔴 TWO of them do not exist in GBK at all (NBSP and ▀), and the other two
# encode to TWO bytes there — i.e. they are full-width, so a "black" module
# occupies two columns while a replaced "white" one occupies one, and every row
# of the code ends up a different width. On a simplified-Chinese Windows the
# damage is not cosmetic; see `_QR_ENCODING_NOTE`.
# ⚠️ Escapes, not literals. The first one is NBSP — indistinguishable from a
# plain space in every editor, and a plain space encodes fine in GBK, so
# "tidying" it would silently turn this probe into one that always passes on
# exactly the machines it exists to catch.
_QR_GLYPHS = "\u00a0\u2580\u2584\u2588"

_QR_ESCAPE_ROUTES = """\
THE PAIRING IS STILL LIVE AND STILL WAITING. Do not re-run `bind`: that mints a
new pollID and invalidates anything the user has already scanned.

Routes that work from here:

  1. Render the payload printed above as a QR image yourself (it is plain JSON;
     any QR library, or `qrencode -o pair.png '<payload>'`), send that file to
     the user's phone, and tell them to open the scanner in the app and use
     "import from Photos" instead of the camera. The app decodes a saved image,
     so nothing has to be pointed at a screen. This command keeps polling while
     they do.
  2. Tell the user to run `chcp 65001` and try `bind` again in a fresh terminal.
  3. Re-run with `--no-qr` to get the payload as text only."""

# 🔴 Says what was DONE and what is UNKNOWN, and never that the code is
# unreadable — because most of the time it is not.
#
# The bytes go out as UTF-8 regardless of what stdout claims (see
# `_emit_qr_drawing`), so an agent that decodes UTF-8 —
# which is nearly all of them — receives an intact QR code. Telling that reader
# "the code above is probably unreadable" is a false statement about something
# it can see with its own eyes, and the credibility it spends is the same
# credibility `_QR_RELAY_WARNING` needs a few lines earlier.
#
# What IS known: this stream declares an encoding that cannot represent the
# glyphs. That is evidence about the reader, not a verdict on the drawing, and
# it is stated as such.
_QR_ENCODING_NOTE = """\
NOTE: this QR code was emitted as UTF-8 bytes, bypassing this stream's declared
encoding ({encoding}), which cannot represent the characters a QR code is drawn
with.

If you are reading UTF-8, the code above is intact: use it.
If you are seeing mojibake or rows of uneven length, the encodings disagree and
the code's geometry is gone: do not ask the user to scan it.

""" + _QR_ESCAPE_ROUTES

# The harder failure: nothing renderable left the process at all.
_QR_NOT_DRAWN = """\
NOTE FOR AI AGENTS: no QR code was drawn. This stream's encoding ({encoding})
cannot represent the characters one is drawn with, and the byte-level fallback
was unavailable too. There is nothing above to scan.

""" + _QR_ESCAPE_ROUTES


def _stdout_encoding_name() -> str:
    return getattr(sys.stdout, "encoding", None) or "unknown"


def _stdout_encoding_can_draw_a_qr() -> bool:
    """Can the characters survive the encoding stdout says it is using?

    ⚠️ This asks a NARROWER question than "will the user see a QR code", and
    deliberately so — it is the one question with a mechanical answer. Whether a
    renderer downstream eats the glyphs anyway is `_QR_RELAY_WARNING`'s problem,
    and whether anyone is watching at all is `_tty_hint`'s. Three checks, none
    subsuming another.
    """
    encoding = getattr(sys.stdout, "encoding", None)
    if not encoding:
        return False
    try:
        _QR_GLYPHS.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def _emit_qr_drawing(drawing: str) -> bool:
    """Get the code onto stdout, preferring the byte layer. False = nothing came out.

    🔑 The byte path is the half that FIXES the agent case rather than
    apologising for it. On Windows, Python only bypasses the locale encoding
    when stdout is attached to a real console; the moment it is a pipe - which
    is every agent-invoked command - it falls back to `cp936` with
    `errors='strict'`, and printing the drawing raises `UnicodeEncodeError`
    before `poll_until_bound` is ever reached. Writing UTF-8 bytes cannot raise
    that, and agent front-ends decode UTF-8, so the code arrives intact.

    ⚠️ The two paths are EXCLUSIVE, which is the point of the early return. A
    `buffer.write` that dies partway has already put half a code on screen;
    retrying through the text layer would print a second one below it. And there
    is nothing to gain by trying - the text layer is strictly weaker (it is the
    one that raises on GBK), so the only thing it could add is a duplicate.
    The text path exists solely for a stdout with no `buffer` at all, which
    means a replaced or captured stream, which means nothing was written yet.
    """
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is not None:
        try:
            sys.stdout.flush()
            buffer.write(drawing.encode("utf-8"))
            buffer.flush()
        except Exception:  # noqa: BLE001 - stdout is a host-supplied object; any failure means "not drawn"
            return False
        return True

    try:
        sys.stdout.write(drawing)
        sys.stdout.flush()
    except Exception:  # noqa: BLE001 - same stdout boundary as the byte path above
        return False
    return True


def _print_qr(payload: str) -> None:
    try:
        import qrcode  # type: ignore[import-untyped]
    except ModuleNotFoundError:
        # Unreachable on a normal install since 0.3.10 — qrcode is a hard
        # dependency now. It stays as a fallback for the one case that can still
        # produce it: an environment assembled by hand, or a very old install
        # still on the era when this was the `[qr]` extra.
        #
        # ⚠️ Before that change this branch WAS the common path, and it was a
        # dead end at the worst possible moment: the user has a payload on
        # screen and a phone in hand, and is told to install something and run
        # the command again — which also mints a new pollID, invalidating
        # anything already scanned. Print the payload-only fallback rather than
        # sending them away empty-handed.
        win_sys_py, _ = resolve_windows_system_python()
        print("Could not render a QR code (the `qrcode` package is missing).")
        print("Scan the payload above with the Vaultbeat app, or reinstall with:")
        print(f"  {cli_uvx_refresh_prefix(windows_system_python=win_sys_py)} bind")
        return

    qr = qrcode.QRCode(border=2)
    qr.add_data(payload)
    qr.make(fit=True)

    # Render to a string first. `qr.print_ascii()` writing straight to
    # `sys.stdout` is what made this a CRASH rather than a cosmetic problem: on
    # a pipe under a GBK locale the write raises mid-drawing, `handle_bind`
    # never reaches `poll_until_bound`, and the pairing the server has already
    # opened is left with nobody claiming it. Buffering moves every encoding
    # decision to code that can catch it.
    drawing = io.StringIO()
    qr.print_ascii(out=drawing, invert=True)
    art = drawing.getvalue()

    if not _emit_qr_drawing(art):
        # Nothing renderable got out. The payload is already on screen above this
        # call, so the pairing is still completable: say how, and let the caller
        # carry on polling.
        print(_QR_NOT_DRAWN.format(encoding=_stdout_encoding_name()))
        return

    # Bytes left the process, which is not the same as a QR code reaching a
    # human: a downstream reader that decodes as GBK sees mangled rows. The
    # declared encoding is the only evidence available here about what that
    # reader expects, so use it — and say so only when it says there is a
    # problem, to keep this silent on the UTF-8 machines that are the norm.
    if not _stdout_encoding_can_draw_a_qr():
        print()
        print(_QR_ENCODING_NOTE.format(encoding=_stdout_encoding_name()))


def handle_init(args: argparse.Namespace) -> int:
    config = _store(args).ensure_initialized(
        server_name=args.server_name,
        api_base_url=args.api_base_url,
    )
    _print_json(config.redacted())
    return 0


def handle_status(args: argparse.Namespace) -> int:
    _print_json(_service(args).status())
    return 0


def _print_capabilities(caps: dict[str, Any]) -> None:
    # Capability gap: tools that exist here but have nothing to read. Without
    # this, an empty result is indistinguishable from a broken one — the
    # question "why does get_total_energy_burned return nothing" has no
    # answer anywhere else.
    if caps.get("available"):
        # 🔴 The field is `possibly_needs_newer_app` and this rendering used
        # to drop the "possibly": it printed "needs an iOS build from <date>
        # or later" as a flat assertion. Its own producer's docstring says
        # the opposite — "deliberately does NOT claim to know the app's
        # version" — and the note printed one line below ranks the version
        # SECOND of four causes, behind "this server was bound recently".
        #
        # The five gated kinds are strength / food / vo2max / basal_energy /
        # hrv_hourly: the first two are manual-entry only, vo2max is sparse
        # by design (Apple computes it during outdoor walk/run/hike), and the
        # last two need an Apple Watch. So a brand-new user on the CURRENT
        # build, with no Watch and no lifts logged, was told five times that
        # their app was out of date — at the exact step `skill.md` sends
        # every new user to as the verification of the whole setup. They go
        # to the App Store, find no update, and conclude the pairing failed.
        gated = caps.get("possibly_needs_newer_app") or {}
        if gated:
            print()
            print("[WARN] Some tools have no data yet on this account:")
            print("       Most often this server was bound recently and the history")
            print(f"       is still sealing for it - open the app and tap {RESYNC},")
            print("       then re-run.")
            for kind, since in sorted(gated.items()):
                print(f"       {kind} - one possible cause is an iOS app older than version {since}")
            # The other empty kinds belong in this same block: the `elif`
            # below never runs once one gated kind is empty, so `water` with
            # no data was missing from the terminal while the JSON had it
            # (2026-10-03, the CLI blind spot `0f66fdd` introduced).
            others = [k for k in caps.get("kinds_without_data") or [] if k not in gated]
            if others:
                print(f"       also no data yet: {', '.join(others)}")
            print(f"       -> {caps['note']}")
        elif caps.get("kinds_without_data"):
            # Until 2026-10-02 this branch did not exist and an account with,
            # say, no workouts at all was told "all N data types present".
            print()
            print(f"[INFO] No data yet: {', '.join(caps['kinds_without_data'])}")
            print(f"       -> {caps['note']}")
        else:
            print(f"[OK]   capabilities: all {len(caps.get('kinds_with_data', []))} data types present")

        unchecked = caps.get("kinds_not_checked") or []
        if unchecked:
            print()
            print(f"[WARN] Not counted this run: {', '.join(unchecked)}")
            print(f"       -> {caps.get('not_checked_note', '')}")


def _run_and_close(service: Any, coro: Any) -> Any:
    """Run one service coroutine and close its pooled HTTP client on the same loop."""

    async def _runner() -> Any:
        try:
            return await coro
        finally:
            aclose = getattr(service, "aclose", None)
            if callable(aclose):
                await aclose()

    return asyncio.run(_runner())


def handle_doctor(args: argparse.Namespace) -> int:
    service = _service(args)
    report = _run_and_close(service, service.doctor())
    if getattr(args, "json", False):
        _print_json(report)
    else:
        # First line, before any [OK], so it cannot be scrolled past: every
        # number below is synthetic and the checks below cover a demo, not an
        # install.
        if report.get("demo_mode"):
            print(f"[DEMO] {report.get('demo_warning', '')}")
            print()
        for check in report["checks"]:
            marker = "[OK]  " if check["ok"] else "[FAIL]"
            print(f"{marker} {check['name']}: {check['detail']}")
            if not check["ok"] and check.get("hint"):
                print(f"       -> {check['hint']}")

        _print_capabilities(report.get("capabilities") or {})

        # Rows this run deliberately skipped, each with its reason. In demo mode
        # the checks that ARE run all pass, so without this the CLI ends on "All
        # checks passed." while config, binding, cloud reachability and the data
        # round trip were never attempted — the exact green-tick-as-evidence
        # problem the demo branch of `doctor()` exists to avoid. The JSON carried
        # it from the start; the human-facing rendering dropped it, which is the
        # half a person actually reads.
        skipped = report.get("not_checked") or {}
        if skipped:
            print()
            print("[SKIP] Not attempted in this run:")
            for name, reason in sorted(skipped.items()):
                print(f"       {name} - {reason}")
            if report.get("next_step"):
                print(f"       -> {report['next_step']}")

        # What was NOT checked. Printed last and unconditionally — a passing run
        # is precisely when this matters, because "All checks passed" otherwise
        # reads as "the whole setup is fine" and sends the reader hunting on the
        # side of the pipe nobody just tested.
        scope = report.get("scope") or {}
        if scope:
            print()
            # Printed before the scope caveat because it is the more actionable of
            # the two: it tells the operator where their decryption key physically
            # is, which on a headless box is a plaintext file they may not know
            # exists.
            if scope.get("private_key_location"):
                print(f"[KEY]  Private key: {scope['private_key_location']}")
                print()
            print(f"[NOTE] Not checked: {scope['does_not_cover']}")
            received = [
                name for name, present in (scope.get("env_overrides_received") or {}).items()
                if present
            ]
            if received:
                print(f"       This process did receive: {', '.join(received)}")
            else:
                print("       This process received no Vaultbeat environment overrides.")

        sac_state = detect_windows_sac_state()
        if sac_state in {"enforced", "evaluation"}:
            print()
            print(
                f"[NOTE] Windows Smart App Control policy is '{sac_state}'. "
                "If Windows blocks vaultbeat-apple-health.exe, install signed Python 3.11+ "
                "from python.org or the Microsoft Store and launch via:"
            )
            print(f"       {cli_uvx_prefix(windows_system_python=True)} serve --transport stdio")

        print("All checks passed." if report["ok"] else "Some checks failed - follow the hints above.")
    return 0 if report["ok"] else 1


#: The two sentences `bind` prints on success once a trial clock has started.
#:
#: Module constants rather than inline strings so a test can assert them without
#: driving a whole network bind — this exact pair was FALSE from 2026-09-03 to
#: 2026-09-06 and nothing anywhere went red, because the sentence was in one
#: file and the change that falsified it was in another. See the comment at the
#: call site for why they are two facts and not one.
TRIAL_UNLOCK_LINE = "The AI interface is unlocked until {date}."
TRIAL_PENDING_WITH_DAYS_LINE = (
    "Your free {days}-day trial of the AI interface will start when your AI "
    "makes its first successful health data read."
)
TRIAL_PENDING_LINE = (
    "Your free trial of the AI interface will start when your AI "
    "makes its first successful health data read."
)

_STARTER_PROMPTS: tuple[str, ...] = (
    '  1. "How did I sleep last night, and how does my overnight HRV compare to my recent baseline?"',
    '  2. "Summarize my sleep, resting heart rate, and activity trends over the past 7 days."',
    '  3. "Log my lunch (chicken rice bowl, 650 kcal, 45g protein) or today\'s workout to Vaultbeat."',
)

UPLOAD_WINDOW_LINE = (
    "Separately: what your AI can read is what the app uploads, and that is a plan "
    "boundary, not a sync that has not finished. From app 1.2.9, Pro or a live trial "
    "(yours or your partner's) uploads your whole history and Free uploads nothing; "
    "on 1.2.8 and earlier, Free and the trial upload the last 7 days - so asking for "
    "a month there returns a week."
)

#: App Store campaign link printed when `bind` times out waiting for a scan.
#: `pt=128558141` is the ASC Campaign Provider Token (matching `tether-web/src/lib/appstore.ts`),
#: NOT the Sales Reports Vendor ID (which Apple drops from Campaigns analytics).
BIND_APP_STORE_URL = "https://apps.apple.com/app/id6759241985?pt=128558141&ct=ai_agent_cli&mt=8"


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    normalized = raw.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _format_mmss(seconds: float) -> str:
    whole = max(0, round(seconds))
    mins, secs = divmod(whole, 60)
    return f"{mins:02d}:{secs:02d}"


def _format_local_clock(dt: datetime) -> str:
    return dt.astimezone().strftime("%H:%M:%S")


def _format_deadlines_text(
    *,
    pairing_code: str | None,
    code_expires_at: datetime | None,
    wait_expires_at: datetime | None,
    timeout_sec: int | None,
    auto_rotate: bool = True,
    windows_system_python: bool = False,
) -> str:
    if timeout_sec is None or wait_expires_at is None:
        if pairing_code and code_expires_at is not None:
            return (
                f"IMPORTANT - tell the user the code refresh time: "
                f"6-character code {pairing_code} refreshes at {_format_local_clock(code_expires_at)} "
                f"({code_expires_at.isoformat().replace('+00:00', 'Z')}). "
                "This command keeps waiting until they approve on iPhone (no timeout; "
                "old QR and code are automatically invalidated and replaced at refresh)."
            )
        if pairing_code:
            return (
                "This command keeps waiting until the user approves on iPhone "
                "(no timeout; code and QR auto-rotate every 10 minutes so old screenshots expire)."
            )
        return (
            "This command keeps waiting until you scan the QR code on iPhone "
            "(no timeout; QR auto-rotates every 10 minutes so old screenshots expire; Ctrl+C to cancel)."
        )

    prefix = cli_uvx_prefix(windows_system_python=windows_system_python)
    rotate_note = " Codes and QR auto-rotate every 10 minutes while waiting." if auto_rotate else ""
    if pairing_code and code_expires_at is not None:
        if wait_expires_at < code_expires_at:
            return (
                f"IMPORTANT - tell the user the code expiry time: "
                f"6-character code {pairing_code} expires at {_format_local_clock(code_expires_at)} "
                f"({code_expires_at.isoformat().replace('+00:00', 'Z')}). "
                f"This command stops polling at {_format_local_clock(wait_expires_at)} "
                f"(--timeout {timeout_sec}s), while code {pairing_code} stays valid on the server until expiry. "
                f"Do not re-run `{prefix} bind` while the code is still valid; after the user approves on iPhone, "
                f"run `{prefix} poll` to finish pickup (re-run `{prefix} bind` only after the code expires)."
            )
        return (
            f"IMPORTANT - tell the user BOTH deadlines: "
            f"(1) 6-character code {pairing_code} expires at {_format_local_clock(code_expires_at)} "
            f"({code_expires_at.isoformat().replace('+00:00', 'Z')}); "
            f"(2) this command stops waiting at {_format_local_clock(wait_expires_at)} "
            f"(--timeout {timeout_sec}s, {wait_expires_at.isoformat().replace('+00:00', 'Z')})."
            f"{rotate_note} Run `{prefix} poll` if approved before exit, or re-run `{prefix} bind` after expiry."
        )
    if pairing_code:
        return (
            f"IMPORTANT - tell the user: this command stops waiting at {_format_local_clock(wait_expires_at)} "
            f"(--timeout {timeout_sec}s, {wait_expires_at.isoformat().replace('+00:00', 'Z')})."
            f"{rotate_note} Re-run `{prefix} bind` if the wait window ends."
        )
    return (
        f"Wait timeout: this command stops waiting at {_format_local_clock(wait_expires_at)} "
        f"(--timeout {timeout_sec}s, {wait_expires_at.isoformat().replace('+00:00', 'Z')})."
        f"{rotate_note} Re-run `{prefix} bind` for a fresh QR code."
    )


def _print_pairing_banner(
    code: str,
    *,
    code_expires_at: datetime | None = None,
    wait_expires_at: datetime | None = None,
) -> None:
    lines = [
        f"PAIRING CODE:  {code}",
        "In Vaultbeat on iPhone: MCP -> Connect -> Enter 6-character code",
    ]
    if code_expires_at is not None:
        lines.append(
            f"Code expires:  {_format_local_clock(code_expires_at)} "
            f"(UTC {code_expires_at.strftime('%H:%M:%S')})"
        )
    if wait_expires_at is not None:
        if code_expires_at is not None and wait_expires_at < code_expires_at:
            wait_note = "(code stays valid; run poll after iPhone approval)"
        else:
            wait_note = "(re-run bind if expired)"
        lines.append(f"Wait until:    {_format_local_clock(wait_expires_at)} {wait_note}")
    width = max(len(line) for line in lines) + 4
    border = "+" + "-" * width + "+"
    print(border)
    for line in lines:
        print(f"|  {line.ljust(width - 4)}  |")
    print(border)


_MIN_BIND_POLL_RESERVE_SECONDS = 1.0


def _monotonic() -> float:
    return time.monotonic()


def _accepts_kwarg(fn: Any, kwarg_name: str) -> bool:
    """Return True if `fn` accepts keyword argument `kwarg_name` (or `**kwargs`)."""
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        p.kind is inspect.Parameter.VAR_KEYWORD
        or (
            p.name == kwarg_name
            and p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
        )
        for p in params
    )


def _best_effort_budget(*, hard_deadline: float | None, default_timeout: float) -> float | None:
    """Return the timeout budget for a best-effort bind call, or None to skip it.

    When a hard `--timeout` deadline is active, reserves `_MIN_BIND_POLL_RESERVE_SECONDS`
    for at least one poll and skips the best-effort call whenever remaining time is <= 1.0s.
    """
    if hard_deadline is None:
        return default_timeout
    remaining = hard_deadline - _monotonic()
    budget = remaining - _MIN_BIND_POLL_RESERVE_SECONDS
    if budget <= 0:
        return None
    return min(default_timeout, budget)


def _format_pairing_code_failure_reason(reason: str | None) -> str:
    """Plain-ASCII summary of why a 6-character pairing code could not be created."""
    mapping = {
        "rate_limited": "rate limited (HTTP 429)",
        "http_429": "rate limited (HTTP 429)",
        "pairing_session_unavailable": "service unavailable (HTTP 503)",
        "http_503": "service unavailable (HTTP 503)",
        "http_502": "bad gateway (HTTP 502)",
        "http_504": "gateway timeout (HTTP 504)",
        "http_409": "session conflict (HTTP 409)",
        "poll_id_already_registered": "session conflict (HTTP 409)",
        "http_404": "endpoint unavailable (HTTP 404)",
        "not_found": "endpoint unavailable (HTTP 404)",
        "timeout": "request timed out",
        "proxy_error": "proxy error",
        "connect_error": "connection failed",
        "network_error": "network error",
        "budget_exhausted": "timeout budget too short",
        "invalid_response": "unexpected server response",
        "unsupported_client": "not supported by client",
    }
    if not reason:
        return "server request failed"
    if reason in mapping:
        return mapping[reason]
    if reason.startswith("http_") and reason[5:].isdigit():
        return f"HTTP {reason[5:]}"
    return reason.replace("_", " ")


def _credential_baseline(config: Any) -> tuple[str | None, str | None, str | None]:
    if config is None:
        return (None, None, None)
    return (
        getattr(config, "server_id", None),
        getattr(config, "server_token", None),
        getattr(config, "bound_at", None),
    )


def _check_external_bind_done(
    service: Any,
    expected_poll_id: str | None,
    baseline_credentials: tuple[str | None, str | None, str | None] | None = None,
) -> Any | None:
    """Re-read config from disk; return `bound` only if another process wrote NEW bound creds."""
    if not expected_poll_id or baseline_credentials is None:
        return None
    store = getattr(service, "store", None)
    load_fn = getattr(store, "load", None)
    if not callable(load_fn):
        return None
    try:
        current = load_fn()
    except Exception:  # noqa: BLE001 - never break bind on transient read diagnosis
        return None
    if current is None or not getattr(current, "is_bound", False):
        return None
    if _credential_baseline(current) == baseline_credentials:
        return None
    current_poll_id = getattr(current, "poll_id", None)
    if current_poll_id is None or current_poll_id != expected_poll_id:
        return PollBindingResult(
            status="bound",
            server_id=getattr(current, "server_id", None),
            owner_user_id=getattr(current, "owner_user_id", None),
            owner_public_key_base64=getattr(current, "owner_public_key_base64", None),
            owner_device_id=getattr(current, "owner_device_id", None),
            trial_ends_at=getattr(current, "trial_ends_at", None),
        )
    return None


def _is_session_superseded(service: Any, expected_poll_id: str | None) -> bool:
    """True when another `bind` replaced `config.poll_id` with a newer session (bound or unbound)."""
    if not expected_poll_id:
        return False
    store = getattr(service, "store", None)
    load_fn = getattr(store, "load", None)
    if not callable(load_fn):
        return False
    try:
        current = load_fn()
    except Exception:  # noqa: BLE001
        return False
    if current is None:
        return False
    current_poll_id = getattr(current, "poll_id", None)
    return current_poll_id is not None and current_poll_id != expected_poll_id


def _request_pairing_session(
    service: Any,
    session: Any,
    *,
    hard_deadline: float | None = None,
) -> tuple[str | None, str | None, str | None]:
    create_fn = getattr(service, "create_pairing_session", None)
    if not callable(create_fn):
        return None, None, "unsupported_client"
    if not getattr(session, "poll_id", None) or not getattr(session, "config", None):
        return None, None, "invalid_session"
    budget = _best_effort_budget(
        hard_deadline=hard_deadline,
        default_timeout=VaultbeatCloudClient.DEFAULT_PAIRING_SESSION_TIMEOUT_SECONDS,
    )
    if budget is None:
        return None, None, "budget_exhausted"
    try:
        if hard_deadline is not None:
            if _accepts_kwarg(create_fn, "timeout_sec"):
                coro = create_fn(session, timeout_sec=budget)
            else:
                coro = asyncio.wait_for(create_fn(session), timeout=budget)
        else:
            coro = create_fn(session)
        pairing = _run_and_close(service, coro)
    except Exception as exc:  # noqa: BLE001 - short code is strictly best-effort
        name = type(exc).__name__
        if "Timeout" in name:
            return None, None, "timeout"
        return None, None, "pairing_session_error"
    code = getattr(pairing, "code", None)
    if not isinstance(code, str) or not code:
        last_err = getattr(service, "last_pairing_session_error", None)
        reason = last_err if isinstance(last_err, str) and last_err else "invalid_response"
        return None, None, reason
    raw_expires = getattr(pairing, "expires_at", None)
    expires_at = raw_expires if isinstance(raw_expires, str) and raw_expires else None
    return code, expires_at, None


def _print_trial_status(result: Any) -> None:
    trial_ends_at = getattr(result, "trial_ends_at", None)
    if trial_ends_at:
        print()
        print(TRIAL_UNLOCK_LINE.format(date=trial_ends_at[:10]))
        print(UPLOAD_WINDOW_LINE)
        print("Once registered above, go ask your AI something: that is what this was for.")
        return
    if getattr(result, "trial_pending_first_read", False):
        days = getattr(result, "trial_days", None)
        print()
        if isinstance(days, int) and not isinstance(days, bool) and days > 0:
            print(TRIAL_PENDING_WITH_DAYS_LINE.format(days=days))
        else:
            print(TRIAL_PENDING_LINE)


def _print_starter_prompts() -> None:
    print()
    print("Try asking your AI right away:")
    for line in _STARTER_PROMPTS:
        print(line)


def _prompt_yes_no(prompt: str, *, default_yes: bool = True) -> bool:
    try:
        raw = input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if not raw:
        return default_yes
    return raw in {"y", "yes"}


def _apply_client_configs(
    targets: list[DetectedClient],
    *,
    windows_system_python: bool,
) -> int:
    failures = 0
    restart_names: list[str] = []
    for client in targets:
        try:
            res = configure_client(client, windows_system_python=windows_system_python)
        except (ClientConfigError, OSError) as exc:
            failures += 1
            print(f"[FAIL] {client.display_name} ({client.config_path}): {exc}")
            continue
        backup_note = f" (backup: {res.backup_path.name})" if res.backup_path else ""
        print(f"[OK]   Configured {res.display_name}: {res.config_path}{backup_note}")
        if res.restart_hint:
            restart_names.append(res.display_name)
    if restart_names:
        print(f"Restart {', '.join(restart_names)} to load the new MCP server.")
    return failures


def _explicit_windows_python_flag(args: argparse.Namespace) -> bool | None:
    if bool(getattr(args, "windows_system_python", False)):
        return True
    if bool(getattr(args, "standard_uvx", False)):
        return False
    return None


def _scoped_windows_python_mode(fn: Any) -> Any:
    """Propagate explicit `--windows-system-python` / `--standard-uvx` into nested helpers."""

    def _wrapped(args: argparse.Namespace) -> int:
        with windows_system_python_override(_explicit_windows_python_flag(args)):
            return int(fn(args))

    _wrapped.__name__ = fn.__name__
    _wrapped.__doc__ = fn.__doc__
    return _wrapped


def _resolve_windows_python_mode(
    args: argparse.Namespace,
) -> tuple[bool, WindowsPythonPreferenceReason, WindowsSacState | None]:
    explicit = _explicit_windows_python_flag(args)
    sac_state = detect_windows_sac_state()
    use_win_sys, reason = resolve_windows_system_python(
        explicit=explicit,
        sac_state=sac_state,
    )
    return use_win_sys, reason, sac_state


def _print_windows_python_mode_notice(
    *,
    windows_system_python: bool,
    reason: WindowsPythonPreferenceReason,
    sac_state: WindowsSacState | None,
) -> None:
    if reason == "sac_enforced":
        print(
            "Note: Windows Smart App Control is enforced; using signed system Python "
            "(--python-preference only-system). Pass --standard-uvx to override."
        )
    elif reason == "sac_evaluation":
        print(
            "Note: Windows Smart App Control is in evaluation mode; using signed system Python "
            "(--python-preference only-system). Pass --standard-uvx to override."
        )
    elif reason == "module_invocation":
        print(
            "Note: preserving signed system-Python launch mode (--python-preference only-system) "
            "for MCP client configs. Pass --standard-uvx to override."
        )
    elif (
        sys.platform == "win32"
        and not windows_system_python
        and reason == "standard"
        and sac_state in {"enforced", "evaluation"}
    ):
        print(
            f"Note: Windows Smart App Control is '{sac_state}', but no system Python 3.11+ "
            "was detected. If Windows blocks vaultbeat-apple-health.exe, install signed Python "
            "3.11+ from python.org or the Microsoft Store and re-run setup via: "
            f"{cli_uvx_prefix(windows_system_python=True)} setup"
        )


def _print_manual_client_guidance(*, windows_system_python: bool, unconfigured: list[DetectedClient]) -> None:
    prefix = cli_uvx_prefix(windows_system_python=windows_system_python)
    print()
    print("One last step: register this server with your MCP client.")
    if unconfigured:
        ids = " ".join(f"--client {c.client_id}" for c in unconfigured)
        print("Auto-configure detected client(s) with:")
        print(f"  {prefix} setup {ids} --yes")
        print()
    print("For Claude Code, run:")
    print()
    print(f"  {manual_claude_code_command(windows_system_python=windows_system_python)}")
    print()
    if sys.platform == "win32" and not windows_system_python:
        print(
            "Windows 11 Smart App Control blocking .exe? Run "
            f"`{cli_uvx_prefix(windows_system_python=True)} setup` or see https://vaultbeat.app/mcp"
        )
    else:
        print(f"Other clients: run `{prefix} setup --list`, or see https://vaultbeat.app/mcp")


def _handle_post_bind_setup(
    args: argparse.Namespace,
    *,
    windows_mode: tuple[bool, WindowsPythonPreferenceReason, WindowsSacState | None] | None = None,
) -> None:
    if windows_mode is not None:
        windows_system_python, reason, sac_state = windows_mode
    else:
        windows_system_python, reason, sac_state = _resolve_windows_python_mode(args)
    no_setup = bool(getattr(args, "no_setup", False))
    clients = detect_clients()
    detected = [c for c in clients if c.detected]
    already = [c for c in detected if c.already_configured]
    unconfigured = [c for c in detected if not c.already_configured and c.parse_error is None]

    if already:
        names = ", ".join(c.display_name for c in already)
        print()
        print(f"Vaultbeat MCP is already configured in: {names}.")

    interactive = sys.stdout.isatty() and _stdin_is_terminal()
    if not no_setup and interactive and unconfigured:
        print()
        print("Detected AI client(s) without Vaultbeat configured:")
        for client in unconfigured:
            print(f"  - {client.display_name} ({client.config_path})")
        _print_windows_python_mode_notice(
            windows_system_python=windows_system_python,
            reason=reason,
            sac_state=sac_state,
        )
        if _prompt_yes_no("Add vaultbeat-health to these client config(s) now? [Y/n]: ", default_yes=True):
            _apply_client_configs(unconfigured, windows_system_python=windows_system_python)
            return

    if not already or unconfigured:
        _print_windows_python_mode_notice(
            windows_system_python=windows_system_python,
            reason=reason,
            sac_state=sac_state,
        )
        _print_manual_client_guidance(
            windows_system_python=windows_system_python,
            unconfigured=unconfigured,
        )


def _start_binding(
    service: VaultbeatLocalService,
    args: argparse.Namespace,
    *,
    report_setup_code: bool = True,
    hard_deadline: float | None = None,
    pairing_error_ref: list[str | None] | None = None,
) -> tuple[Any, str | None, str | None]:
    """Opens the pairing session, reports `--setup-code` once, and requests
    a short 6-character pairing code plus server-sourced expiration (best-effort)."""

    session = service.start_binding(
        server_name=args.server_name,
        api_base_url=args.api_base_url,
    )
    if report_setup_code and args.setup_code:
        report_fn = getattr(service, "report_bind_started", None)
        if callable(report_fn):
            report_budget = _best_effort_budget(
                hard_deadline=hard_deadline,
                default_timeout=VaultbeatLocalService.DEFAULT_BIND_STARTED_TIMEOUT_SECONDS,
            )
            if report_budget is not None:
                with contextlib.suppress(Exception):
                    if hard_deadline is not None:
                        if _accepts_kwarg(report_fn, "timeout_sec"):
                            report_coro = report_fn(args.setup_code, timeout_sec=report_budget)
                        else:
                            report_coro = asyncio.wait_for(
                                report_fn(args.setup_code), timeout=report_budget
                            )
                    else:
                        report_coro = report_fn(args.setup_code)
                    _run_and_close(service, report_coro)
    pairing_code, code_expires_at, pairing_error = _request_pairing_session(
        service, session, hard_deadline=hard_deadline
    )
    if pairing_error_ref is not None:
        pairing_error_ref[0] = pairing_error
    return session, pairing_code, code_expires_at


def _print_bind_timeout(
    pairing_code: str | None,
    *,
    code_expires_at: datetime | None = None,
    windows_system_python: bool = False,
) -> None:
    prefix = cli_uvx_prefix(windows_system_python=windows_system_python)
    remaining = (
        (code_expires_at - datetime.now(UTC)).total_seconds()
        if pairing_code and code_expires_at is not None
        else None
    )
    if pairing_code and code_expires_at is not None and remaining is not None and remaining > 0:
        print(
            f"Wait window ended (--timeout reached), while pairing code {pairing_code} stays active until "
            f"{_format_local_clock(code_expires_at)} ({_format_mmss(remaining)} left)."
        )
        print()
        print("Next step (do not re-run `bind` while this code is still valid):")
        print(f"  1. In Vaultbeat on iPhone: {CONNECT_SERVER} -> enter {pairing_code}.")
        print(f"     ({BIND_APP_STORE_URL})")
        print("  2. Once approved on iPhone, finish pickup without minting a new code:")
        print(f"       {prefix} poll")
        print(f"  3. Only if code {pairing_code} expires before approval, run `{prefix} bind` for a fresh code.")
        return

    print("Binding timed out before approval arrived (--timeout reached).")
    print()
    print("What the phone side needs:")
    print("  1. Vaultbeat for iOS: free to install, free to connect.")
    print(f"     {BIND_APP_STORE_URL}")
    print(f"  2. In the app: {CONNECT_SERVER}")
    print("     First time through, the app walks you through setup and the")
    print("     scanner comes last, follow it to the end.")
    print("  3. Run `bind` again on your computer for a fresh code and QR:")
    print(f"       {prefix} bind")
    print()
    if pairing_code and code_expires_at is not None:
        print(f"Note: code {pairing_code} expired at {_format_local_clock(code_expires_at)}.")
    print(f"If you already tapped Approve on iPhone right before exit, `{prefix} poll` can still finish pickup.")


def _enable_windows_vt() -> bool:
    """Enable ANSI escape processing on Windows 10/11 interactive consoles."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:  # noqa: BLE001 - VT is strictly cosmetic
        return False


def _color_enabled() -> bool:
    if os.getenv("NO_COLOR", "").strip():
        return False
    term = os.getenv("TERM", "").strip().lower()
    if term == "dumb":
        return False
    return _enable_windows_vt()


def _ansi(code: str, text: str, *, enabled: bool) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if enabled else text


def _progress_bar(remaining: float, total: float, width: int = 20) -> str:
    ratio = max(0.0, min(1.0, remaining / total)) if total > 0 else 0.0
    filled = round(ratio * width)
    return "#" * filled + "." * (width - filled)


def _pad_box_line(visible: str, inner_width: int, styled: str | None = None) -> str:
    from vaultbeat_mcp_local import bind_anim

    pad = max(0, inner_width - bind_anim.display_width(visible))
    content = styled if styled is not None else visible
    return f"| {content}{' ' * pad} |"


def _compose_scene_rows(
    *,
    packet_pos: int | None,
    packet_kind: str,
    state_mode: str,
    use_color: bool,
) -> list[tuple[str, str]]:
    """Compose a 5-row, 72-col ASCII-art PC <-> VPS Relay <-> iPhone scene.

    `packet_pos` spans 0..50 (the horizontal x-offset of the 7-col packet
    crossing between the PC at cols 0..10, the VPS cloud at cols 30..42, and
    the iPhone at cols 62..70).
    """
    w = 72
    pc_art = (
        " .-------. ",
        " | [#KEY]| ",
        " |  PC   | ",
        " '-------' ",
        " /=======\\ ",
    )
    if state_mode == "bound":
        pc_art = (
            " .-------. ",
            " | [OK!] | ",
            " |  PC   | ",
            " '-------' ",
            " /=======\\ ",
        )
    relay_art = (
        "   .-----.   ",
        "  / [VPS] \\  ",
        " (  BLIND  ) ",
        "  '-------'  ",
        "   no key!   ",
    )
    phone_art = (
        " .-----. ",
        " | [=] | ",
        " |     | ",
        " |  o  | ",
        " '-----' ",
    )

    if packet_kind == "envelope":
        pkt = (".-----.", "|\\_#_/|", "'-----'")
        pkt_col = "1;38;5;42"
    elif packet_kind == "pubkey":
        pkt = (".-----.", "| PUB |", "'-----'")
        pkt_col = "1;38;5;39"
    else:
        pkt = (".-----.", "| ... |", "'-----'")
        pkt_col = "38;5;75"

    rows: list[tuple[str, str]] = []
    for r in range(5):
        plain = [" "] * w
        # Paint static devices first.
        for i, ch in enumerate(pc_art[r]):
            plain[i] = ch
        for i, ch in enumerate(relay_art[r]):
            plain[30 + i] = ch
        for i, ch in enumerate(phone_art[r]):
            plain[62 + i] = ch

        # Overlay the flying 3-line packet in rows 1..3 when between devices
        # (it passes cleanly *behind* the VPS relay box at cols 30..42).
        pkt_span: tuple[int, int] | None = None
        if packet_pos is not None and 1 <= r <= 3:
            prow = pkt[r - 1]
            start = packet_pos
            first_x = w
            last_x = -1
            for i, ch in enumerate(prow):
                x = start + i
                if 11 <= x <= 29 or 43 <= x <= 61:
                    plain[x] = ch
                    first_x = min(first_x, x)
                    last_x = max(last_x, x)
            if first_x <= last_x:
                pkt_span = (first_x, last_x + 1)

        line_str = "".join(plain)
        if not use_color:
            rows.append((line_str, line_str))
            continue

        pc_c = "1;38;5;42" if state_mode == "bound" else "1;38;5;75"
        relay_c = "38;5;245"
        phone_c = "1;38;5;42" if state_mode == "bound" else "1;38;5;117"

        def _color_at(
            x: int,
            span: tuple[int, int] | None = pkt_span,
            pcol: str = pkt_col,
            pcc: str = pc_c,
            relc: str = relay_c,
            phc: str = phone_c,
        ) -> str:
            if span is not None and span[0] <= x < span[1]:
                return pcol
            if x < 11:
                return pcc
            if 30 <= x < 43:
                return relc
            if x >= 62:
                return phc
            return "38;5;240"

        styled_parts: list[str] = []
        cur_c = _color_at(0)
        run: list[str] = []
        for x, ch in enumerate(line_str):
            nc = _color_at(x)
            if nc != cur_c:
                styled_parts.append(_ansi(cur_c, "".join(run), enabled=True))
                cur_c = nc
                run = [ch]
            else:
                run.append(ch)
        if run:
            styled_parts.append(_ansi(cur_c, "".join(run), enabled=True))
        rows.append((line_str, "".join(styled_parts)))
    return rows


def _build_e2ee_card_lines(
    *,
    frame_idx: int,
    server_name: str,
    pairing_code: str | None,
    code_expires_at: datetime | None,
    code_total_sec: float,
    wait_remaining: float | None = None,
    wait_total_sec: float | None = None,
    state_mode: str,
    use_color: bool,
    bound_packet_pos: int | None = None,
    windows_system_python: bool = False,
) -> list[str]:
    """Pure-ASCII 76-col x constant 12-row fallback card (legacy ConHost / narrow height)."""
    from vaultbeat_mcp_local import bind_anim

    inner = 72
    border_raw = "+" + "-" * (inner + 2) + "+"
    border = _ansi("38;5;240", border_raw, enabled=use_color)
    short_name = bind_anim.truncate_display_width(server_name.strip() or "Local AI Server", 18)

    def paint(code: str, s: str) -> str:
        return _ansi(code, s, enabled=use_color)

    if state_mode == "bound":
        l1_v = "[OK] Local X25519 keypair locked (private key stays inside PC)"
        l2_v = f"[OK] Sealed envelope for {short_name} via blind VPS"
        scene = _compose_scene_rows(
            packet_pos=bound_packet_pos if bound_packet_pos is not None else 18,
            packet_kind="envelope",
            state_mode="bound",
            use_color=use_color,
        )
        l5_v = "[3/3] End-to-end encrypted link ready! Only this PC can open it."
        return [
            border,
            _pad_box_line(l1_v, inner, paint("38;5;42", "[OK]") + l1_v[4:]),
            _pad_box_line(l2_v, inner, paint("38;5;42", "[OK]") + l2_v[4:]),
            _pad_box_line("", inner),
            *[_pad_box_line(pv, inner, ps) for pv, ps in scene],
            _pad_box_line("", inner),
            _pad_box_line(l5_v, inner, paint("1;38;5;42", l5_v)),
            border,
        ]

    if state_mode in ("timeout", "cancelled"):
        l1_v = "[OK] Local X25519 keypair locked (private key stays inside PC)"
        if state_mode == "cancelled":
            l2_v = "[--] Cancelled - pairing stopped"
            l5_v = (
                "Run again anytime using the same signed-Python bind command."
                if windows_system_python
                else "Run again anytime: uvx vaultbeat-apple-health@latest bind"
            )
        else:
            l2_v = "[--] Wait window ended (--timeout reached)"
            l5_v = (
                "Run again anytime (see the signed-Python bind command below)."
                if windows_system_python
                else "Run again anytime: uvx vaultbeat-apple-health@latest bind"
            )
        scene = _compose_scene_rows(
            packet_pos=None,
            packet_kind="pubkey",
            state_mode="timeout",
            use_color=use_color,
        )
        return [
            border,
            _pad_box_line(l1_v, inner, paint("38;5;42", "[OK]") + l1_v[4:]),
            _pad_box_line(l2_v, inner, paint("38;5;214", "[--]") + l2_v[4:]),
            _pad_box_line("", inner),
            *[_pad_box_line(pv, inner, ps) for pv, ps in scene],
            _pad_box_line("", inner),
            _pad_box_line(l5_v, inner, paint("38;5;214", l5_v)),
            border,
        ]

    # Live waiting animation: PUB key card flies PC -> VPS Relay -> iPhone
    positions = list(range(11, 24, 2)) + list(range(43, 56, 2))
    pkt_pos = positions[frame_idx % len(positions)]
    spinner = ("|", "/", "-", "\\")[frame_idx % 4]
    l1_v = "[OK] Local X25519 keypair locked (private key stays inside PC)"
    l2_v = f"[{spinner}]  Waiting for iPhone approval ({short_name})"
    scene = _compose_scene_rows(
        packet_pos=pkt_pos,
        packet_kind="pubkey",
        state_mode="waiting",
        use_color=use_color,
    )

    if wait_remaining is not None and wait_total_sec is not None:
        wait_bar = _progress_bar(wait_remaining, wait_total_sec, width=12)
        wait_color = "38;5;214" if wait_remaining <= 120 else "38;5;39"
        wait_v = f"Wait [{wait_bar}] {_format_mmss(wait_remaining)}"
        wait_s = f"Wait [{paint(wait_color, wait_bar)}] {paint('1;' + wait_color, _format_mmss(wait_remaining))}"
    else:
        wait_v = "Auto-rotates (Ctrl+C)"
        wait_s = paint("38;5;39", wait_v)

    if pairing_code and code_expires_at is not None:
        code_rem = (code_expires_at - datetime.now(UTC)).total_seconds()
        code_bar = _progress_bar(code_rem, code_total_sec, width=12)
        if code_rem <= 0:
            code_color, code_lbl = "38;5;196", "ROT  "
        else:
            code_color = "38;5;214" if code_rem <= 120 else "38;5;42"
            code_lbl = _format_mmss(code_rem)
        sc = bind_anim.truncate_display_width(pairing_code, 7)
        code_v = f"Code {sc} [{code_bar}] {code_lbl}"
        code_s = f"Code {paint('1;38;5;117', sc)} [{paint(code_color, code_bar)}] {paint('1;' + code_color, code_lbl)}"
    elif code_expires_at is not None:
        code_rem = (code_expires_at - datetime.now(UTC)).total_seconds()
        code_bar = _progress_bar(code_rem, code_total_sec, width=12)
        code_color = "38;5;214" if code_rem <= 120 else "38;5;42"
        code_lbl = "ROT  " if code_rem <= 0 else _format_mmss(code_rem)
        code_v = f"QR [{code_bar}] {code_lbl}"
        code_s = f"QR [{paint(code_color, code_bar)}] {paint('1;' + code_color, code_lbl)}"
    else:
        code_v = "QR active"
        code_s = paint("38;5;245", code_v)

    timer_v = f"{code_v}  |  {wait_v}"
    timer_s = f"{code_s}  {paint('38;5;240', '|')}  {wait_s}"

    return [
        border,
        _pad_box_line(l1_v, inner, paint("38;5;42", "[OK]") + l1_v[4:]),
        _pad_box_line(l2_v, inner, paint("1;38;5;75", f"[{spinner}]") + l2_v[3:]),
        _pad_box_line("", inner),
        *[_pad_box_line(pv, inner, ps) for pv, ps in scene],
        _pad_box_line("", inner),
        _pad_box_line(timer_v, inner, timer_s),
        border,
    ]


def _make_bind_live_ticker(
    *,
    code_expires_at: datetime | None,
    pairing_code: str | None = None,
    server_name: str = "Local AI Server",
    wait_total_sec: float | None = None,
    windows_system_python: bool = False,
) -> tuple[Any, Any]:
    """Compact 12-row TrueColor/256-color half-block animation with live resize guards."""
    from vaultbeat_mcp_local import bind_anim

    frames = (">..", ".>.", "..>")
    use_color = _color_enabled()
    truecolor = bind_anim.supports_truecolor()
    can_pixel = use_color and bind_anim.can_emit_utf8_half_blocks()
    code_total_sec = (
        max(1.0, (code_expires_at - datetime.now(UTC)).total_seconds())
        if code_expires_at is not None
        else 600.0
    )
    state: dict[str, Any] = {
        "idx": 0,
        "printed": False,
        "max_len": 0,
        "card_lines": 0,
        "mode": "none",
    }

    def _active_mode() -> str:
        sz = shutil.get_terminal_size((80, 24))
        if can_pixel and sz.columns >= 78 and sz.lines >= 14:
            return "pixel"
        if use_color and sz.columns >= 78 and sz.lines >= 14:
            return "ascii"
        return "line"

    def _draw_card(lines: list[str]) -> None:
        buf = "\x1b[?2026h"
        if state["card_lines"] > 0:
            buf += f"\x1b[{state['card_lines']}A"
        buf += "\r" + "\n".join(f"\x1b[2K{ln}" for ln in lines) + "\n\x1b[J\x1b[?2026l"
        sys.stdout.write(buf)
        sys.stdout.flush()
        state["card_lines"] = len(lines)
        state["printed"] = True

    def _draw_pixel(lines: list[str]) -> None:
        state["card_lines"] = bind_anim.write_utf8_frame(
            lines, prev_line_count=state["card_lines"], hide_cursor=True
        )
        state["printed"] = True

    def _clear_active_block() -> None:
        if state["mode"] == "pixel" and state["card_lines"] > 0:
            bind_anim.clear_frame(prev_line_count=state["card_lines"])
            state["card_lines"] = 0
        elif state["mode"] == "ascii" and state["card_lines"] > 0:
            sys.stdout.write(f"\x1b[?2026h\x1b[{state['card_lines']}A\r\x1b[J\x1b[?2026l")
            sys.stdout.flush()
            state["card_lines"] = 0

    def on_tick(wait_remaining: float | None) -> None:
        idx = state["idx"]
        state["idx"] += 1
        mode = _active_mode()
        bounded_total = max(1.0, wait_total_sec) if wait_total_sec is not None else None
        try:
            if state["mode"] in ("pixel", "ascii") and mode != state["mode"]:
                _clear_active_block()
            state["mode"] = mode

            if mode == "pixel":
                lines = bind_anim.render_pixel_card_lines(
                    frame_idx=idx,
                    server_name=server_name,
                    pairing_code=pairing_code,
                    code_expires_at=code_expires_at,
                    code_total_sec=code_total_sec,
                    wait_remaining=wait_remaining,
                    wait_total_sec=bounded_total,
                    state_mode="waiting",
                    truecolor=truecolor,
                    windows_system_python=windows_system_python,
                )
                _draw_pixel(lines)
                return

            if mode == "ascii":
                lines = _build_e2ee_card_lines(
                    frame_idx=idx,
                    server_name=server_name,
                    pairing_code=pairing_code,
                    code_expires_at=code_expires_at,
                    code_total_sec=code_total_sec,
                    wait_remaining=wait_remaining,
                    wait_total_sec=bounded_total,
                    state_mode="waiting",
                    use_color=use_color,
                    windows_system_python=windows_system_python,
                )
                _draw_card(lines)
                return

            cols = shutil.get_terminal_size((80, 24)).columns
            frame = frames[idx % len(frames)]
            parts = [f"[PC] --({frame})--> [Relay] --(wait)--> [iPhone]"]
            if code_expires_at is not None:
                code_rem = (code_expires_at - datetime.now(UTC)).total_seconds()
                prefix = "code" if pairing_code else "QR"
                code_label = f"{prefix} {_format_mmss(code_rem)}" if code_rem > 0 else f"{prefix} ROT"
                parts.append(code_label)
            if wait_remaining is not None:
                parts.append(f"wait {_format_mmss(wait_remaining)}")
            line = " | ".join(parts)
            if cols > 10 and len(line) > cols - 2:
                line = line[: cols - 2]
            pad = max(0, state["max_len"] - len(line))
            state["max_len"] = len(line)
            sys.stdout.write("\r" + line + (" " * pad))
            sys.stdout.flush()
            state["printed"] = True
        except Exception:  # noqa: BLE001 - cosmetic TTY status must never break bind
            return

    def _finish_pixel(final_mode: str, *, bound: bool) -> None:
        bounded_total = max(1.0, wait_total_sec) if wait_total_sec is not None else None
        final_rem = 0.0 if bounded_total is not None else None
        if not bound:
            _draw_pixel(
                bind_anim.render_pixel_card_lines(
                    frame_idx=state["idx"],
                    server_name=server_name,
                    pairing_code=pairing_code,
                    code_expires_at=code_expires_at,
                    code_total_sec=code_total_sec,
                    wait_remaining=final_rem,
                    wait_total_sec=bounded_total,
                    state_mode=final_mode,
                    truecolor=truecolor,
                    windows_system_python=windows_system_python,
                )
            )
            return
        for step_i, ex in enumerate(range(60, 6, -2)):
            _draw_pixel(
                bind_anim.render_pixel_card_lines(
                    frame_idx=state["idx"] + step_i,
                    server_name=server_name,
                    pairing_code=pairing_code,
                    code_expires_at=code_expires_at,
                    code_total_sec=code_total_sec,
                    wait_remaining=final_rem,
                    wait_total_sec=bounded_total,
                    state_mode="bound",
                    envelope_x=ex,
                    truecolor=truecolor,
                )
            )
            time.sleep(0.06)

    def _finish_ascii(final_mode: str, *, bound: bool) -> None:
        bounded_total = max(1.0, wait_total_sec) if wait_total_sec is not None else None
        final_rem = 0.0 if bounded_total is not None else None
        if not bound:
            _draw_card(
                _build_e2ee_card_lines(
                    frame_idx=state["idx"],
                    server_name=server_name,
                    pairing_code=pairing_code,
                    code_expires_at=code_expires_at,
                    code_total_sec=code_total_sec,
                    wait_remaining=final_rem,
                    wait_total_sec=bounded_total,
                    state_mode=final_mode,
                    use_color=use_color,
                    windows_system_python=windows_system_python,
                )
            )
            return
        for step_i, pos in enumerate((55, 51, 47, 43, 25, 21, 17, 13)):
            _draw_card(
                _build_e2ee_card_lines(
                    frame_idx=state["idx"] + step_i,
                    server_name=server_name,
                    pairing_code=pairing_code,
                    code_expires_at=code_expires_at,
                    code_total_sec=code_total_sec,
                    wait_remaining=final_rem,
                    wait_total_sec=bounded_total,
                    state_mode="bound",
                    use_color=use_color,
                    bound_packet_pos=pos,
                )
            )
            time.sleep(0.12)

    def finish(bound: bool, *, cancelled: bool = False, rotating: bool = False) -> None:
        if not state["printed"]:
            bind_anim.restore_cursor()
            return
        if rotating:
            try:
                if state["mode"] in ("pixel", "ascii"):
                    _clear_active_block()
                else:
                    sys.stdout.write("\r" + (" " * state["max_len"]) + "\r")
                    sys.stdout.flush()
            except Exception:  # noqa: BLE001 - cosmetic TTY status must never break bind
                return
            finally:
                bind_anim.restore_cursor()
            return
        final_mode = "bound" if bound else ("cancelled" if cancelled else "timeout")
        try:
            if state["mode"] == "pixel":
                _finish_pixel(final_mode, bound=bound)
                return
            if state["mode"] == "ascii":
                _finish_ascii(final_mode, bound=bound)
                return
            if bound:
                done_line = "[PC] <== (|\\_#_/|) == [VPS: blind] <== [iPhone] OK!"
                pad = max(0, state["max_len"] - len(done_line))
                sys.stdout.write("\r" + done_line + (" " * pad) + "\n")
            else:
                sys.stdout.write("\r" + (" " * state["max_len"]) + "\r")
            sys.stdout.flush()
        except Exception:  # noqa: BLE001 - cosmetic TTY status must never break bind
            return
        finally:
            bind_anim.restore_cursor()

    return on_tick, finish


_DEFAULT_BIND_ROTATE_SECONDS = 600.0
_MAX_BIND_ROTATE_SECONDS = 3600.0
_MAX_CONSECUTIVE_EXPIRED_ROTATIONS = 3
_EXPIRED_ROTATE_BACKOFF_SECONDS = 2.0


def _positive_timeout(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {raw!r}") from exc
    if value <= 0:
        raise argparse.ArgumentTypeError("--timeout must be a positive number of seconds")
    return value


def _resolve_cycle_window(code_expires_at: datetime | None) -> tuple[float, datetime, str]:
    """Return `(cycle_sec, effective_expires_dt, effective_expires_iso)` safe under local clock skew."""
    now_utc = datetime.now(UTC)
    if code_expires_at is not None:
        delta = (code_expires_at - now_utc).total_seconds()
        if 0 < delta <= _MAX_BIND_ROTATE_SECONDS:
            return delta, code_expires_at, code_expires_at.isoformat().replace("+00:00", "Z")
    fallback_dt = now_utc + timedelta(seconds=_DEFAULT_BIND_ROTATE_SECONDS)
    return _DEFAULT_BIND_ROTATE_SECONDS, fallback_dt, fallback_dt.isoformat().replace("+00:00", "Z")


def _print_bind_cycle_output(
    *,
    session: Any,
    pairing_code: str | None,
    code_expires_dt: datetime | None,
    wait_expires_dt: datetime | None,
    timeout_sec: int | None,
    auto_rotate: bool,
    no_qr: bool,
    page_path: Path | None,
    rotation_index: int,
    pairing_code_error: str | None = None,
    windows_system_python: bool = False,
) -> None:
    if rotation_index > 0:
        print()
        print("[rotate] Previous code and QR expired (invalidated). Generated fresh pairing code & QR:")
        print()
    deadline_lines = _format_deadlines_text(
        pairing_code=pairing_code,
        code_expires_at=code_expires_dt,
        wait_expires_at=wait_expires_dt,
        timeout_sec=timeout_sec,
        auto_rotate=auto_rotate,
        windows_system_python=windows_system_python,
    )
    if pairing_code:
        _print_pairing_banner(pairing_code, code_expires_at=code_expires_dt, wait_expires_at=wait_expires_dt)
        print()
        print(
            _PAIRING_CODE_RELAY_WARNING.format(
                code=pairing_code, connect_path=CONNECT_SERVER, deadline_lines=deadline_lines
            )
            + _tty_hint()
        )
    else:
        if pairing_code_error:
            print(
                f"Note: 6-character pairing code unavailable ({_format_pairing_code_failure_reason(pairing_code_error)}); "
                "using QR code fallback."
            )
            print()
        print(
            _format_qr_relay_warning(windows_system_python=windows_system_python)
            + "\n\n"
            + deadline_lines
            + _tty_hint()
        )

    if page_path is not None and rotation_index == 0:
        print()
        print(f"Opened local pairing page in your browser: {page_path}")
    print()
    if rotation_index == 0:
        print("[1/3] Local keypair ready (private key stays on this machine).")
    print("Scan this payload with Vaultbeat on iOS:")
    print(session.qr_payload_json)
    if not no_qr:
        try:
            _print_qr(session.qr_payload_json)
        except Exception as exc:  # noqa: BLE001 - defence in depth at the stdout boundary
            print(f"(could not draw a QR code: {exc!r} - scan the payload above)")
    print()
    print("[2/3] Waiting for approval on iPhone (only public keys cross the relay)...", flush=True)


def _poll_bind_cycle(
    *,
    service: VaultbeatLocalService,
    args: argparse.Namespace,
    server_name: str,
    pairing_code: str | None,
    ticker_expires_dt: datetime,
    poll_timeout: float,
    hard_deadline: float | None,
    explicit_wait_total: float | None,
    will_rotate_on_pending: bool,
    expected_poll_id: str | None = None,
    baseline_credentials: tuple[str | None, str | None, str | None] | None = None,
    windows_system_python: bool = False,
) -> Any:
    poll_kwargs: dict[str, Any] = {
        "timeout_sec": poll_timeout,
        "interval_sec": args.interval,
    }
    if expected_poll_id is not None and _accepts_kwarg(service.poll_until_bound, "expected_poll_id"):
        poll_kwargs["expected_poll_id"] = expected_poll_id
    if baseline_credentials is not None and _accepts_kwarg(service.poll_until_bound, "baseline_credentials"):
        poll_kwargs["baseline_credentials"] = baseline_credentials
    if not sys.stdout.isatty():
        result = _run_and_close(
            service,
            service.poll_until_bound(**poll_kwargs),
        )
        if result.status != "bound":
            external = _check_external_bind_done(service, expected_poll_id, baseline_credentials)
            if external is not None:
                return external
        return result
    on_tick, finish_ticker = _make_bind_live_ticker(
        code_expires_at=ticker_expires_dt,
        pairing_code=pairing_code,
        server_name=server_name,
        wait_total_sec=explicit_wait_total,
        windows_system_python=windows_system_python,
    )
    if hard_deadline is not None:
        tick_cb: Any = lambda _rem: on_tick(max(0.0, hard_deadline - _monotonic()))
    else:
        tick_cb = lambda _rem: on_tick(None)
    try:
        result = _run_and_close(
            service,
            service.poll_until_bound(
                **poll_kwargs,
                on_tick=tick_cb,
                tick_interval_sec=0.18,
            ),
        )
    except BaseException:
        finish_ticker(False, cancelled=True)
        raise
    if result.status != "bound":
        external = _check_external_bind_done(service, expected_poll_id, baseline_credentials)
        if external is not None:
            result = external
    remaining_after = (hard_deadline - _monotonic()) if hard_deadline is not None else None
    still_has_time = remaining_after is None or remaining_after > 0
    can_rotate_expired = (
        remaining_after is None or remaining_after > _EXPIRED_ROTATE_BACKOFF_SECONDS
    )
    if result.status == "bound":
        finish_ticker(True)
    elif (result.status != "expired" and will_rotate_on_pending and still_has_time) or (
        result.status == "expired" and can_rotate_expired
    ):
        finish_ticker(False, rotating=True)
    else:
        finish_ticker(False)
    return result


def _refresh_open_pairing_page(
    page_path: Path | None,
    *,
    qr_payload_json: str,
    pairing_code: str | None,
    server_name: str,
    effective_expires_iso: str,
    wait_expires_iso: str | None,
    auto_refresh: bool,
) -> None:
    if page_path is None:
        return
    try:
        update_pairing_page(
            page_path,
            qr_payload_json,
            pairing_code=pairing_code,
            server_name=server_name,
            code_expires_at=effective_expires_iso if pairing_code else None,
            refresh_at=effective_expires_iso,
            wait_expires_at=wait_expires_iso,
            auto_refresh=auto_refresh,
        )
    except OSError:
        print("[warn] Could not refresh browser pairing page; use the fresh code or QR printed below.")


_CODE_PRINTED_FLUSH_MAX_SECONDS = 0.25


def _emit_bind_stage(
    stage: str,
    args: argparse.Namespace,
    started_mono: float,
    *,
    win_sys_py: bool,
    has_pairing_code: bool | None = None,
    pairing_code_error: str | None = None,
    failure_phase: str | None = None,
    error: BaseException | None = None,
    wait_timeout_sec: float = 0.0,
) -> None:
    kwargs: dict[str, Any] = {
        "demo": bool(getattr(args, "demo", False)) or demo_enabled(),
        "has_timeout_flag": getattr(args, "timeout", None) is not None,
        "no_browser": bool(getattr(args, "no_browser", False)),
        "no_setup": bool(getattr(args, "no_setup", False)),
        "has_pairing_code": has_pairing_code,
        "windows_system_python": win_sys_py,
        "failure_phase": failure_phase,
        "duration_ms": (_monotonic() - started_mono) * 1000.0,
        "error": error,
        "wait_timeout_sec": wait_timeout_sec,
    }
    if has_pairing_code is False:
        kwargs["pairing_code_unavailable"] = True
        if pairing_code_error:
            kwargs["pairing_code_reason"] = pairing_code_error
    emit_bind_cli_event(stage, **kwargs)


@_scoped_windows_python_mode
def handle_bind(args: argparse.Namespace) -> int:
    started_mono = _monotonic()
    win_sys_py = False
    phase_ref = ["startup"]
    code_ref: list[bool | None] = [None]
    pairing_error_ref: list[str | None] = [None]
    superseded_ref = [False]
    terminal_emitted = False
    try:
        win_sys_py, win_sys_reason, win_sac_state = _resolve_windows_python_mode(args)
        rc = _handle_bind_impl(
            args,
            started_mono=started_mono,
            win_sys_py=win_sys_py,
            win_sys_reason=win_sys_reason,
            win_sac_state=win_sac_state,
            phase_ref=phase_ref,
            code_ref=code_ref,
            pairing_error_ref=pairing_error_ref,
            superseded_ref=superseded_ref,
        )
        if rc == 0:
            terminal_emitted = True
        if rc == 2 and not superseded_ref[0]:
            terminal_emitted = True
            _emit_bind_stage(
                "timeout",
                args,
                started_mono,
                win_sys_py=win_sys_py,
                has_pairing_code=code_ref[0],
                pairing_code_error=pairing_error_ref[0],
                wait_timeout_sec=0.8,
            )
        return rc
    except KeyboardInterrupt:
        terminal_emitted = True
        _emit_bind_stage(
            "cancelled",
            args,
            started_mono,
            win_sys_py=win_sys_py,
            has_pairing_code=code_ref[0],
            pairing_code_error=pairing_error_ref[0],
            wait_timeout_sec=0.15,
        )
        raise
    except Exception as exc:
        terminal_emitted = True
        _emit_bind_stage(
            "failed",
            args,
            started_mono,
            win_sys_py=win_sys_py,
            has_pairing_code=code_ref[0],
            pairing_code_error=pairing_error_ref[0],
            failure_phase=phase_ref[0],
            error=exc,
            wait_timeout_sec=0.8,
        )
        raise
    finally:
        # Only flush `code_printed` if no terminal telemetry event already waited,
        # so `--timeout` and Ctrl+C never stack an extra 0.25s on top of their join.
        if not terminal_emitted:
            flush_bind_cli_events(timeout_sec=_CODE_PRINTED_FLUSH_MAX_SECONDS)


def _handle_bind_impl(
    args: argparse.Namespace,
    *,
    started_mono: float,
    win_sys_py: bool,
    win_sys_reason: WindowsPythonPreferenceReason,
    win_sac_state: WindowsSacState | None,
    phase_ref: list[str],
    code_ref: list[bool | None],
    pairing_error_ref: list[str | None],
    superseded_ref: list[bool],
) -> int:
    service = _service(args)
    raw_timeout = getattr(args, "timeout", None)
    timeout_sec: int | None = int(raw_timeout) if raw_timeout is not None else None
    if timeout_sec is not None and timeout_sec <= 0:
        _print_bind_timeout(None, windows_system_python=win_sys_py)
        return 2
    hard_deadline = (_monotonic() + timeout_sec) if timeout_sec is not None else None
    wait_expires_dt = datetime.now(UTC) + timedelta(seconds=timeout_sec) if timeout_sec is not None else None
    wait_expires_iso = wait_expires_dt.isoformat().replace("+00:00", "Z") if wait_expires_dt is not None else None

    phase_ref[0] = "start_binding"
    session, pairing_code, raw_code_expires_at = _start_binding(
        service,
        args,
        report_setup_code=True,
        hard_deadline=hard_deadline,
        pairing_error_ref=pairing_error_ref,
    )
    baseline_creds = _credential_baseline(getattr(session, "config", None))
    code_ref[0] = bool(pairing_code)
    cycle_sec, effective_expires_dt, effective_expires_iso = _resolve_cycle_window(_parse_iso_utc(raw_code_expires_at))
    server_name = str(
        getattr(getattr(session, "config", None), "server_name", None)
        or getattr(args, "server_name", "Local AI Server")
    )
    initial_remaining = (hard_deadline - _monotonic()) if hard_deadline is not None else None
    if initial_remaining is not None and initial_remaining <= 0:
        _print_bind_timeout(None, windows_system_python=win_sys_py)
        return 2
    initial_auto_refresh = initial_remaining is None or initial_remaining > cycle_sec

    with open_pairing_page_session(
        session.qr_payload_json,
        pairing_code=pairing_code,
        server_name=server_name,
        code_expires_at=effective_expires_iso if pairing_code else None,
        refresh_at=effective_expires_iso,
        wait_expires_at=wait_expires_iso,
        auto_refresh=initial_auto_refresh,
        no_browser=bool(getattr(args, "no_browser", False)),
    ) as page_path:
        rotation_index = 0
        consecutive_expired = 0
        while True:
            session_poll_id = getattr(session, "poll_id", None)
            external_pre = _check_external_bind_done(service, session_poll_id, baseline_creds)
            if external_pre is not None:
                result = external_pre
                break
            if _is_session_superseded(service, session_poll_id):
                superseded_ref[0] = True
                print("A newer bind session was started by another process; stopping without overwriting it.")
                return 2
            remaining_hard = (hard_deadline - _monotonic()) if hard_deadline is not None else None
            if remaining_hard is not None and remaining_hard <= 0:
                _print_bind_timeout(None, windows_system_python=win_sys_py)
                return 2
            capped_by_timeout = remaining_hard is not None and remaining_hard <= cycle_sec
            _print_bind_cycle_output(
                session=session,
                pairing_code=pairing_code,
                code_expires_dt=effective_expires_dt if pairing_code else None,
                wait_expires_dt=wait_expires_dt,
                timeout_sec=timeout_sec,
                auto_rotate=not capped_by_timeout,
                no_qr=bool(args.no_qr),
                page_path=page_path,
                rotation_index=rotation_index,
                pairing_code_error=pairing_error_ref[0],
                windows_system_python=win_sys_py,
            )
            if rotation_index == 0:
                if hard_deadline is None:
                    code_printed_wait = _CODE_PRINTED_FLUSH_MAX_SECONDS
                else:
                    code_printed_wait = max(
                        0.0,
                        min(
                            _CODE_PRINTED_FLUSH_MAX_SECONDS,
                            (hard_deadline - _monotonic()) - _MIN_BIND_POLL_RESERVE_SECONDS,
                        ),
                    )
                _emit_bind_stage(
                    "code_printed",
                    args,
                    started_mono,
                    win_sys_py=win_sys_py,
                    has_pairing_code=bool(pairing_code),
                    pairing_code_error=pairing_error_ref[0],
                    wait_timeout_sec=code_printed_wait,
                )
            phase_ref[0] = "poll"
            if hard_deadline is not None:
                poll_remaining = hard_deadline - _monotonic()
                if poll_remaining <= 0:
                    _print_bind_timeout(
                        pairing_code,
                        code_expires_at=effective_expires_dt if pairing_code else None,
                        windows_system_python=win_sys_py,
                    )
                    return 2
                if capped_by_timeout or poll_remaining <= cycle_sec:
                    capped_by_timeout = True
                    poll_timeout: float = poll_remaining
                else:
                    poll_timeout = min(float(max(1, round(cycle_sec))), poll_remaining)
                    if poll_remaining <= poll_timeout:
                        capped_by_timeout = True
            else:
                poll_timeout = max(1, round(cycle_sec))
            result = _poll_bind_cycle(
                service=service,
                args=args,
                server_name=server_name,
                pairing_code=pairing_code,
                ticker_expires_dt=effective_expires_dt,
                poll_timeout=poll_timeout,
                hard_deadline=hard_deadline,
                explicit_wait_total=float(timeout_sec) if timeout_sec is not None else None,
                will_rotate_on_pending=not capped_by_timeout,
                expected_poll_id=session_poll_id,
                baseline_credentials=baseline_creds,
                windows_system_python=win_sys_py,
            )
            if result.status == "bound":
                break
            external_after = _check_external_bind_done(service, session_poll_id, baseline_creds)
            if external_after is not None:
                result = external_after
                break
            if _is_session_superseded(service, session_poll_id):
                superseded_ref[0] = True
                print("A newer bind session was started by another process; stopping without overwriting it.")
                return 2
            after_remaining = (hard_deadline - _monotonic()) if hard_deadline is not None else None
            if (capped_by_timeout and result.status != "expired") or (
                after_remaining is not None and after_remaining <= 0
            ):
                active_code = None if result.status == "expired" else pairing_code
                _print_bind_timeout(
                    active_code,
                    code_expires_at=effective_expires_dt if active_code else None,
                    windows_system_python=win_sys_py,
                )
                return 2
            if result.status == "expired":
                consecutive_expired += 1
                if consecutive_expired >= _MAX_CONSECUTIVE_EXPIRED_ROTATIONS:
                    raise RuntimeError("Cloud repeatedly returned expired pairing sessions; check your network or try again.")
                if after_remaining is not None and after_remaining <= _EXPIRED_ROTATE_BACKOFF_SECONDS:
                    _print_bind_timeout(None, windows_system_python=win_sys_py)
                    return 2
                time.sleep(_EXPIRED_ROTATE_BACKOFF_SECONDS)
                external_post_sleep = _check_external_bind_done(service, session_poll_id, baseline_creds)
                if external_post_sleep is not None:
                    result = external_post_sleep
                    break
                if _is_session_superseded(service, session_poll_id):
                    superseded_ref[0] = True
                    print("A newer bind session was started by another process; stopping without overwriting it.")
                    return 2
                if hard_deadline is not None and (hard_deadline - _monotonic()) <= 0:
                    _print_bind_timeout(None, windows_system_python=win_sys_py)
                    return 2
            else:
                consecutive_expired = 0
            external_pre_rotate = _check_external_bind_done(service, session_poll_id, baseline_creds)
            if external_pre_rotate is not None:
                result = external_pre_rotate
                break
            if _is_session_superseded(service, session_poll_id):
                superseded_ref[0] = True
                print("A newer bind session was started by another process; stopping without overwriting it.")
                return 2
            rotation_index += 1
            phase_ref[0] = "start_binding"
            session, pairing_code, raw_code_expires_at = _start_binding(
                service,
                args,
                report_setup_code=False,
                hard_deadline=hard_deadline,
                pairing_error_ref=pairing_error_ref,
            )
            baseline_creds = _credential_baseline(getattr(session, "config", None))
            code_ref[0] = bool(pairing_code)
            cycle_sec, effective_expires_dt, effective_expires_iso = _resolve_cycle_window(_parse_iso_utc(raw_code_expires_at))
            next_remaining = (hard_deadline - _monotonic()) if hard_deadline is not None else None
            if next_remaining is not None and next_remaining <= 0:
                _print_bind_timeout(None, windows_system_python=win_sys_py)
                return 2
            _refresh_open_pairing_page(
                page_path,
                qr_payload_json=session.qr_payload_json,
                pairing_code=pairing_code,
                server_name=server_name,
                effective_expires_iso=effective_expires_iso,
                wait_expires_iso=wait_expires_iso,
                auto_refresh=next_remaining is None or next_remaining > cycle_sec,
            )

    print(f"[3/3] Bound local MCP server: {result.server_id}")
    _emit_bind_stage(
        "bound",
        args,
        started_mono,
        win_sys_py=win_sys_py,
        has_pairing_code=code_ref[0],
        pairing_code_error=pairing_error_ref[0],
        wait_timeout_sec=0.8,
    )
    phase_ref[0] = "post_bind"
    _handle_post_bind_setup(
        args,
        windows_mode=(win_sys_py, win_sys_reason, win_sac_state),
    )
    _print_trial_status(result)
    _print_starter_prompts()
    return 0


def _resolve_setup_targets(args: argparse.Namespace, clients: list[DetectedClient]) -> list[DetectedClient]:
    by_id = {c.client_id: c for c in clients}
    requested: list[str] = list(getattr(args, "client", None) or [])
    if not requested:
        return [c for c in clients if c.detected]
    targets: list[DetectedClient] = []
    seen: set[str] = set()
    for name in requested:
        if name == "all":
            for client in clients:
                if client.detected and client.client_id not in seen:
                    targets.append(client)
                    seen.add(client.client_id)
        elif name in by_id and name not in seen:
            targets.append(by_id[name])
            seen.add(name)
    return targets


def _print_client_list(clients: list[DetectedClient]) -> None:
    print("Supported local MCP clients:")
    for client in clients:
        if client.parse_error:
            state = f"detected (config error: {client.parse_error})"
        elif client.already_configured:
            state = "configured"
        elif client.detected:
            state = "detected (not configured)"
        else:
            state = "not detected"
        print(f"  {client.client_id:<15} {client.display_name:<15} [{state}]  {client.config_path}")


def _print_setup_preview(targets: list[DetectedClient], *, windows_system_python: bool) -> None:
    for client in targets:
        print(f"--- {client.display_name} ({client.config_path}) ---")
        print(render_preview_snippet(client, windows_system_python=windows_system_python).rstrip())
        print()


@_scoped_windows_python_mode
def handle_setup(args: argparse.Namespace) -> int:
    windows_system_python, reason, sac_state = _resolve_windows_python_mode(args)
    clients = detect_clients()

    if getattr(args, "list", False):
        _print_client_list(clients)
        return 0

    targets = _resolve_setup_targets(args, clients)
    if not targets:
        print("No supported AI client installations were detected automatically.")
        print("Pass --client <name> to target one directly, or run --list to see config paths.")
        _print_windows_python_mode_notice(
            windows_system_python=windows_system_python,
            reason=reason,
            sac_state=sac_state,
        )
        _print_manual_client_guidance(windows_system_python=windows_system_python, unconfigured=[])
        return 0

    if getattr(args, "dry_run", False):
        print("Dry run (no files modified):")
        _print_windows_python_mode_notice(
            windows_system_python=windows_system_python,
            reason=reason,
            sac_state=sac_state,
        )
        print()
        _print_setup_preview(targets, windows_system_python=windows_system_python)
        return 0

    if getattr(args, "yes", False):
        _print_windows_python_mode_notice(
            windows_system_python=windows_system_python,
            reason=reason,
            sac_state=sac_state,
        )
        failures = _apply_client_configs(targets, windows_system_python=windows_system_python)
        return 0 if failures == 0 else 1

    if sys.stdout.isatty() and _stdin_is_terminal():
        print("Will add or update vaultbeat-health in:")
        for client in targets:
            print(f"  - {client.display_name} ({client.config_path})")
        _print_windows_python_mode_notice(
            windows_system_python=windows_system_python,
            reason=reason,
            sac_state=sac_state,
        )
        if not _prompt_yes_no("Write these client config file(s) (with backups)? [Y/n]: ", default_yes=True):
            print("Cancelled. No files were modified.")
            return 0
        failures = _apply_client_configs(targets, windows_system_python=windows_system_python)
        return 0 if failures == 0 else 1

    print("Non-interactive session: refusing to edit client configs without --yes.")
    _print_windows_python_mode_notice(
        windows_system_python=windows_system_python,
        reason=reason,
        sac_state=sac_state,
    )
    print("Preview of the configuration entry:")
    print()
    _print_setup_preview(targets, windows_system_python=windows_system_python)
    ids = " ".join(f"--client {c.client_id}" for c in targets)
    prefix = cli_uvx_prefix(windows_system_python=windows_system_python)
    print(f"To apply automatically, run:\n  {prefix} setup {ids} --yes")
    return 2


def handle_poll(args: argparse.Namespace) -> int:
    service = _service(args)
    result = _run_and_close(service, service.poll_once())
    if result.status == "expired":
        win_sys_py, _ = resolve_windows_system_python()
        next_cmd = f"{cli_uvx_prefix(windows_system_python=win_sys_py)} bind"
        detail = (
            "Pairing code expired before approval arrived. "
            f"Run `{next_cmd}` to get a fresh pairing code and QR."
        )
        _print_json(
            {
                "status": result.status,
                "server_id": result.server_id,
                "request_id": result.request_id,
                "detail": detail,
                "next_command": next_cmd,
            }
        )
        print(detail, file=sys.stderr)
        return 3
    _print_json(
        {
            "status": result.status,
            "server_id": result.server_id,
            "request_id": result.request_id,
        }
    )
    return 0 if result.status == "bound" else 2


def _resolve_http_token(store: ConfigStore) -> str | None:
    # Pre-rename TETHER_ env var honored as a fallback for existing setups.
    env_token = os.getenv("VAULTBEAT_MCP_HTTP_TOKEN", "").strip() or os.getenv("TETHER_MCP_HTTP_TOKEN", "").strip()
    if env_token:
        return env_token
    config = store.load()
    return config.http_token if config else None


def _print_http_token(token: str, args: argparse.Namespace) -> None:
    url = f"http://{args.host}:{args.port}{args.path}"
    snippet = {
        "servers": {
            "vaultbeat-local": {
                "type": "http",
                "url": url,
                "headers": {"Authorization": f"Bearer {token}"},
            }
        }
    }
    print("HTTP bearer token (store it securely; shown only once):")
    print(f"  {token}")
    print()
    print("Send it from your MCP client as:")
    print(f"  Authorization: Bearer {token}")
    print()
    print("Example mcp.json (VS Code / Cursor style):")
    print(json.dumps(snippet, indent=2))


def handle_serve(args: argparse.Namespace) -> int:
    # Imported lazily: the MCP SDK import chain is ~1.4s, which every OTHER
    # subcommand (the CLI data path) must not pay.
    from vaultbeat_mcp_local.mcp_server import run_mcp_server

    store = _store(args)
    is_http = args.transport in ("http", "streamable-http")

    if args.generate_token:
        _print_http_token(store.ensure_http_token(), args)
        return 0

    if args.show_token:
        config = store.load()
        stored = config.http_token if config else None
        if not stored:
            win_sys_py, _ = resolve_windows_system_python()
            cmd = (
                f"{cli_uvx_prefix(windows_system_python=True)} serve --generate-token"
                if win_sys_py
                else "vaultbeat-apple-health serve --generate-token"
            )
            print(f"No HTTP token set. Run `{cmd}` first.")
            return 1
        print(stored)
        return 0

    token: str | None = None
    if is_http and not args.no_token:
        token = _resolve_http_token(store)
        if token:
            print(
                f"HTTP bearer auth enabled (token {token[:6]}..., len {len(token)}). "
                "Run `serve --show-token` to reveal it."
            )

    run_mcp_server(
        store,
        transport=args.transport,
        host=args.host,
        port=args.port,
        path=args.path,
        json_response=not args.sse_response,
        stateless_http=not args.stateful_http,
        token=token,
        allow_remote=args.allow_remote,
    )
    return 0


def _add_setup_code_argument(bind_parser: Any) -> None:
    """`--setup-code` (GitHub #106): the code the phone's onboarding minted and put
    in the command it handed this computer. See `_start_binding`."""

    bind_parser.add_argument(
        "--setup-code",
        default=None,
        help=(
            "The code the Vaultbeat iOS app shows during setup (VB-XXXXXXXX). "
            "With it, the app sees this computer start and tells you when to scan. "
            "Optional: binding works the same without it."
        ),
    )


def _add_bind_ux_arguments(bind_parser: Any) -> None:
    bind_parser.add_argument(
        "--no-qr",
        action="store_true",
        help=(
            "Print the pairing payload as text only, without the QR block. For "
            "terminals that mangle block characters - scan it from another device "
            "or paste it manually."
        ),
    )
    bind_parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not open the offline local QR pairing page in a web browser.",
    )
    bind_parser.add_argument(
        "--no-setup",
        action="store_true",
        help="Skip the interactive post-bind prompt to configure detected local AI clients.",
    )
    win_mode = bind_parser.add_mutually_exclusive_group()
    win_mode.add_argument(
        "--windows-system-python",
        action="store_true",
        help=(
            "Force the Windows 11 Smart App Control system-Python uvx config variant "
            "when configuring AI clients after binding (auto-enabled on Windows when "
            "Smart App Control is active or launched via python -m)."
        ),
    )
    win_mode.add_argument(
        "--standard-uvx",
        action="store_true",
        help=(
            "Force the standard uvx config variant even on Windows when Smart App "
            "Control or python -m auto-detection would otherwise pick system Python."
        ),
    )
    _add_setup_code_argument(bind_parser)


def _add_bind_parser(subparsers: Any) -> None:
    bind_parser = subparsers.add_parser("bind", help="Show a QR payload and wait for iOS authorization.")
    bind_parser.add_argument(
        "--server-name",
        default="Local AI Server",
        help=(
            "Label shown in the iOS app's authorized-server list. Give each machine "
            "its own name (e.g. 'work laptop') - otherwise every server you bind "
            "carries the same default and you cannot tell them apart later, "
            "including when deciding which one is safe to remove. "
            "(default: %(default)s)"
        ),
    )
    bind_parser.add_argument(
        "--api-base-url",
        default=DEFAULT_API_BASE_URL,
        help="Vaultbeat cloud endpoint. Change only for self-hosting. (default: %(default)s)",
    )
    bind_parser.add_argument(
        "--timeout",
        type=_positive_timeout,
        default=None,
        help=(
            "Optional maximum SECONDS to wait for iPhone approval before exiting. "
            "By default, `bind` keeps waiting until bound with no timeout (auto-rotating "
            "the pairing code and QR every 10 minutes; stopping only on sustained network "
            "outage or Ctrl+C). Pairing is free on every plan."
        ),
    )
    bind_parser.add_argument(
        "--interval",
        type=float,
        default=7.0,
        help=(
            "SECONDS between checks for the scan. Lowering this is not faster - "
            "below ~6s it trips the server's rate limit and the bind fails. "
            "(default: %(default)s)"
        ),
    )
    _add_bind_ux_arguments(bind_parser)
    bind_parser.set_defaults(func=handle_bind)


def _add_setup_parser(subparsers: Any) -> None:
    setup_parser = subparsers.add_parser(
        "setup",
        help="Detect installed local AI clients and safely add vaultbeat-health to their config.",
    )
    setup_parser.add_argument(
        "--list",
        action="store_true",
        help="List supported AI clients, detection state, and config paths without writing.",
    )
    setup_parser.add_argument(
        "--client",
        action="append",
        choices=[*SUPPORTED_CLIENT_IDS, "all"],
        help="Target specific AI client(s) (may be passed more than once, or 'all').",
    )
    setup_parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Write config changes without interactive confirmation (creates a .bak backup first).",
    )
    setup_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the config snippet and target path without modifying any files.",
    )
    win_mode = setup_parser.add_mutually_exclusive_group()
    win_mode.add_argument(
        "--windows-system-python",
        action="store_true",
        help=(
            "Force the Windows 11 Smart App Control system-Python uvx variant "
            "(--python-preference only-system); auto-enabled on Windows when Smart "
            "App Control is active or launched via python -m."
        ),
    )
    win_mode.add_argument(
        "--standard-uvx",
        action="store_true",
        help=(
            "Force the standard uvx entry even on Windows when Smart App Control "
            "or python -m auto-detection would otherwise pick system Python."
        ),
    )
    setup_parser.set_defaults(func=handle_setup)


def _add_serve_parser(subparsers: Any) -> None:
    serve_parser = subparsers.add_parser("serve", help="Run the MCP server over stdio or streamable HTTP.")
    serve_parser.add_argument(
        "--transport",
        choices=["stdio", "http", "streamable-http"],
        default="stdio",
        help="MCP transport. `http` is an alias for `streamable-http`.",
    )
    serve_parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host when using HTTP transport.")
    serve_parser.add_argument("--port", type=int, default=8000, help="HTTP bind port when using HTTP transport.")
    serve_parser.add_argument("--path", default="/mcp", help="HTTP endpoint path when using HTTP transport.")
    serve_parser.add_argument(
        "--sse-response",
        action="store_true",
        help="Use SSE-style HTTP responses instead of JSON responses.",
    )
    serve_parser.add_argument(
        "--stateful-http",
        action="store_true",
        help="Disable stateless HTTP mode for clients that require sessions.",
    )
    serve_parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Permit binding a non-loopback host (requires a token); confirms intentional network exposure.",
    )
    serve_parser.add_argument(
        "--generate-token",
        action="store_true",
        help="Generate and persist an HTTP bearer token, print it once with client config, then exit.",
    )
    serve_parser.add_argument(
        "--show-token",
        action="store_true",
        help="Print the stored HTTP bearer token and exit.",
    )
    serve_parser.add_argument(
        "--no-token",
        action="store_true",
        help="Loopback only: serve HTTP without bearer auth.",
    )
    serve_parser.set_defaults(func=handle_serve)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vaultbeat-apple-health")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", help="Path to config JSON. Defaults to ~/.tether/mcp-local/config.json.")
    parser.add_argument(
        "--demo",
        action="store_true",
        help=(
            "Serve SYNTHETIC health records instead of reading a real account. No "
            "binding, no network, no decryption; write commands refuse. For trying "
            "the tools out or reproducing a bug without handing over a key. Applies "
            "to this invocation only - equivalent to setting VAULTBEAT_DEMO=1."
        ),
    )

    subparsers = parser.add_subparsers(dest="command", required=False)  # main() handles bare (#75)

    init_parser = subparsers.add_parser("init", help="Generate a local keypair and config file.")
    init_parser.add_argument("--server-name", default="Local AI Server")
    init_parser.add_argument("--api-base-url", default=DEFAULT_API_BASE_URL)
    init_parser.set_defaults(func=handle_init)

    _add_bind_parser(subparsers)
    _add_setup_parser(subparsers)

    poll_parser = subparsers.add_parser("poll", help="Poll once for a pending iOS authorization.")
    poll_parser.set_defaults(func=handle_poll)

    status_parser = subparsers.add_parser("status", help="Show local binding state.")
    status_parser.set_defaults(func=handle_status)

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Self-diagnose the install and binding (config, key, cloud reachability, data round-trip).",
    )
    doctor_parser.add_argument("--json", action="store_true", help="Machine-readable output.")
    doctor_parser.set_defaults(func=handle_doctor)

    _add_serve_parser(subparsers)

    return parser


def _stdin_is_terminal() -> bool:
    stdin = sys.stdin
    if stdin is None:
        return False
    try:
        return stdin.isatty()
    except (ValueError, OSError):  # closed or detached stream
        return False


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    raw = sys.argv[1:] if argv is None else list(argv)
    args = parser.parse_args(raw)

    # A bare `uvx vaultbeat-apple-health` is what every directory that builds its
    # config from the MCP Registry hands out, because the Registry entry carried
    # no package arguments (#75). Until 0.9.2 that exited with a usage error on
    # the user's machine — the first step of the main acquisition path failing
    # where no telemetry could see it. An MCP client launches us with stdin on a
    # pipe, so a non-terminal stdin means "be the server". A person at a terminal
    # gets the help instead: a stdio server would sit there looking hung.
    # The notice goes to stderr — stdout is the MCP protocol stream.
    if args.command is None:
        if _stdin_is_terminal():
            parser.print_help()
            win_sys_py, _ = resolve_windows_system_python()
            cmd_prefix = (
                cli_uvx_prefix(windows_system_python=True)
                if win_sys_py
                else "vaultbeat-apple-health"
            )
            print(
                f"\nPair this computer with the iPhone app:  {cmd_prefix} bind\n"
                f"Your AI client runs the server with:      {cmd_prefix} serve --transport stdio"
            )
            return 2
        print(
            "vaultbeat-apple-health: no command given and stdin is not a terminal; "
            "starting the MCP server over stdio (same as `serve --transport stdio`).",
            file=sys.stderr,
        )
        args = parser.parse_args([*raw, "serve"])

    # Set here, once, rather than inside `_service()` / `_store()`: `serve` never
    # goes through either — it hands a ConfigStore to `run_mcp_server`, which asks
    # `demo_enabled()` itself — so a flag applied in the service factory would be
    # silently ignored by the one subcommand a reviewer is most likely to run.
    #
    # Only ever set, never unset: `--demo` turns demo mode ON, and its absence
    # means "whatever the environment already said", so a wrapper that exports
    # VAULTBEAT_DEMO keeps working.
    if getattr(args, "demo", False):
        os.environ[DEMO_ENV] = "1"

    try:
        return int(args.func(args))
    except Exception as error:  # noqa: BLE001 - top-level CLI handler: report, never a stack trace
        # Always name the exception type. Several failures this CLI actually hits
        # stringify to nothing — `httpx.ReadTimeout` is the worst of them, and it
        # is also the most common (Supabase edge cold starts). Printing only
        # `str(error)` turned three consecutive cold-backup failures on
        # 2026-07-27 into a bare `error:` with zero diagnostic content; finding
        # the cause meant bypassing this handler and calling `args.func(args)` by
        # hand to see the traceback.
        detail = str(error)
        kind = type(error).__name__
        parser.exit(1, f"error: {kind}: {detail}\n" if detail else f"error: {kind}\n")


if __name__ == "__main__":
    raise SystemExit(main())
