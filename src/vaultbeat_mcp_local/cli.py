from __future__ import annotations

import argparse
import asyncio
import io
import json
import os
import sys
from pathlib import Path
from typing import Any

from vaultbeat_mcp_local import __version__
from vaultbeat_mcp_local.app_paths import CONNECT_SERVER, RESYNC
from vaultbeat_mcp_local.demo import DEMO_ENV
from vaultbeat_mcp_local.service import VaultbeatLocalService
from vaultbeat_mcp_local.store import DEFAULT_API_BASE_URL, ConfigStore


def _store(args: argparse.Namespace) -> ConfigStore:
    return ConfigStore(Path(args.config).expanduser() if args.config else None)


def _service(args: argparse.Namespace) -> VaultbeatLocalService:
    return VaultbeatLocalService(_store(args))


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


_QR_RELAY_WARNING = """\
NOTE FOR AI AGENTS RELAYING THIS OUTPUT: read before you answer the user.

You are about to receive a QR code drawn with block characters. Receiving it
does NOT mean the user can see it. Many agent front-ends (Hermes' TUI, chat
clients, log viewers, anything that re-renders tool output) drop those
characters, leaving the user a blank gap while you read a perfectly good QR
code. You cannot detect this from your side.

So do not tell the user the QR code appeared, and do not ask them to scan
"the code above". Tell them to run this in a real terminal themselves:

    uvx vaultbeat-apple-health@latest bind

If they say they see nothing, that is the expected outcome: it is your
rendering layer, not their mistake, and not a bug in Vaultbeat."""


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
        print("Could not render a QR code (the `qrcode` package is missing).")
        print("Scan the payload above with the Vaultbeat app, or reinstall with:")
        print("  uvx --refresh vaultbeat-apple-health bind")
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


def _start_binding(service: VaultbeatLocalService, args: argparse.Namespace) -> Any:
    """Opens the pairing session, then — with `--setup-code` — tells the phone that
    handed out the code that the computer side is running (GitHub #106).

    The report goes BEFORE the QR code is drawn, so the phone's onboarding can say
    "scan now" while the code is on screen. Silent and bounded (3 s): nothing it
    does can stop the bind.
    """

    session = service.start_binding(
        server_name=args.server_name,
        api_base_url=args.api_base_url,
    )
    if args.setup_code:
        _run_and_close(service, service.report_bind_started(args.setup_code))
    return session


def handle_bind(args: argparse.Namespace) -> int:
    service = _service(args)
    session = _start_binding(service, args)
    # 🔴 Say this BEFORE the QR, and say it to the agent rather than to the human.
    #
    # An agent relaying this command CANNOT know whether the person can see the
    # QR code: it receives bytes, not a screen. Hermes' TUI drops the block
    # characters the code is drawn with, so the user gets a blank gap — and the
    # agent, reading a tool result that plainly contains a QR code, told them
    # "The QR code has popped up!" (observed 2026-08-17). That is worse than a plain
    # failure: the user is being pointed confidently at nothing, and concludes
    # they did something wrong.
    #
    # The fix has to come from here, because the agent has no way to check. It
    # cannot see its own rendering layer, and there is no signal in the protocol
    # that says "your output survived". So the CLI states the uncertainty and
    # names the one action that always works.
    #
    # ⚠️ Written for a machine reader on purpose — imperative, and about what NOT
    # to claim. "Some terminals may not display this correctly" is the polite
    # phrasing and it does not work: an agent reads it as a caveat and proceeds
    # to assert the code appeared anyway.
    print(_QR_RELAY_WARNING + _tty_hint())
    print()
    print("Scan this payload with Vaultbeat on iOS:")
    print(session.qr_payload_json)
    if not args.no_qr:
        # 🔴 Drawing the code is BEST-EFFORT; claiming the pairing is not.
        #
        # `_print_qr` handles the encoding failures it can name and degrades with
        # something useful to say. This catch is for the ones it cannot — a
        # broken pipe, a closed stdout, a future qrcode release that raises
        # somewhere new. Whatever it is, the session on the server is already
        # open and the payload is already printed above, so the only unrecoverable
        # outcome is not reaching `poll_until_bound` — which is exactly what
        # happened on GBK Windows until 0.7.2.
        #
        # `Exception`, not `BaseException`: Ctrl-C must still stop the command.
        try:
            _print_qr(session.qr_payload_json)
        except Exception as exc:  # noqa: BLE001 - defence in depth at the stdout boundary
            print(f"(could not draw a QR code: {exc!r} - scan the payload above)")

    result = _run_and_close(
        service,
        service.poll_until_bound(timeout_sec=args.timeout, interval_sec=args.interval),
    )
    if result.status != "bound":
        # Until 0.2.8 this said only "still pending, re-run poll", which tells a
        # first-time reader nothing. `uvx vaultbeat-apple-health` installs cleanly for
        # anyone, so the people who reach this line are usually the ones who
        # never read the README — and the reason no scan arrived is almost
        # always that the phone side is not ready.
        #
        # ⚠️ This block said "Pro-only — Free and Plus accounts cannot complete a
        # pairing" until 2026-08-17. That was true and is now false: connecting
        # is open to every tier.
        #
        # 🔴 It must not mention Pro, subscriptions or trials AT ALL: onboarding
        # copy invites users to try the app first, then the app shows plan terms.
        # The first replacement here still
        # said "no subscription needed — 3 days of Pro free", which reads as
        # helpful and is not: it puts a price and a deadline in front of someone
        # who has not yet seen the product work. This text is ACQUISITION copy —
        # its only job is to get the app installed and the QR scanned. The app
        # shows what the plan is, once there is something to have an opinion
        # about. Same rule as `server.json`'s description and the website: what a
        # stranger reads first should be the reason to come, not the terms.
        #
        # The App Store link deliberately carries the numeric id and NO slug.
        # The slug follows the app's display name, so the ones written across
        # the site, the public README and research-facts.json all still say
        # `tether-ai-health-sync` and will break on the rename; id-only never
        # does.
        print("Binding is still pending: nothing scanned this within the timeout.")
        print()
        # Step 2 names a screen the reader does not land on first. Opening
        # "Connect an AI server" for the first time starts a GUIDE — the scanner
        # is its last step — and this block's own reasoning below establishes
        # that the likeliest reader here has never opened the app at all (they
        # were installing it while bind timed out). So this is precisely the
        # reader for whom "scan the QR from that screen" describes a screen that
        # is not in front of them, and the failure is silent: they see a walk-
        # through, conclude they are in the wrong place, and go looking.
        #
        # Same sentence, same fix, third copy. The site's two (`support/page.tsx`
        # :92 rich text and :104 plain) were corrected in edf8222; this one was
        # not found by that audit because it lives in another language in another
        # part of the repo. `VaultbeatMCPGuideSheet.swift:442` stays as it is on
        # purpose — its reader is INSIDE the guide already, so for them the
        # sentence is true. Whether a shared sentence is wrong depends on where
        # its reader is standing, which is also why grepping for the string is
        # not enough to decide.
        print("What the phone side needs:")
        print("  1. Vaultbeat for iOS: free to install, free to connect.")
        print(f"     {BIND_APP_STORE_URL}")
        print(f"  2. In the app: {CONNECT_SERVER}")
        print("     First time through, the app walks you through setup and the")
        print("     scanner comes last, follow it to the end.")
        print("  3. Scan the QR above from that screen.")
        print()
        # 🔴 The two cases have DIFFERENT answers, and the previous single
        # paragraph gave the wrong one to whichever reader was in the other case.
        #
        # It said the resume window is "~5 more minutes", derived from `bind`
        # giving up at 300s while the pending row lives 600s. That arithmetic
        # assumes the row is created when bind starts. It is not: the row is
        # written by `mcp_bind_local_server`, which the PHONE calls with its own
        # JWT when the code is scanned (20260811090000, `now() + interval '10
        # minutes'`). So the clock starts at the scan, not at bind — a user who
        # has not scanned yet has no clock running at all, and one who scanned a
        # moment ago has the full ten minutes rather than five.
        #
        # Which matters because the likeliest reader here has NOT scanned: they
        # were installing the app while bind timed out. The old text opened with
        # "Already scanned it?" and told them their window was half gone.
        #
        # The command is `vaultbeat-apple-health` (the distribution name since
        # the 0.6.2 rename). `vaultbeat-mcp` / `vaultbeat-mcp-local` survive as
        # console-script aliases for pre-rename installs, but the documented
        # install path everywhere (site, skill.md, README) is
        # `uvx vaultbeat-apple-health` — and uvx resolves entry points by PACKAGE
        # name, so `uvx vaultbeat-mcp-local poll` fails outright with "not found
        # in the package registry" and `uvx vaultbeat-mcp poll` installs the
        # frozen old distribution (Invariant 67). Printing either to the one
        # reader who by definition has not read the README was the worst
        # possible place to get this wrong.
        print("Not scanned yet? The QR above is still good, nothing expires until")
        print("someone scans it. Scan it FIRST, then pick the pairing back up with:")
        print("  uvx vaultbeat-apple-health poll")
        print()
        print("Already scanned? You have 10 minutes from the moment you scanned to")
        print("run that same command. After that, run `uvx vaultbeat-apple-health bind` for")
        print("a fresh code.")
        print()
        # Ordering matters and the failure is counter-intuitive: the pairing row
        # is created BY THE SCAN, so polling before scanning finds no row and the
        # endpoint correctly answers `expired` — whose own advice is to re-run
        # `bind`. Following that mints a new pollID and invalidates the QR still
        # on screen, turning "one scan away" into "cannot complete". Cheap to
        # warn about, expensive to discover.
        print("(Running poll BEFORE scanning reports `expired`, that is just")
        print(" 'no scan has arrived', not a dead code. Don't re-run bind on it;")
        print(" a new bind replaces the QR you are looking at.)")
        return 2

    print(f"Bound local MCP server: {result.server_id}")
    # vb-003 (2026-08-26): binding succeeds, but the AGENT still cannot reach
    # this server until it is registered with the MCP client — and this success
    # message used to say "Go ask your AI" while omitting that step entirely.
    # A user who did as told found Claude listing zero vaultbeat tools and
    # concluded the product was broken. The registration command belongs HERE,
    # at the exact moment the user is looking at a terminal that just said
    # everything worked.
    print()
    print("One last step: register this server with your MCP client.")
    print("For Claude Code, run:")
    print()
    print("  claude mcp add vaultbeat-health -- uvx vaultbeat-apple-health@latest serve --transport stdio")
    print()
    print("(Other clients: see https://vaultbeat.app/mcp for setup lines.)")
    # ⚠️ Informational, NOT a sales line. The acquisition copy above deliberately
    # says nothing about plans; this is the other side of that rule — once the
    # thing is working, the user is entitled to know what they have. So it states
    # a date and stops. No "subscribe to keep it", no price: at this moment the
    # user has had zero seconds of the product, and asking for money before they
    # have felt it is exactly the ordering the owner rejected.
    #
    # Absent for a grandfathered user, a trial already running, or an edge
    # deployment older than 2026-08-17 — saying nothing is correct in all three,
    # so this stays conditional rather than guessing a date.
    # 🔴 Two separate facts, and merging them is what made this line false.
    #
    # It read "Full access to your health data is on until <date>" until
    # 2026-09-06. The trial unlocks the AI INTERFACE; it does not lift the
    # UPLOAD WINDOW, which Invariant 72 (free-tier-uploads-seven-days, shipped
    # 2026-09-03) clamps to 7 days for `.trial` exactly as for `.free`. The two
    # were one sentence, so adding the clamp made the sentence a falsehood with
    # nothing anywhere going red.
    #
    # 🔑 And it was false EVERY time it printed, not occasionally: a fresh trial
    # clock is suppressed for grandfathered users, for a trial already running,
    # and for paid Pro (20260819063000_no_trial_clock_for_paid.sql) — i.e. for
    # precisely the accounts that are NOT clamped. `trial_ends_at` is non-nil if
    # and only if the reader is on the 7-day window.
    #
    # Why the second line is not a sales line despite naming Pro: without the
    # reason, a user who asks for a month and receives a week has a working
    # product that looks broken, and the obvious next move is to re-sync or
    # re-pair — neither of which can ever help. Stating the boundary is what
    # makes the short answer legible. Still no price, still no "subscribe now".
    if result.trial_ends_at:
        print()
        print(TRIAL_UNLOCK_LINE.format(date=result.trial_ends_at[:10]))
        print(UPLOAD_WINDOW_LINE)
        print("Once registered above, go ask your AI something: that is what this was for.")
    return 0


def handle_poll(args: argparse.Namespace) -> int:
    service = _service(args)
    result = _run_and_close(service, service.poll_once())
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
            print("No HTTP token set. Run `vaultbeat-apple-health serve --generate-token` first.")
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


def _add_bind_parser(subparsers: Any) -> None:
    bind_parser = subparsers.add_parser("bind", help="Show a QR payload and wait for iOS authorization.")
    # Every option carries help text because `bind` is the first command a new user
    # runs, and until 2026-08-11 `bind --help` printed the flag names and nothing
    # else — not even the units on --timeout. --server-name matters most: it defaults
    # to a generic label, so a user with several machines ends up with a list of
    # identically-named servers and no way to tell which is which.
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
        type=int,
        default=300,
        # 🔴 Read "SECONDS to keep the QR code valid ... or subscribe first"
        # until 2026-09-07. Both halves were wrong, and wrong in the same
        # direction: they made pairing sound narrower and more conditional than
        # it is, at the first command anyone runs.
        #
        # · This flag does not govern the QR's lifetime. It is how long THIS
        #   COMMAND waits. The pairing row on the cloud lives 600s
        #   (`mcp-bind-local` sets expires_at = now + 600000), so at the default
        #   the QR OUTLIVES the wait by five minutes — raising it up to that
        #   ceiling costs nothing. Saying the flag keeps the QR valid implies
        #   the opposite: that a timeout kills the code you are looking at.
        # · Pairing is open on EVERY plan. The `vaultbeat_poll_binding` tool (gone
        #   in 0.9.0) said so in its docstring ("Connecting is open on every
        #   plan, so there is no tier to check"), so this line had the package
        #   contradicting itself — and the half a new user reads first is the
        #   one that puts a price in front of the one step that has none.
        help=(
            "SECONDS this command waits for the phone scan before giving up. "
            "Pairing is free on every plan; raise this if you still need to "
            "install the iOS app. The QR stays scannable for 10 minutes either "
            "way. (default: %(default)s)"
        ),
    )
    # 7.0s keeps polling under the cloud's 10/min IP rate limit (60/7 ≈ 8.6/min);
    # the old 3.0s default (20/min) self-tripped a 429 on first bind.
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
    bind_parser.add_argument(
        "--no-qr",
        action="store_true",
        help=(
            "Print the pairing payload as text only, without the QR block. For "
            "terminals that mangle block characters - scan it from another device "
            "or paste it manually."
        ),
    )
    _add_setup_code_argument(bind_parser)
    bind_parser.set_defaults(func=handle_bind)


def build_parser() -> argparse.ArgumentParser:
    # `--help` is where a stuck user checks what this thing is called. Reporting
    # the deprecated alias there sent them toward a name that `uvx` — the only
    # install path the docs give — cannot resolve.
    parser = argparse.ArgumentParser(prog="vaultbeat-apple-health")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", help="Path to config JSON. Defaults to ~/.tether/mcp-local/config.json.")
    # 🔴 A FLAG AND AN ENV VAR, NEVER A CONFIG FIELD. Both die with the process.
    # A persisted `"demo": true` would survive a reboot while being invisible in
    # every screen anyone looks at — and weeks later "how did I sleep last week?"
    # would get a confident, plausible, entirely fabricated answer about a real
    # person's health. That failure has no loud edge; it just quietly stops being
    # true. The cost of this choice is that demo mode must be re-stated on every
    # invocation, which is the point.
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
            print(
                "\nPair this computer with the iPhone app:  vaultbeat-apple-health bind\n"
                "Your AI client runs the server with:      vaultbeat-apple-health serve --transport stdio"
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
