"""Offline, self-contained local HTML pairing page with crisp vector QR and 6-character code.

No external CDN, no network requests, no third-party JavaScript, and no private
keys. The generated HTML carries only the public pairing payload (`pollID`,
`publicKeyBase64`, `serverName`) rendered as an inline SVG QR code plus the
optional 6-character pairing code.
"""

from __future__ import annotations

import contextlib
import html
import os
import secrets
import sys
import tempfile
import time
import webbrowser
from collections.abc import Iterator
from pathlib import Path

from vaultbeat_mcp_local.app_paths import CONNECT_SERVER

_HEADLESS_ENV_VARS = ("SSH_CONNECTION", "SSH_TTY", "CI")

_PAGE_CSS = """\
    :root {
      color-scheme: light;
      --canvas: #faf5ec;
      --surface: #ffffff;
      --ink: #161614;
      --muted: #5c5a54;
      --border: #e7dfd1;
      --accent: #0b66c3;
      --accent-soft: #eef5fc;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 28px 16px;
      background: var(--canvas);
      color: var(--ink);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    main {
      width: 100%;
      max-width: 460px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 20px;
      padding: 28px 24px 24px;
      box-shadow: 0 12px 36px rgba(22, 22, 20, 0.07);
      text-align: center;
    }
    .eyebrow {
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--accent);
      margin-bottom: 6px;
    }
    h1 {
      margin: 0 0 6px;
      font-size: 22px;
      line-height: 1.25;
      letter-spacing: -0.02em;
    }
    .subtitle {
      margin: 0 0 20px;
      font-size: 14px;
      color: var(--muted);
    }
    .code-card {
      background: var(--accent-soft);
      border: 1px solid #d4e5f7;
      border-radius: 14px;
      padding: 16px 14px;
      margin-bottom: 18px;
    }
    .code-label {
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.1em;
      color: var(--accent);
      margin-bottom: 6px;
    }
    .code-value {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 38px;
      font-weight: 700;
      letter-spacing: 0.12em;
      color: var(--ink);
      line-height: 1.1;
      user-select: all;
    }
    .code-hint {
      margin-top: 8px;
      font-size: 13px;
      color: var(--muted);
    }
    .qr-frame {
      display: inline-flex;
      padding: 16px;
      background: #ffffff;
      border: 1px solid var(--border);
      border-radius: 16px;
      margin-bottom: 20px;
    }
    .qr-frame svg {
      display: block;
      width: 248px;
      height: 248px;
    }
    .timers {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 10px;
      margin: 0 0 18px;
      text-align: left;
    }
    .timer-card {
      background: #f8f5ee;
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 10px 12px;
      transition: border-color 0.2s ease, background 0.2s ease;
    }
    .timer-card.is-warning {
      background: #fff8eb;
      border-color: #f0c975;
    }
    .timer-card.is-expired {
      background: #fef2f2;
      border-color: #f2b8b5;
    }
    .timer-label {
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
    }
    .timer-value {
      margin-top: 3px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 20px;
      font-weight: 700;
      color: var(--ink);
      font-variant-numeric: tabular-nums;
    }
    .timer-card.is-warning .timer-value { color: #9a6700; }
    .timer-card.is-expired .timer-value { color: #b42318; }
    .timer-sub {
      margin-top: 2px;
      font-size: 11px;
      color: var(--muted);
      line-height: 1.35;
    }
    .e2ee-flow {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 6px;
      padding: 14px 10px 16px;
      margin: 0 0 18px;
      border-radius: 14px;
      background: #f5f8fc;
      border: 1px solid #d9e7f6;
      text-align: center;
    }
    .e2ee-node {
      flex: 0 0 92px;
      font-size: 11px;
      line-height: 1.3;
      color: var(--ink);
    }
    .e2ee-node-badge {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 34px;
      height: 34px;
      border-radius: 10px;
      background: #ffffff;
      border: 1px solid #cfe0f5;
      color: var(--accent);
      margin-bottom: 5px;
    }
    .e2ee-node-badge.relay {
      background: #f1efe9;
      border-color: var(--border);
      color: var(--muted);
    }
    .e2ee-node strong {
      display: block;
      font-size: 11.5px;
      font-weight: 650;
    }
    .e2ee-node span {
      display: block;
      font-size: 10px;
      color: var(--muted);
      margin-top: 1px;
    }
    .e2ee-link {
      flex: 1;
      min-width: 36px;
      height: 34px;
      position: relative;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .e2ee-track {
      width: 100%;
      height: 2px;
      background: repeating-linear-gradient(
        to right,
        rgba(11, 102, 195, 0.35) 0 5px,
        transparent 5px 9px
      );
      border-radius: 2px;
      position: relative;
      overflow: hidden;
    }
    .e2ee-packet {
      position: absolute;
      top: 50%;
      left: 0;
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--accent);
      box-shadow: 0 0 0 3px rgba(11, 102, 195, 0.16);
      transform: translate(-50%, -50%);
      animation: vb-travel 2.4s ease-in-out infinite;
    }
    .e2ee-packet.delay {
      animation-name: vb-travel-rtl;
      animation-delay: 1.2s;
    }
    .e2ee-caption {
      position: absolute;
      bottom: -8px;
      font-size: 9.5px;
      font-weight: 600;
      color: var(--muted);
      white-space: nowrap;
    }
    @keyframes vb-travel {
      0% { left: 6%; opacity: 0; }
      15% { opacity: 1; }
      85% { opacity: 1; }
      100% { left: 94%; opacity: 0; }
    }
    @keyframes vb-travel-rtl {
      0% { left: 94%; opacity: 0; }
      15% { opacity: 1; }
      85% { opacity: 1; }
      100% { left: 6%; opacity: 0; }
    }
    @media (prefers-reduced-motion: reduce) {
      .e2ee-packet { animation: none; left: 50%; opacity: 1; }
    }
    ol.steps {
      text-align: left;
      margin: 0 0 18px;
      padding: 0 0 0 20px;
      font-size: 14px;
      line-height: 1.55;
      color: var(--ink);
    }
    ol.steps li {
      margin-bottom: 6px;
    }
    .footer-note {
      margin: 0;
      padding: 12px 14px;
      border-radius: 10px;
      background: #f5f2eb;
      color: var(--muted);
      font-size: 13px;
      font-weight: 500;
    }"""


def _qr_svg(payload: str) -> str:
    """Render `payload` as a self-contained crisp vector SVG QR code."""
    import qrcode  # type: ignore[import-untyped]

    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=1,
        border=4,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    matrix: list[list[bool]] = qr.get_matrix()
    size = len(matrix)

    # Combine every dark module into one single SVG path for sharp rendering at
    # any display DPI without subpixel seams between adjacent rects.
    segments = [
        f"M{x},{y}h1v1h-1z"
        for y, row in enumerate(matrix)
        for x, dark in enumerate(row)
        if dark
    ]
    path_data = "".join(segments)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" '
        f'width="280" height="280" role="img" aria-label="Vaultbeat pairing QR code" '
        f'shape-rendering="crispEdges">'
        f'<rect width="{size}" height="{size}" fill="#ffffff"/>'
        f'<path d="{path_data}" fill="#111111"/>'
        f"</svg>"
    )


_TIMER_JS = """\
  (function () {
    function pad(n) { return n < 10 ? "0" + n : String(n); }
    var reloadScheduled = false;
    function scheduleReload() {
      if (reloadScheduled) return;
      reloadScheduled = true;
      window.setTimeout(function () { window.location.reload(); }, 2000);
    }
    function updateCard(card) {
      var iso = card.getAttribute("data-expires-at");
      var valEl = card.querySelector(".timer-value");
      var subEl = card.querySelector(".timer-sub");
      var expiredMsg = card.getAttribute("data-expired-msg") || "Expired";
      var autoRefresh = card.getAttribute("data-auto-refresh") === "true";
      var ts = iso ? Date.parse(iso) : NaN;
      if (!valEl || Number.isNaN(ts)) return;
      var secs = Math.max(0, Math.ceil((ts - Date.now()) / 1000));
      var mm = Math.floor(secs / 60);
      var ss = secs % 60;
      valEl.textContent = pad(mm) + ":" + pad(ss);
      card.classList.remove("is-warning", "is-expired");
      if (secs <= 0) {
        card.classList.add("is-expired");
        if (subEl) subEl.textContent = expiredMsg;
        if (autoRefresh) scheduleReload();
      } else if (secs <= 120) {
        card.classList.add("is-warning");
      }
    }
    var cards = Array.prototype.slice.call(document.querySelectorAll(".timer-card[data-expires-at]"));
    if (!cards.length) return;
    cards.forEach(updateCard);
    window.setInterval(function () { cards.forEach(updateCard); }, 1000);
  })();"""


def _render_e2ee_flow(safe_server: str) -> str:
    return (
        '<section class="e2ee-flow" aria-label="End-to-end encryption flow">'
        '<div class="e2ee-node">'
        '<div class="e2ee-node-badge" aria-hidden="true">'
        '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M2 20h20"/></svg>'
        "</div>"
        f"<strong>{safe_server}</strong>"
        "<span>Private key stays here</span>"
        "</div>"
        '<div class="e2ee-link" aria-hidden="true">'
        '<div class="e2ee-track"></div>'
        '<span class="e2ee-packet"></span>'
        '<span class="e2ee-caption">Public key</span>'
        "</div>"
        '<div class="e2ee-node">'
        '<div class="e2ee-node-badge relay" aria-hidden="true">'
        '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/></svg>'
        "</div>"
        "<strong>Cloud relay</strong>"
        "<span>Metadata &amp; ciphertext</span>"
        "</div>"
        '<div class="e2ee-link" aria-hidden="true">'
        '<div class="e2ee-track"></div>'
        '<span class="e2ee-packet delay"></span>'
        '<span class="e2ee-caption">Sealed copy</span>'
        "</div>"
        '<div class="e2ee-node">'
        '<div class="e2ee-node-badge" aria-hidden="true">'
        '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        '<rect x="6" y="2" width="12" height="20" rx="2"/><path d="M11 18h2"/></svg>'
        "</div>"
        "<strong>iPhone</strong>"
        "<span>Encrypts data</span>"
        "</div>"
        "</section>"
    )


def _render_timers_block(
    *,
    code_expires_at: str | None,
    refresh_at: str | None,
    wait_expires_at: str | None,
    auto_refresh: bool,
) -> str:
    cards: list[str] = []
    auto_attr = ' data-auto-refresh="true"' if auto_refresh else ""
    if code_expires_at:
        safe_code_exp = html.escape(code_expires_at, quote=True)
        if auto_refresh:
            label_text = "Code &amp; QR refresh in"
            expired_msg = "Refreshing with a fresh code &amp; QR (old code invalidated)…"
            sub_msg = "Auto-refreshes with a new code &amp; QR at 00:00 so old screenshots expire."
        else:
            label_text = "Code expires in"
            expired_msg = "Code expired — run bind again for a fresh code &amp; QR."
            sub_msg = "Re-run bind if the timer hits 00:00."
        cards.append(
            f'<div class="timer-card" data-expires-at="{safe_code_exp}"{auto_attr} '
            f'data-expired-msg="{expired_msg}">'
            f'<div class="timer-label">{label_text}</div>'
            '<div class="timer-value">--:--</div>'
            f'<div class="timer-sub">{sub_msg}</div>'
            "</div>"
        )
    elif refresh_at and auto_refresh:
        safe_refresh = html.escape(refresh_at, quote=True)
        cards.append(
            f'<div class="timer-card" data-expires-at="{safe_refresh}" data-auto-refresh="true" '
            'data-expired-msg="Refreshing with a fresh QR code (old QR invalidated)…">'
            '<div class="timer-label">QR refreshes in</div>'
            '<div class="timer-value">--:--</div>'
            '<div class="timer-sub">Auto-rotates at 00:00 so stale QR codes cannot be reused.</div>'
            "</div>"
        )
    if wait_expires_at:
        safe_wait_exp = html.escape(wait_expires_at, quote=True)
        cards.append(
            f'<div class="timer-card" data-expires-at="{safe_wait_exp}" '
            'data-expired-msg="Terminal stopped polling — if the code above is still valid, approve on iPhone and run poll (or re-run bind once expired).">'
            '<div class="timer-label">Terminal waits for</div>'
            '<div class="timer-value">--:--</div>'
            '<div class="timer-sub">Explicit --timeout active for this session.</div>'
            "</div>"
        )
    if not cards:
        return ""
    return '<section class="timers" aria-label="Pairing countdowns">' + "".join(cards) + "</section>"


def render_pairing_html(
    qr_payload_json: str,
    *,
    pairing_code: str | None = None,
    server_name: str | None = None,
    code_expires_at: str | None = None,
    refresh_at: str | None = None,
    wait_expires_at: str | None = None,
    auto_refresh: bool = False,
) -> str:
    """Build a standalone offline HTML page displaying the QR SVG, 6-character code, timers, and E2EE flow."""
    svg_markup = _qr_svg(qr_payload_json)
    safe_server = html.escape((server_name or "Local AI Server").strip() or "Local AI Server")
    safe_connect = html.escape(CONNECT_SERVER)
    timers_block = _render_timers_block(
        code_expires_at=code_expires_at if pairing_code else None,
        refresh_at=refresh_at,
        wait_expires_at=wait_expires_at,
        auto_refresh=auto_refresh,
    )
    e2ee_flow_block = _render_e2ee_flow(safe_server)
    timer_script = f"  <script>\n{_TIMER_JS}\n  </script>\n" if timers_block else ""

    code_block = ""
    step_two = "Scan the QR code above with your iPhone."
    if pairing_code:
        safe_code = html.escape(pairing_code)
        code_block = (
            '<section class="code-card" aria-label="6-character pairing code">'
            '<div class="code-label">6-CHARACTER PAIRING CODE</div>'
            f'<div class="code-value">{safe_code}</div>'
            '<div class="code-hint">Enter this code in the Vaultbeat iPhone app, '
            "or scan the QR code below.</div>"
            "</section>"
        )
        step_two = (
            f"Enter <strong>{safe_code}</strong> or scan the QR code above to authorize "
            f"<strong>{safe_server}</strong>."
        )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"  <title>Pair Vaultbeat - {safe_server}</title>\n"
        f"  <style>\n{_PAGE_CSS}\n  </style>\n"
        "</head>\n"
        "<body>\n"
        "  <main>\n"
        '    <div class="eyebrow">Vaultbeat Apple Health MCP</div>\n'
        "    <h1>Pair this computer</h1>\n"
        f'    <p class="subtitle">Server label: <strong>{safe_server}</strong></p>\n'
        f"    {timers_block}\n"
        f"    {code_block}\n"
        f'    <div class="qr-frame">{svg_markup}</div>\n'
        f"    {e2ee_flow_block}\n"
        '    <ol class="steps">\n'
        f"      <li>Open <strong>Vaultbeat</strong> on your iPhone and go to "
        f"<strong>{safe_connect}</strong>.</li>\n"
        f"      <li>{step_two}</li>\n"
        "    </ol>\n"
        '    <p class="footer-note">Keep your terminal window open until it says Bound. '
        "Private keys never leave your devices; the relay sees only public keys, pairing metadata, and ciphertext.</p>\n"
        "  </main>\n"
        f"{timer_script}"
        "</body>\n"
        "</html>\n"
    )


def write_pairing_page(
    qr_payload_json: str,
    *,
    pairing_code: str | None = None,
    server_name: str | None = None,
    code_expires_at: str | None = None,
    refresh_at: str | None = None,
    wait_expires_at: str | None = None,
    auto_refresh: bool = False,
    directory: Path | None = None,
) -> Path:
    """Write the offline pairing HTML page to a restricted (0600) temp file."""
    target_dir = directory if directory is not None else Path(tempfile.gettempdir())
    target_dir.mkdir(parents=True, exist_ok=True)
    html_text = render_pairing_html(
        qr_payload_json,
        pairing_code=pairing_code,
        server_name=server_name,
        code_expires_at=code_expires_at,
        refresh_at=refresh_at,
        wait_expires_at=wait_expires_at,
        auto_refresh=auto_refresh,
    )
    filename = f"vaultbeat-pair-{os.getpid()}-{secrets.token_hex(6)}.html"
    path = target_dir / filename
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(html_text)
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


def update_pairing_page(
    path: Path,
    qr_payload_json: str,
    *,
    pairing_code: str | None = None,
    server_name: str | None = None,
    code_expires_at: str | None = None,
    refresh_at: str | None = None,
    wait_expires_at: str | None = None,
    auto_refresh: bool = False,
) -> None:
    """Atomically replace an open pairing HTML page in-place with rotated code & QR."""
    html_text = render_pairing_html(
        qr_payload_json,
        pairing_code=pairing_code,
        server_name=server_name,
        code_expires_at=code_expires_at,
        refresh_at=refresh_at,
        wait_expires_at=wait_expires_at,
        auto_refresh=auto_refresh,
    )
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(html_text)
        with contextlib.suppress(OSError):
            os.chmod(tmp_path, 0o600)
        for attempt in range(3):
            try:
                os.replace(tmp_path, path)
                break
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.1)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def should_open_browser(
    *,
    no_browser: bool = False,
    platform_name: str | None = None,
    env: dict[str, str] | None = None,
    stdout_isatty: bool | None = None,
) -> bool:
    """Return True only when a local interactive graphical desktop session is present."""
    if no_browser:
        return False
    active_env = os.environ if env is None else env
    for key in _HEADLESS_ENV_VARS:
        if active_env.get(key, "").strip():
            return False
    is_tty = sys.stdout.isatty() if stdout_isatty is None else stdout_isatty
    if not is_tty:
        return False
    plat = sys.platform if platform_name is None else platform_name
    if plat.startswith("linux"):
        return bool(
            active_env.get("DISPLAY", "").strip()
            or active_env.get("WAYLAND_DISPLAY", "").strip()
        )
    return plat in {"darwin", "win32"}


_MIN_CLEANUP_ON_ERROR_SECONDS = 5.0


@contextlib.contextmanager
def open_pairing_page_session(
    qr_payload_json: str,
    *,
    pairing_code: str | None = None,
    server_name: str | None = None,
    code_expires_at: str | None = None,
    refresh_at: str | None = None,
    wait_expires_at: str | None = None,
    auto_refresh: bool = False,
    no_browser: bool = False,
) -> Iterator[Path | None]:
    """Best-effort open the local pairing HTML page in a browser and clean it up on exit.

    Yields the temporary file path when opened, or `None` when skipped/unavailable.
    Any browser or filesystem error is swallowed so `bind` is never blocked.
    If an exception aborts the session within a few seconds of launching the
    browser, the temp file is left briefly so the async browser tab does not
    immediately hit File Not Found (it contains no private keys or tokens).
    """
    if not should_open_browser(no_browser=no_browser):
        yield None
        return

    page_path: Path | None = None
    opened_at: float | None = None
    try:
        page_path = write_pairing_page(
            qr_payload_json,
            pairing_code=pairing_code,
            server_name=server_name,
            code_expires_at=code_expires_at,
            refresh_at=refresh_at,
            wait_expires_at=wait_expires_at,
            auto_refresh=auto_refresh,
        )
        opened = webbrowser.open(page_path.as_uri())
        if not opened:
            page_path.unlink(missing_ok=True)
            page_path = None
        else:
            opened_at = time.monotonic()
    except Exception:  # noqa: BLE001 - browser launch is strictly best-effort
        if page_path is not None:
            with contextlib.suppress(OSError):
                page_path.unlink(missing_ok=True)
            page_path = None

    completed_normally = False
    interrupted = False
    try:
        yield page_path
        completed_normally = True
    except KeyboardInterrupt:
        interrupted = True
        raise
    finally:
        should_unlink = page_path is not None and (
            completed_normally
            or interrupted
            or opened_at is None
            or (time.monotonic() - opened_at) >= _MIN_CLEANUP_ON_ERROR_SECONDS
        )
        if should_unlink and page_path is not None:
            with contextlib.suppress(OSError):
                page_path.unlink(missing_ok=True)
