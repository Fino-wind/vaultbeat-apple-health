"""Dependency-free compact TrueColor/256-color Unicode half-block (`U+2584`) E2EE pairing animation.

Renders a crisp 74x16 pixel canvas (74 columns x 8 terminal rows, wrapped in a
strictly constant 76-col x 12-row card across every state) where each character
cell stacks two square RGB pixels (top pixel = ANSI background, bottom pixel =
ANSI foreground).

Safety invariants:
- Pure ASCII prose everywhere; `HALF_BLOCK` (`U+2584`) is the sole non-ASCII
  module constant and leaves strictly via `sys.stdout.buffer` as UTF-8.
- Gates Windows half-block output on modern terminals (`WT_SESSION`, `ConEmuPID`,
  or VS Code) because legacy `cp936` ConHost renders `U+2584` as 2 columns wide.
- Automatically maps RGB -> xterm-256 on terminals without TrueColor (such as
  macOS stock `Terminal.app`), and falls back cleanly on small/non-TTY streams.
"""

from __future__ import annotations

import atexit
import math
import os
import sys
import unicodedata
from datetime import UTC, datetime

HALF_BLOCK = "\u2584"
CANVAS_W = 74
CANVAS_H = 16  # even -> 8 terminal rows
CARD_WIDTH = CANVAS_W + 2  # 76 cols (border + 74 + border)
CARD_HEIGHT = 12  # strictly constant across waiting, bound, timeout, cancelled

RGB = tuple[int, int, int]

# Palette: clear semantic separation (gold = private key locked on PC,
# cyan = public key in transit, emerald = sealed envelope & verified unlock,
# amber/red = blind VPS reject/lock flash).
BG: RGB = (16, 20, 30)
BG_AURA: RGB = (22, 30, 46)

# Laptop / PC (10x9 at x=3..12, y=4..12)
PC_SHELL: RGB = (166, 180, 202)
PC_SHELL_DK: RGB = (92, 106, 128)
PC_SCREEN: RGB = (18, 30, 48)
PC_SCREEN_OK: RGB = (16, 62, 46)
PC_BASE: RGB = (200, 212, 228)
PRIV_KEY_GOLD: RGB = (250, 204, 68)

# Cloud / VPS (11x9 at x=32..42, y=3..11)
CLOUD_HI: RGB = (176, 188, 206)
CLOUD_MID: RGB = (122, 134, 154)
CLOUD_DK: RGB = (76, 86, 106)
RELAY_LOCK_DARK: RGB = (38, 44, 58)
RELAY_AMBER: RGB = (248, 180, 62)
RELAY_REJECT_RED: RGB = (248, 113, 113)

# iPhone (8x11 at x=63..70, y=3..13)
PHONE_FRAME: RGB = (178, 190, 208)
PHONE_FRAME_DK: RGB = (82, 92, 112)
PHONE_SCREEN: RGB = (12, 24, 44)
PHONE_ISLAND: RGB = (8, 12, 20)
PHONE_BLUE: RGB = (56, 189, 248)

# Flying sprites
PUB_KEY_CYAN: RGB = (56, 196, 255)
PUB_KEY_HI: RGB = (186, 234, 255)
PUB_KEY_DK: RGB = (28, 132, 214)

ENV_PAPER: RGB = (248, 250, 252)
ENV_FOLD: RGB = (108, 124, 148)
ENV_EDGE: RGB = (146, 162, 184)
ENV_SEAL: RGB = (16, 185, 129)
ENV_SEAL_HI: RGB = (110, 231, 183)

ACCENT_BLUE: RGB = (56, 189, 248)
ACCENT_GREEN: RGB = (52, 211, 153)
ACCENT_AMBER: RGB = (251, 191, 36)
ACCENT_RED: RGB = (248, 113, 113)
SHADOW: RGB = (8, 10, 16)

_ANSI_256_CACHE: dict[RGB, int] = {}
_CURSOR_HIDDEN = False


def _restore_cursor_atexit() -> None:
    if _CURSOR_HIDDEN:
        try:
            sys.stdout.write("\x1b[?25h")
            sys.stdout.flush()
        except Exception:  # noqa: BLE001 - best-effort exit cleanup
            return


atexit.register(_restore_cursor_atexit)


def _blend(dst: RGB, src: RGB, alpha: float) -> RGB:
    a = max(0.0, min(1.0, alpha))
    return (
        int(dst[0] * (1.0 - a) + src[0] * a),
        int(dst[1] * (1.0 - a) + src[1] * a),
        int(dst[2] * (1.0 - a) + src[2] * a),
    )


def display_width(text: str) -> int:
    """Terminal column width counting East Asian Wide/Fullwidth characters as 2."""
    total = 0
    for ch in text:
        total += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return total


def truncate_display_width(text: str, max_cols: int) -> str:
    """Truncate text so its terminal column width never exceeds `max_cols`."""
    out: list[str] = []
    used = 0
    for ch in text:
        cw = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if used + cw > max_cols:
            break
        out.append(ch)
        used += cw
    return "".join(out)


def _rgb_to_256(rgb: RGB) -> int:
    cached = _ANSI_256_CACHE.get(rgb)
    if cached is not None:
        return cached
    r, g, b = rgb
    if r == g == b:
        if r < 8:
            idx = 16
        elif r > 248:
            idx = 231
        else:
            idx = round(((r - 8) / 247) * 24) + 232
    else:
        ri = round(r / 255 * 5)
        gi = round(g / 255 * 5)
        bi = round(b / 255 * 5)
        idx = 16 + 36 * ri + 6 * gi + bi
    _ANSI_256_CACHE[rgb] = idx
    return idx


def supports_truecolor() -> bool:
    """Detect 24-bit TrueColor support (explicitly False on macOS Apple_Terminal)."""
    ct = os.getenv("COLORTERM", "").strip().lower()
    if ct in ("truecolor", "24bit"):
        return True
    if os.getenv("WT_SESSION") or os.getenv("KITTY_WINDOW_ID") or os.getenv("KONSOLE_VERSION"):
        return True
    tp = os.getenv("TERM_PROGRAM", "").strip()
    if tp == "Apple_Terminal":
        return False
    return tp in {"iTerm.app", "WezTerm", "ghostty", "vscode", "Hyper", "Tabby"}


def can_emit_utf8_half_blocks() -> bool:
    """True when stdout is a real TTY safe for UTF-8 half-block (`U+2584`) frames."""
    if os.getenv("NO_COLOR", "").strip():
        return False
    term = os.getenv("TERM", "").strip().lower()
    if term == "dumb":
        return False
    if not sys.stdout.isatty():
        return False
    if getattr(sys.stdout, "buffer", None) is None:
        return False
    if sys.platform == "win32":
        if os.getenv("PYTHONLEGACYWINDOWSSTDIO", "").strip():
            return False
        tp = os.getenv("TERM_PROGRAM", "").strip().lower()
        if not (os.getenv("WT_SESSION") or os.getenv("ConEmuPID") or tp == "vscode"):
            return False
    return True


def _build_base_bg() -> list[list[RGB]]:
    """Precomputed flat base + 2 stepped subtle aura rings around VPS (zero per-frame hypot)."""
    buf = [[BG for _ in range(CANVAS_W)] for _ in range(CANVAS_H)]
    for y in range(CANVAS_H):
        for x in range(CANVAS_W):
            d = math.hypot((x - 37) * 0.65, y - 7.5)
            if d < 10.5:
                buf[y][x] = BG_AURA
    return buf


_BASE_BG = _build_base_bg()


class PixelCanvas:
    def __init__(self, width: int = CANVAS_W, height: int = CANVAS_H) -> None:
        self.w = width
        self.h = height
        if width == CANVAS_W and height == CANVAS_H:
            self.buf = [row[:] for row in _BASE_BG]
        else:
            self.buf = [[BG for _ in range(width)] for _ in range(height)]

    def px(self, x: int, y: int, color: RGB, alpha: float = 1.0) -> None:
        if 0 <= x < self.w and 0 <= y < self.h:
            self.buf[y][x] = color if alpha >= 1.0 else _blend(self.buf[y][x], color, alpha)

    def rect(self, x0: int, y0: int, x1: int, y1: int, color: RGB, alpha: float = 1.0) -> None:
        for y in range(max(0, y0), min(self.h, y1 + 1)):
            for x in range(max(0, x0), min(self.w, x1 + 1)):
                self.px(x, y, color, alpha)

    def circle(self, cx: float, cy: float, r: float, color: RGB, alpha: float = 1.0) -> None:
        x0, x1 = int(cx - r - 1), int(cx + r + 2)
        y0, y1 = int(cy - r - 1), int(cy + r + 2)
        for y in range(max(0, y0), min(self.h, y1)):
            for x in range(max(0, x0), min(self.w, x1)):
                if math.hypot(x - cx, y - cy) <= r:
                    self.px(x, y, color, alpha)

    def to_ansi_lines(self, *, truecolor: bool = True) -> list[str]:
        lines: list[str] = []
        for y in range(0, self.h, 2):
            parts: list[str] = []
            prev_key: tuple[object, object] | None = None
            for x in range(self.w):
                top = self.buf[y][x]
                bot = self.buf[y + 1][x]
                if truecolor:
                    key: tuple[object, object] = (top, bot)
                    if key != prev_key:
                        parts.append(
                            f"\x1b[48;2;{top[0]};{top[1]};{top[2]}m"
                            f"\x1b[38;2;{bot[0]};{bot[1]};{bot[2]}m"
                        )
                        prev_key = key
                else:
                    ti, bi = _rgb_to_256(top), _rgb_to_256(bot)
                    key = (ti, bi)
                    if key != prev_key:
                        parts.append(f"\x1b[48;5;{ti}m\x1b[38;5;{bi}m")
                        prev_key = key
                parts.append(HALF_BLOCK)
            parts.append("\x1b[0m")
            lines.append("".join(parts))
        return lines


def _draw_chevrons(c: PixelCanvas, frame_idx: int, *, reverse: bool, color: RGB, active_x: int | None) -> None:
    """Draw subtle 3px-tall directional chevrons (`>` or `<`) across both 19-20px corridors."""
    wave = frame_idx % 3
    centers = (16, 22, 28, 46, 52, 58)
    for idx, x in enumerate(centers):
        phase_hit = (2 - idx % 3) == wave if reverse else (idx % 3) == wave
        alpha = 0.72 if phase_hit else 0.25
        if active_x is not None and abs(x - active_x) < 4:
            alpha = 0.15
        if reverse:
            c.px(x + 1, 7, color, alpha)
            c.px(x, 8, color, alpha)
            c.px(x + 1, 9, color, alpha)
        else:
            c.px(x, 7, color, alpha)
            c.px(x + 1, 8, color, alpha)
            c.px(x, 9, color, alpha)


def _draw_laptop(c: PixelCanvas, *, ok: bool = False, transmit_pulse: bool = False, unlock_ring: float = 0.0) -> None:
    """Compact 10x9 laptop at x=3..12, y=4..12."""
    if unlock_ring > 0.0:
        r = 5.0 + unlock_ring * 3.5
        c.circle(7.5, 7.5, r, ACCENT_GREEN, 0.30 * (1.0 - unlock_ring))
    elif transmit_pulse:
        c.rect(3, 3, 12, 10, ACCENT_BLUE, 0.28)
    c.rect(4, 12, 12, 12, SHADOW, 0.7)
    # Lid (x=4..11, y=4..9)
    c.rect(4, 4, 11, 9, PC_SHELL_DK)
    c.rect(4, 4, 11, 8, PC_SHELL)
    scr = PC_SCREEN_OK if ok else PC_SCREEN
    c.rect(5, 5, 10, 8, scr)
    if ok:
        # Crisp 5px emerald checkmark
        for px, py in ((6, 7), (7, 8), (8, 7), (9, 6), (10, 5)):
            c.px(px, py, ACCENT_GREEN)
    else:
        # Gold private key padlock stays LOCKED inside PC forever
        c.rect(7, 6, 8, 7, PRIV_KEY_GOLD)
        c.px(7, 5, PRIV_KEY_GOLD, 0.7)
        c.px(8, 5, PRIV_KEY_GOLD, 0.7)
        if transmit_pulse:
            c.rect(5, 5, 10, 5, ACCENT_BLUE, 0.5)
    # Base / keyboard deck
    c.rect(3, 10, 12, 10, PC_BASE)
    c.rect(3, 11, 12, 11, PC_SHELL_DK)
    for kx in range(4, 12, 2):
        c.px(kx, 10, PC_SHELL_DK, 0.75)


def _draw_cloud(c: PixelCanvas, *, blind_flash: float = 0.0, reject_mode: bool = False) -> None:
    """Compact 11x9 VPS cloud at x=32..42, y=3..11 (recessed behind flying packets)."""
    if blind_flash > 0.0:
        ring_col = RELAY_REJECT_RED if reject_mode else RELAY_AMBER
        c.circle(37.0, 7.0, 5.8 + blind_flash * 1.4, ring_col, 0.35)
    c.rect(33, 10, 41, 10, SHADOW, 0.65)
    # Crisp 3-puff cloud silhouette
    c.rect(35, 3, 39, 4, CLOUD_HI)
    c.rect(33, 5, 41, 6, CLOUD_MID)
    c.rect(35, 4, 38, 5, CLOUD_HI, 0.85)
    c.rect(32, 7, 42, 9, CLOUD_DK)
    c.rect(33, 6, 41, 8, CLOUD_MID)
    # Tiny blind lock badge centered inside cloud
    c.rect(36, 6, 38, 8, RELAY_LOCK_DARK)
    dot_col = RELAY_REJECT_RED if (reject_mode and blind_flash > 0.0) else RELAY_AMBER
    c.px(37, 7, dot_col)
    if reject_mode and blind_flash > 0.2:
        # Subtle red X glint showing the blind VPS cannot open the sealed envelope
        c.px(35, 5, RELAY_REJECT_RED, 0.9)
        c.px(39, 5, RELAY_REJECT_RED, 0.9)
        c.px(35, 9, RELAY_REJECT_RED, 0.9)
        c.px(39, 9, RELAY_REJECT_RED, 0.9)


def _draw_phone(c: PixelCanvas, *, ok: bool = False, rx_pulse: bool = False) -> None:
    """Compact 8x11 iPhone at x=63..70, y=3..13."""
    if rx_pulse:
        c.rect(62, 2, 71, 13, ACCENT_GREEN if ok else PHONE_BLUE, 0.28)
    c.rect(64, 13, 70, 13, SHADOW, 0.7)
    c.rect(63, 3, 70, 12, PHONE_FRAME_DK)
    c.rect(63, 3, 69, 11, PHONE_FRAME)
    c.rect(64, 4, 69, 11, PHONE_SCREEN)
    # Dynamic Island
    c.rect(66, 4, 67, 4, PHONE_ISLAND)
    # ECG heartbeat wave
    wave_col = ACCENT_GREEN if ok else PHONE_BLUE
    for px, py in ((64, 8), (65, 8), (66, 6), (67, 9), (68, 7), (69, 8)):
        c.px(px, py, wave_col)
    # Home bar
    c.rect(66, 11, 67, 11, (226, 232, 240), 0.85)


def _draw_public_key(c: PixelCanvas, cx: int, cy: int) -> None:
    """7x3 cyan PUBLIC key (distinct from PC's gold PRIVATE key) + leftward comet wake."""
    # Motion wake trailing left
    for dx, alpha in ((4, 0.75), (5, 0.55), (6, 0.35), (7, 0.22), (8, 0.12)):
        c.px(cx - dx, cy, PUB_KEY_CYAN, alpha)
    c.px(cx - 5, cy - 1, PUB_KEY_HI, 0.35)
    c.px(cx - 7, cy + 1, PUB_KEY_CYAN, 0.22)
    # 1px dark contrast halo so cyan key pops crisply in front of cloud
    for y in range(cy - 2, cy + 3):
        for x in range(cx - 4, cx + 5):
            if abs(y - cy) == 2 or x in (cx - 4, cx + 4):
                c.px(x, y, BG, 0.85)
    # Hollow bow (cx-3..cx-1)
    c.rect(cx - 3, cy - 1, cx - 1, cy + 1, PUB_KEY_CYAN)
    c.px(cx - 2, cy, BG)
    # Shaft + teeth
    c.rect(cx, cy, cx + 3, cy, PUB_KEY_HI)
    c.px(cx + 1, cy + 1, PUB_KEY_DK)
    c.px(cx + 3, cy + 1, PUB_KEY_CYAN)


def _draw_sealed_envelope(c: PixelCanvas, cx: int, cy: int) -> None:
    """9x5 crisp white envelope with V-flap + emerald wax seal + rightward comet wake."""
    # Motion wake trailing right (clearly indicates iPhone -> PC flight!)
    for dx, alpha in ((5, 0.80), (6, 0.60), (7, 0.42), (8, 0.25), (9, 0.14), (10, 0.08)):
        c.px(cx + dx, cy, ACCENT_GREEN, alpha)
    c.px(cx + 6, cy - 1, ENV_SEAL_HI, 0.40)
    c.px(cx + 8, cy + 1, ACCENT_GREEN, 0.25)
    # 1px dark separation frame so white paper pops over gray cloud
    x0, y0 = cx - 4, cy - 2
    x1, y1 = cx + 4, cy + 2
    c.rect(x0 - 1, y0 - 1, x1 + 1, y1 + 1, BG, 0.88)
    # Paper body
    c.rect(x0, y0, x1, y1, ENV_PAPER)
    # Crisp V-flap diagonals meeting at center seal
    for px, py in ((x0, y0), (x0 + 1, y0 + 1), (x0 + 2, y0 + 1), (x1, y0), (x1 - 1, y0 + 1), (x1 - 2, y0 + 1)):
        c.px(px, py, ENV_FOLD)
    # Subtle side edge shading
    c.px(x0, y1, ENV_EDGE)
    c.px(x1, y1, ENV_EDGE)
    # Bright 3x1 emerald wax seal right in center
    c.rect(cx - 1, cy, cx + 1, cy, ENV_SEAL)
    c.px(cx, cy, ENV_SEAL_HI)


def _progress_bar(remaining: float, total: float, width: int = 12) -> str:
    ratio = max(0.0, min(1.0, remaining / total)) if total > 0 else 0.0
    filled = round(ratio * width)
    return "#" * filled + "." * (width - filled)


def _format_mmss(seconds: float) -> str:
    whole = max(0, round(seconds))
    mins, secs = divmod(whole, 60)
    return f"{mins:02d}:{secs:02d}"


def _sgr(code: str, text: str, *, use_color: bool = True) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if use_color else text


def render_pixel_card_lines(
    *,
    frame_idx: int,
    server_name: str,
    pairing_code: str | None,
    code_expires_at: datetime | None,
    code_total_sec: float,
    wait_remaining: float | None = None,
    wait_total_sec: float | None = None,
    state_mode: str,
    envelope_x: int | None = None,
    truecolor: bool = True,
    windows_system_python: bool = False,
) -> list[str]:
    """Render strictly 12-row x 76-col compact card across ALL states."""
    c = PixelCanvas(CANVAS_W, CANVAS_H)
    active_x: int | None = None
    blind_flash = 0.0
    reject_mode = False
    transmit_pulse = False
    rx_pulse = False
    unlock_ring = 0.0
    draw_key_at: int | None = None
    draw_env_at: int | None = None
    pc_ok = False
    phone_ok = False

    if state_mode == "waiting":
        step = frame_idx % 28
        if step <= 2:
            transmit_pulse = True
            draw_key_at = 16
            active_x = 16
        elif step <= 22:
            # Smooth glide across 19px left gap -> IN FRONT OF cloud -> 20px right gap
            draw_key_at = round(16 + ((step - 2) / 20.0) * 43)
            active_x = draw_key_at
            if 29 <= draw_key_at <= 45:
                blind_flash = 1.0 - abs(draw_key_at - 37) / 8.0
        elif step <= 26:
            rx_pulse = True
        _draw_chevrons(c, frame_idx, reverse=False, color=ACCENT_BLUE, active_x=active_x)
    elif state_mode == "bound":
        phone_ok = True
        reject_mode = True
        ex = envelope_x if envelope_x is not None else 10
        if ex > 14:
            draw_env_at = ex
            active_x = ex
            if 29 <= ex <= 45:
                blind_flash = 1.0 - abs(ex - 37) / 8.0
            rx_pulse = ex >= 54
        else:
            # Absorbed cleanly inside PC -> unlock checkmark + expanding emerald ring!
            pc_ok = True
            unlock_ring = max(0.0, min(1.0, (14 - ex) / 6.0))
        _draw_chevrons(c, frame_idx, reverse=True, color=ACCENT_GREEN, active_x=active_x)
    else:
        _draw_chevrons(c, frame_idx, reverse=False, color=CLOUD_MID, active_x=None)

    # Layer 1: Static devices
    _draw_laptop(c, ok=pc_ok, transmit_pulse=transmit_pulse, unlock_ring=unlock_ring)
    _draw_cloud(c, blind_flash=blind_flash, reject_mode=reject_mode)
    _draw_phone(c, ok=phone_ok, rx_pulse=rx_pulse)

    # Layer 2 (CRITICAL Z-ORDER): Flying sprites always stay IN FRONT OF cloud!
    if draw_key_at is not None:
        _draw_public_key(c, draw_key_at, 8)
    if draw_env_at is not None:
        _draw_sealed_envelope(c, draw_env_at, 8)

    short_name = truncate_display_width(server_name.strip() or "Local AI Server", 20)
    border_c = "38;5;238"
    l_edge = _sgr(border_c, "|")
    bot_border = _sgr(border_c, "+" + "-" * CANVAS_W + "+")

    def top_border(plain_title: str, styled_title: str) -> str:
        fill = max(0, CANVAS_W - 4 - display_width(plain_title))
        return _sgr(border_c, "+-- ") + styled_title + _sgr(border_c, " " + "-" * fill + "+")

    def text_row(plain: str, styled: str) -> str:
        pad = max(0, CANVAS_W - 2 - display_width(plain))
        return f"{l_edge} {styled}{' ' * pad} {l_edge}"

    if state_mode == "bound":
        if pc_ok:
            t_p = f"[OK] {short_name} unlocked - VPS saw ciphertext only"
            t_s = _sgr("1;38;5;42", "[OK]") + f" {short_name} unlocked - VPS saw ciphertext only"
        else:
            t_p = f"[OK] Sealed envelope flying iPhone -> {short_name}"
            t_s = _sgr("1;38;5;42", "[OK]") + f" Sealed envelope flying iPhone -> {short_name}"
        lbl_p = "  PC (UNLOCKED)            VPS (BLIND)                  iPhone" if pc_ok else "  PC (WAITING)             VPS (BLIND)                  iPhone"
        foot_p = "[3/3] E2EE ready - private key stayed inside your PC."
        foot_s = _sgr("1;38;5;42", foot_p)
        return [
            top_border(t_p, t_s),
            *[f"{l_edge}{ln}{l_edge}" for ln in c.to_ansi_lines(truecolor=truecolor)],
            text_row(lbl_p, _sgr("38;5;245", lbl_p)),
            text_row(foot_p, foot_s),
            bot_border,
        ]

    if state_mode == "timeout":
        t_p = "[--] Wait window ended (--timeout reached)"
        t_s = _sgr("1;38;5;214", "[--]") + " Wait window ended (--timeout reached)"
        lbl_p = "  PC (KEY LOCKED)          VPS (BLIND)                  iPhone"
        foot_p = (
            "Run again anytime (see the signed-Python bind command below)."
            if windows_system_python
            else "Run again anytime: uvx vaultbeat-apple-health@latest bind"
        )
        return [
            top_border(t_p, t_s),
            *[f"{l_edge}{ln}{l_edge}" for ln in c.to_ansi_lines(truecolor=truecolor)],
            text_row(lbl_p, _sgr("38;5;245", lbl_p)),
            text_row(foot_p, _sgr("38;5;214", foot_p)),
            bot_border,
        ]

    if state_mode == "cancelled":
        t_p = "[--] Cancelled - pairing stopped"
        t_s = _sgr("1;38;5;245", "[--]") + " Cancelled - pairing stopped"
        lbl_p = "  PC (KEY LOCKED)          VPS (BLIND)                  iPhone"
        foot_p = (
            "Run again anytime using the same signed-Python bind command."
            if windows_system_python
            else "Run again anytime: uvx vaultbeat-apple-health@latest bind"
        )
        return [
            top_border(t_p, t_s),
            *[f"{l_edge}{ln}{l_edge}" for ln in c.to_ansi_lines(truecolor=truecolor)],
            text_row(lbl_p, _sgr("38;5;245", lbl_p)),
            text_row(foot_p, _sgr("38;5;245", foot_p)),
            bot_border,
        ]

    spin = ("|", "/", "-", "\\")[frame_idx % 4]
    t_p = f"[{spin}] Sending public key -> iPhone ({short_name})"
    t_s = _sgr("1;38;5;39", f"[{spin}]") + f" Sending public key -> iPhone ({short_name})"
    lbl_p = "  PC (KEY LOCKED)          VPS (BLIND)                  iPhone"

    if wait_remaining is not None and wait_total_sec is not None:
        wait_bar = _progress_bar(wait_remaining, wait_total_sec, width=12)
        wc = "38;5;214" if wait_remaining <= 120 else "38;5;39"
        wait_p = f"Wait [{wait_bar}] {_format_mmss(wait_remaining)}"
        wait_s = f"Wait [{_sgr(wc, wait_bar)}] {_sgr('1;' + wc, _format_mmss(wait_remaining))}"
    else:
        wait_p = "Auto-rotates (Ctrl+C)"
        wait_s = _sgr("38;5;39", wait_p)

    if pairing_code and code_expires_at is not None:
        code_rem = (code_expires_at - datetime.now(UTC)).total_seconds()
        code_bar = _progress_bar(code_rem, code_total_sec, width=12)
        if code_rem <= 0:
            cc, cl = "38;5;196", "ROT  "
        else:
            cc = "38;5;214" if code_rem <= 120 else "38;5;42"
            cl = _format_mmss(code_rem)
        short_code = truncate_display_width(pairing_code, 7)
        code_p = f"Code {short_code} [{code_bar}] {cl}"
        code_s = f"Code {_sgr('1;38;5;117', short_code)} [{_sgr(cc, code_bar)}] {_sgr('1;' + cc, cl)}"
    elif code_expires_at is not None:
        code_rem = (code_expires_at - datetime.now(UTC)).total_seconds()
        code_bar = _progress_bar(code_rem, code_total_sec, width=12)
        cc = "38;5;214" if code_rem <= 120 else "38;5;42"
        cl = "ROT  " if code_rem <= 0 else _format_mmss(code_rem)
        code_p = f"QR [{code_bar}] {cl}"
        code_s = f"QR [{_sgr(cc, code_bar)}] {_sgr('1;' + cc, cl)}"
    else:
        code_p = "QR active"
        code_s = _sgr("38;5;245", code_p)

    foot_p = f"{code_p} | {wait_p}"
    foot_s = f"{code_s} {_sgr('38;5;240', '|')} {wait_s}"

    return [
        top_border(t_p, t_s),
        *[f"{l_edge}{ln}{l_edge}" for ln in c.to_ansi_lines(truecolor=truecolor)],
        text_row(lbl_p, _sgr("38;5;245", lbl_p)),
        text_row(foot_p, foot_s),
        bot_border,
    ]


def write_utf8_frame(lines: list[str], *, prev_line_count: int = 0, hide_cursor: bool = False) -> int:
    """Write a flicker-free UTF-8 ANSI frame with DEC 2026 sync output and trailing clear."""
    global _CURSOR_HIDDEN
    chunks: list[str] = ["\x1b[?2026h"]
    if hide_cursor and not _CURSOR_HIDDEN:
        chunks.append("\x1b[?25l")
        _CURSOR_HIDDEN = True
    if prev_line_count > 0:
        chunks.append(f"\x1b[{prev_line_count}A")
    chunks.append("\r" + "\n".join(f"\x1b[2K{ln}" for ln in lines) + "\n\x1b[J\x1b[?2026l")
    data = "".join(chunks).encode("utf-8")
    sys.stdout.flush()
    sys.stdout.buffer.write(data)
    sys.stdout.flush()
    return len(lines)


def clear_frame(*, prev_line_count: int) -> None:
    """Erase previous frame cleanly and restore the cursor."""
    global _CURSOR_HIDDEN
    chunks: list[str] = ["\x1b[?2026h"]
    if prev_line_count > 0:
        chunks.append(f"\x1b[{prev_line_count}A\r\x1b[J")
    if _CURSOR_HIDDEN:
        chunks.append("\x1b[?25h")
        _CURSOR_HIDDEN = False
    chunks.append("\x1b[?2026l")
    data = "".join(chunks).encode("utf-8")
    sys.stdout.flush()
    sys.stdout.buffer.write(data)
    sys.stdout.flush()


def restore_cursor() -> None:
    global _CURSOR_HIDDEN
    if not _CURSOR_HIDDEN:
        return
    try:
        sys.stdout.write("\x1b[?25h")
        sys.stdout.flush()
    finally:
        _CURSOR_HIDDEN = False
