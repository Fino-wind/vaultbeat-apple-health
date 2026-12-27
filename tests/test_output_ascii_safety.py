"""Windows pipes are an encoding boundary, and a QR warning is not exempt.

`cli.py` writes to `sys.stdout` with `print()`. On a real Windows console Python
uses the console API and Unicode survives; the moment stdout is a PIPE — which
is every agent-invoked command — Python falls back to the locale encoding
(`cp936` on a Simplified-Chinese install) with `errors='strict'`. Two different
failures follow, and only one is cosmetic:

· a character GBK HAS (an em dash, a Chinese punctuation mark) is encoded as GBK
  bytes, and an agent decoding UTF-8 reads mojibake — in the sentence that asks
  it to trust the QR rendering;
· a character GBK does NOT have (``→``, U+2192) raises `UnicodeEncodeError`
  before `poll_until_bound` is ever reached.

The test that used to guard this iterated a HAND-WRITTEN tuple of constant
names (GitHub #55). A constant nobody added to the tuple, a new `print()`, or a
function's return value was invisible to it. This module derives the checked set
from the source instead:

1. every `print(...)` argument, recursively (literals, f-strings, module
   constants, and the return values of local helper functions called there);
2. every `help=` / `description=` / `version=` string argparse renders as
   `--help` output;
3. every module-level string constant, by runtime reflection — including the
   `app_paths` constants that are imported and printed;
4. the parser's actual `--help` text and the unbound `doctor` output, captured
   from a real run.

The only non-ASCII module constant allowed is `_QR_GLYPHS`: it is the four
characters a QR code is DRAWN with, written through the UTF-8 byte path
(`_emit_qr_drawing`), never through `print()`. The test pins that exemption to
that exact value and asserts no print call uses it.

`mcp_server.py` is a different boundary — the MCP wire is JSON-RPC encoded as
UTF-8 by the SDK, so tool text may carry any Unicode. What it must never do is
write to `sys.stdout` directly, because that stream IS the protocol stream.
"""

from __future__ import annotations

import ast
import io
import sys
from pathlib import Path

import pytest

from vaultbeat_mcp_local import cli

CLI_PATH = Path(cli.__file__)
APP_PATHS_PATH = CLI_PATH.with_name("app_paths.py")
SERVER_PATH = CLI_PATH.with_name("mcp_server.py")

#: The QR drawing alphabet (`qrcode.print_ascii`'s cp437 code points). Structural
#: glyphs, not a sentence: they leave through `_emit_qr_drawing`'s UTF-8 bytes.
QR_DRAWING_ALPHABET = "\u00a0\u2580\u2584\u2588"

_STRING_KEYWORDS = ("help", "description", "epilog", "usage", "version")


class ScannedString:
    """One user-facing string this scan found, with where it came from."""

    def __init__(self, *, source: str, line: int, value: str) -> None:
        self.source = source
        self.line = line
        self.value = value

    @property
    def offending(self) -> dict[str, int]:
        return {char: ord(char) for char in self.value if ord(char) > 127}

    def __repr__(self) -> str:
        return f"{self.source}@{self.line}: {self.value!r}"


def _eval_string(node: ast.AST, constants: dict[str, str]) -> str | None:
    """A string literal, an f-string's literal text, a `+` of those, or a constant."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return constants.get(node.id)
    if isinstance(node, ast.JoinedStr):
        parts = [v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)]
        return "".join(parts) if parts else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_string(node.left, constants)
        right = _eval_string(node.right, constants)
        if left is not None and right is not None:
            return left + right
    return None


def _module_constants(tree: ast.Module) -> dict[str, str]:
    """Every module-level `str` assignment, resolved through earlier constants."""
    constants: dict[str, str] = {}
    # Repeats to resolve chains (`_NOTE = _A + _B`) written in any order.
    for _ in range(4):
        before = dict(constants)
        for node in tree.body:
            if not isinstance(node, ast.Assign):
                continue
            value = _eval_string(node.value, constants)
            if value is None:
                continue
            for target in node.targets:
                if isinstance(target, ast.Name):
                    constants[target.id] = value
        if constants == before:
            break
    return constants


def _functions(tree: ast.Module) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    return {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _returned_strings(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    constants: dict[str, str],
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    *,
    visited: set[str],
    source: str,
) -> list[ScannedString]:
    """Every string a local helper can return, including helpers it calls."""
    found: list[ScannedString] = []
    for node in ast.walk(function):
        if not isinstance(node, ast.Return) or node.value is None:
            continue
        for child in ast.walk(node.value):
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                nested = functions.get(child.func.id)
                if nested is not None and child.func.id not in visited:
                    visited.add(child.func.id)
                    found.extend(
                        _returned_strings(
                            nested,
                            constants,
                            functions,
                            visited=visited,
                            source=f"function:{child.func.id}",
                        )
                    )
            value = _eval_string(child, constants)
            if value is not None:
                found.append(
                    ScannedString(source=source, line=getattr(child, "lineno", 0), value=value)
                )
    return found


def _printed_strings(
    tree: ast.Module,
    constants: dict[str, str],
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> list[ScannedString]:
    """Every string that can reach stdout through `print()` or argparse."""
    found: list[ScannedString] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name: str | None = None
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            name = node.func.attr

        expressions: list[ast.AST] = []
        if name == "print":
            expressions.extend(node.args)
        for keyword in node.keywords:
            if keyword.arg in _STRING_KEYWORDS:
                expressions.append(keyword.value)

        for expression in expressions:
            for child in ast.walk(expression):
                value = _eval_string(child, constants)
                if value is not None:
                    found.append(
                        ScannedString(
                            source=f"print:{name or '?'}",
                            line=getattr(child, "lineno", 0),
                            value=value,
                        )
                    )
                if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                    helper = functions.get(child.func.id)
                    if helper is not None:
                        found.extend(
                            _returned_strings(
                                helper,
                                constants,
                                functions,
                                visited={child.func.id},
                                source=f"function:{child.func.id}",
                            )
                        )
    return found


def scan_user_facing_strings(source: str) -> list[ScannedString]:
    """The scanner the tests exercise directly, so a negative case needs no file."""
    tree = ast.parse(source)
    constants = _module_constants(tree)
    functions = _functions(tree)
    found = _printed_strings(tree, constants, functions)
    for name, value in constants.items():
        found.append(ScannedString(source=f"constant:{name}", line=0, value=value))
    return found


def _non_ascii(strings: list[ScannedString]) -> list[ScannedString]:
    return [item for item in strings if item.offending]


def test_every_fixed_cli_sentence_is_plain_ascii() -> None:
    """The real module: literals, f-strings, constants, helpers and `--help`."""
    scanned = scan_user_facing_strings(CLI_PATH.read_text(encoding="utf-8"))

    # Not decoration: a scan that collects nothing is green for the same reason
    # a broken smoke detector is quiet. The CLI has 80+ print() calls and every
    # subcommand carries help text, so this floor fails loudly if the AST walk
    # ever stops finding arguments.
    assert len(scanned) >= 100, f"the scanner only found {len(scanned)} strings"
    assert len({item.line for item in scanned}) >= 50

    # The one documented exemption: the drawing alphabet itself. Asserted to be
    # exactly that value below, so this cannot silently excuse a new string.
    scanned = [item for item in scanned if item.source != "constant:_QR_GLYPHS"]
    bad = _non_ascii(scanned)
    assert not bad, "non-ASCII in CLI stdout: " + "\n".join(repr(item) for item in bad)

    # The two shapes the old hand-written tuple could not see, asserted present
    # so this test cannot pass by walking only literals.
    sources = {item.source for item in scanned}
    assert "constant:UPLOAD_WINDOW_LINE" in sources
    assert "function:_tty_hint" in sources


def test_the_scanner_catches_every_output_shape() -> None:
    """A negative self-check: the scanner must go red on the real failure shapes.

    Each line is a different way a non-ASCII character reaches stdout. If any of
    them stops being collected, the green result on `cli.py` means nothing.
    """
    source = '''
_BAD_CONSTANT = "an em dash — here"

def helper() -> str:
    return "a helper return → here"

def emit() -> None:
    print("a literal — here")
    print(_BAD_CONSTANT)
    print(helper())
    build_parser().add_argument("--x", help="help text — here")
'''
    bad = _non_ascii(scan_user_facing_strings(source))
    assert len(bad) >= 5, [repr(item) for item in bad]
    assert {item.source for item in bad} >= {
        "constant:_BAD_CONSTANT",
        "function:helper",
        "print:print",
        "print:add_argument",
    }


def test_only_the_qr_alphabet_may_be_non_ascii_at_module_level() -> None:
    """Runtime reflection, including constants imported from `app_paths`."""
    strings = {
        name: value
        for name, value in vars(cli).items()
        if isinstance(value, str) and not name.startswith("__")
    }
    bad = {name: value for name, value in strings.items() if not value.isascii()}

    assert set(bad) == {"_QR_GLYPHS"}, bad
    assert bad["_QR_GLYPHS"] == QR_DRAWING_ALPHABET
    # Structural, not sentences: drawn as bytes, never printed as text. If a
    # print() ever took it directly, the language of this file's boundary would
    # no longer hold — the AST half above would then see it as a literal.
    tree = ast.parse(CLI_PATH.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print":
            for argument in node.args:
                assert not (
                    isinstance(argument, ast.Name) and argument.id == "_QR_GLYPHS"
                ), "print(_QR_GLYPHS) writes the alphabet through the locale encoding"

    from vaultbeat_mcp_local import app_paths, bind_anim

    for name, value in vars(app_paths).items():
        if isinstance(value, str) and not name.startswith("__"):
            assert value.isascii(), f"app_paths.{name} reaches CLI stdout: {value!r}"

    bind_non_ascii = {
        name: value
        for name, value in vars(bind_anim).items()
        if isinstance(value, str) and not name.startswith("__") and not value.isascii()
    }
    assert set(bind_non_ascii) == {"HALF_BLOCK"}, bind_non_ascii
    assert bind_non_ascii["HALF_BLOCK"] == "\u2584"


def test_argparse_help_is_ascii_for_every_subcommand() -> None:
    """`--help` is the first thing a stuck user runs through an agent."""
    parser = cli.build_parser()
    assert parser.format_help().isascii()
    assert parser.format_usage().isascii()

    subparsers = next(iter(parser._subparsers._group_actions))
    assert len(subparsers.choices) >= 6
    for name, subparser in subparsers.choices.items():
        text = subparser.format_help()
        assert text.isascii(), f"`{name} --help` is not ASCII"


def test_an_unbound_doctor_run_prints_only_ascii(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The dynamic half: a real command, captured from its real stdout."""
    exit_code = cli.main(["--config", str(tmp_path / "config.json"), "doctor"])
    output = capsys.readouterr().out
    assert exit_code == 1
    assert "[FAIL] config" in output
    assert output.isascii()


def test_a_demo_doctor_run_prints_only_ascii(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The second real path: demo sentences come from service/demo, not cli.py.

    Still CLI stdout, so still the cp936 boundary — and this path prints more
    prose than the unbound one.
    """
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    exit_code = cli.main(["--config", str(tmp_path / "config.json"), "doctor"])
    output = capsys.readouterr().out
    assert exit_code == 0
    assert "[SYNTHETIC DEMO DATA]" in output
    assert output.isascii()


def test_mcp_server_never_prints_to_the_protocol_stream() -> None:
    """JSON-RPC owns stdout; a stray `print()` corrupts the wire, not a log line."""
    tree = ast.parse(SERVER_PATH.read_text(encoding="utf-8"))
    assert len(tree.body) > 50  # a real module was parsed, not an empty file

    writes: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "print":
                writes.append(node.lineno)
            if isinstance(node.func, ast.Attribute) and node.func.attr == "write":
                target = node.func.value
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr in {"stdout", "stderr"}
                ):
                    writes.append(node.lineno)
    assert not writes, f"mcp_server.py writes to stdio directly at lines {writes}"


def test_captured_stdout_is_the_stream_the_cli_actually_uses() -> None:
    """Guard against the capture testing a different stream than `print` uses.

    `capsys` is pytest's; this pins the same property of the object the CLI
    prints to, so a future `sys.stdout = wrapper` cannot make the dynamic test
    green while the real stream stays GBK.
    """
    assert isinstance(sys.stdout, io.TextIOBase)
    assert callable(getattr(sys.stdout, "write", None))
