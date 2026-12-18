"""The `prompts/list` + `prompts/get` library.

Most of these assert PROPERTIES of the library rather than its contents, because
the contents will grow and the properties are what has to survive that. The one
that matters most is `test_every_prompt_carries_the_style_rules`: the whole
reason the safety layer is a concatenated constant is that a paragraph retyped
per entry rots per entry, and a test that only checked the constant's text would
not notice an entry that forgot to append it.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any

import mcp.types as mcp_types
import pytest
from mcp import Client
from mcp.server.mcpserver import MCPServer

import vaultbeat_mcp_local.demo as demo_module
from vaultbeat_mcp_local.mcp_server import run_mcp_server
from vaultbeat_mcp_local.prompts import (
    ABSENCE,
    DEMO_PREFIX,
    PROMPTS,
    STYLE,
    render_prompt,
)
from vaultbeat_mcp_local.store import ConfigStore


def _build_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Construct the real FastMCP server without letting it block on a transport.

    `run_mcp_server` ends in `mcp.run(transport="stdio")`, which never returns,
    and the instance is created inside that function and never handed back —
    patching `run` to capture `self` is the only hook.

    ⚠️ `test_demo.py` has the same six lines. Deliberately not shared: `tests/`
    is not a package (a cross-module import fails outright), and moving it to
    `conftest.py` would be a shared-file edit for a scaffold, not for a
    judgement. If a third file needs it, that is the moment to lift it.
    """

    captured: dict[str, Any] = {}
    monkeypatch.setattr(MCPServer, "run", lambda self, **kwargs: captured.__setitem__("mcp", self))
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")
    return captured["mcp"]


# ── Shape of the library ────────────────────────────────────────────────────


def test_names_are_unique_and_client_safe() -> None:
    names = [p.name for p in PROMPTS]
    assert len(names) == len(set(names))
    for name in names:
        assert re.fullmatch(r"[a-z][a-z0-9_]*", name), name


def test_every_prompt_carries_the_style_rules() -> None:
    """The point of a shared constant is that nothing opts out of it silently.

    An entry that forgets `STYLE` is not a cosmetic gap: it is a prompt that
    invites a model to grade someone's sleep, and it looks exactly like the
    others in `prompts/list`.
    """

    for prompt in PROMPTS:
        assert STYLE in prompt.template, f"{prompt.name} does not append STYLE"


def test_the_absence_rule_reaches_every_prompt_that_reads_a_kind() -> None:
    """`ABSENCE` is required wherever an empty result is possible.

    The two exemptions are stated by name so adding a third is a decision
    somebody makes on purpose: `log_from_conversation` writes rather than reads,
    and `why_is_this_empty` IS the absence conversation — appending the rule
    there would have it recite its own instructions back at itself.
    """

    exempt = {"log_from_conversation", "why_is_this_empty"}
    for prompt in PROMPTS:
        has = ABSENCE in prompt.template
        if prompt.name in exempt:
            assert not has, f"{prompt.name} is exempt but appends ABSENCE"
        else:
            assert has, f"{prompt.name} reads data but does not append ABSENCE"


def test_prompts_never_name_a_tool_that_does_not_exist() -> None:
    """A prompt is the one surface that tells an agent what to call.

    A wrong name here costs a tool call and a confused apology, and unlike a
    docstring nobody reads it back against the code. Checked against the
    registered `def`s rather than a hand-kept list, for the reason
    `check_metric_type_contract.py` exists.
    """

    source = Path(__file__).resolve().parents[1] / "src" / "vaultbeat_mcp_local" / "mcp_server.py"
    defined = set(re.findall(r"^    (?:async )?def ([a-z0-9_]+)\(", source.read_text(), re.MULTILINE))

    for prompt in PROMPTS:
        for referenced in re.findall(r"`((?:get|log|vaultbeat)_[a-z0-9_]+)`", prompt.template):
            assert referenced in defined, f"{prompt.name} names non-existent tool {referenced}"


def test_no_prompt_hands_the_model_a_threshold_to_judge_by() -> None:
    """No bands, grades or verdicts invented in the prompt layer.

    A number that enters here is indistinguishable downstream from one that came
    out of the data, and "good HRV" is not ours to define. The reference ranges
    in `get_vo2max`'s docstring are a different thing: those are cited, in the
    tool that owns the measurement, not asserted at a model as a rule.
    """

    banned = ("optimal", "unhealthy", "should be above", "should be below", "out of range", "score of")
    for prompt in PROMPTS:
        lowered = prompt.template.lower()
        for phrase in banned:
            assert phrase not in lowered, f"{prompt.name} contains judgement phrase {phrase!r}"


def test_every_declared_argument_appears_in_its_template() -> None:
    """And no template holds a placeholder that was never declared.

    The second half is the one that bites: an undeclared placeholder can never
    be filled, so it survives `render_prompt` into the model's context as
    literal text.
    """

    for prompt in PROMPTS:
        declared = {a.name for a in prompt.arguments}
        used = set(re.findall(r"\{\{([a-z_]+)\}\}", prompt.template))
        assert declared == used, f"{prompt.name}: declared {declared}, used {used}"


# ── Rendering ───────────────────────────────────────────────────────────────


def test_a_missing_argument_becomes_readable_text_not_a_hole() -> None:
    """A surviving `{{days}}` is not a neutral failure.

    The model reads it as literal content and either quotes it back or invents a
    binding for it — and both outcomes look like the prompt worked. Every
    argument is optional, so this is the ordinary path, not the error one.
    """

    for prompt in PROMPTS:
        rendered = render_prompt(prompt, {})
        assert "{{" not in rendered, f"{prompt.name} left a placeholder unfilled"
        assert "}}" not in rendered, f"{prompt.name} left a placeholder unfilled"


def test_an_omitted_argument_leaves_a_grammatical_sentence() -> None:
    """The reason fallbacks are per-argument rather than one generic sentence.

    A single generic fallback has to fit every slot it is dropped into, and it
    does not: the first draft rendered "…looked out of date(unspecified context
    — pick a sensible one)". Correct by the rule, unreadable in place, and the
    reader it misleads is a language model.

    Checked crudely but usefully — no doubled spaces, no space before a comma or
    full stop, no empty parentheses — because those are what a badly-fitted
    substitution actually produces.
    """

    for prompt in PROMPTS:
        rendered = render_prompt(prompt, {})
        for defect in ("  ", " .", " ,", "()", "date(", "the  "):
            assert defect not in rendered, f"{prompt.name}: {defect!r} after substitution"


def test_a_supplied_argument_leaves_a_grammatical_sentence() -> None:
    """The mirror of the test above — and the half that was missing.

    The test above only ever exercises the FALLBACK, so the path a real caller
    takes had nothing checking it, and the two cannot both come out right by
    accident: an aside's sentence is authored to read correctly with the slot
    EMPTY, which is exactly what leaves a supplied value nothing to separate it
    from the next word. `why_is_this_empty` rendered "…out of date.
    get_sleep_detail returned zero nights.Work out which cause" for every caller
    who did the natural thing its argument description asks for and said which
    tool came back empty (2026-08-27). It was also the likeliest prompt in the
    library to be called WITH an argument, and the only one whose fallback is
    empty — the rare path was the proof-read one.

    The probe ends in a full stop for an aside and does not for the inline kind,
    because that is the shape each is documented to receive: a window length is
    a noun phrase dropped mid-sentence, an aside is a whole sentence.
    """

    for prompt in PROMPTS:
        for argument in prompt.arguments:
            probe = "PROBE ENDING IN A FULL STOP." if argument.is_aside else "PROBE VALUE"
            rendered = render_prompt(prompt, {argument.name: probe})
            where = f"{prompt.name}/{argument.name}"

            assert probe in rendered, f"{where}: was not substituted"
            for defect in ("  ", " .", " ,", "()"):
                assert defect not in rendered, f"{where}: {defect!r} after substitution"

            tail = rendered.split(probe, 1)[1]
            assert tail[:1] in ("", " ", ",", ".", ";", ")", "\n"), (
                f"{where}: the value runs straight into {tail[:24]!r}"
            )


@pytest.mark.parametrize("blank", ["", "   ", None])
def test_a_blank_argument_is_treated_as_missing(blank: Any) -> None:
    """An empty string is a client sending nothing, not a value of nothing."""

    prompt = next(p for p in PROMPTS if p.arguments and p.arguments[0].fallback)
    argument = prompt.arguments[0]
    assert argument.fallback in render_prompt(prompt, {argument.name: blank})


def test_a_supplied_argument_is_substituted_verbatim() -> None:
    prompt = next(p for p in PROMPTS if p.name == "sleep_review")
    rendered = render_prompt(prompt, {"nights": "30"})
    assert "the 30 nights" in rendered
    assert prompt.arguments[0].fallback not in rendered


# ── Wired into the real server ──────────────────────────────────────────────


def _list_prompts(server: Any) -> list[mcp_types.Prompt]:
    # Through SDK 2.x's in-process Client — the protocol path a client takes.
    async def _go() -> Any:
        async with Client(server) as client:
            return await client.list_prompts()

    return list(asyncio.run(_go()).prompts)


def _get_prompt(server: Any, name: str, arguments: dict[str, str] | None = None) -> str:
    async def _go() -> Any:
        async with Client(server) as client:
            return await client.get_prompt(name, arguments)

    result = asyncio.run(_go())
    return "".join(
        m.content.text for m in result.messages if isinstance(m.content, mcp_types.TextContent)
    )


def test_the_server_actually_lists_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Through the protocol handler, not through our own table.

    Asserting on `PROMPTS` would keep passing if `register_prompts` were never
    called — which is the state this whole file exists to leave behind.
    """

    listed = _list_prompts(_build_server(tmp_path, monkeypatch))
    assert {p.name for p in listed} == {p.name for p in PROMPTS}
    for entry in listed:
        assert entry.description
        for argument in entry.arguments or []:
            assert argument.required is False


def test_prompts_get_returns_the_rendered_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server = _build_server(tmp_path, monkeypatch)
    text = _get_prompt(server, "energy_balance", {"days": "21"})
    assert "over the 21 days" in text
    assert STYLE.strip() in text


def test_prompts_get_fills_omitted_arguments(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A client is allowed to omit every argument; none of ours are required."""

    text = _get_prompt(_build_server(tmp_path, monkeypatch), "energy_balance")
    assert "{{" not in text
    assert "over the last 14 days" in text


def test_demo_mode_says_so_in_the_prompt_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`prompts/list` is readable before a single tool is called.

    Invariant 61 (demo-is-a-boundary-not-a-flag) asks that every surface say it
    is synthetic; a prompt that reads as a real instruction while the server
    underneath is a demo is one more place the label can be lost.
    """

    monkeypatch.setenv(demo_module.DEMO_ENV, "1")
    demo_module.reset_cache()
    text = _get_prompt(_build_server(tmp_path, monkeypatch), "daily_brief")
    assert text.startswith(DEMO_PREFIX)
    assert "[SYNTHETIC DEMO DATA]" in text


def test_a_real_server_does_not_prefix_the_prompts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = _get_prompt(_build_server(tmp_path, monkeypatch), "daily_brief")
    assert not text.startswith(DEMO_PREFIX)
    assert "SYNTHETIC" not in text


# ── The handshake channel ───────────────────────────────────────────────────
#
# These assert through `create_initialization_options()` rather than on the
# constant, for the reason `test_the_server_actually_lists_them` gives one
# section up: reading `SERVER_INSTRUCTIONS` directly would keep passing if the
# text were never handed to `FastMCP`, and "written but never delivered" is the
# exact failure this text was added to fix.


def _handshake_instructions(server: Any) -> str:
    # What a client actually receives in `initialize`, not what the server holds.
    async def _go() -> str | None:
        async with Client(server) as client:
            return client.instructions

    return asyncio.run(_go()) or ""


def test_the_handshake_actually_carries_the_instructions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = _handshake_instructions(_build_server(tmp_path, monkeypatch))
    assert text, "initialize would arrive with no orientation at all"
    assert "vaultbeat_doctor" in text, "the first call an agent should make is unnamed"


def test_the_two_safety_rules_reach_agents_that_never_open_a_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The whole point of putting them here as well.

    `prompts/*` is opt-in; the common client shape is initialize → tools/list →
    call, which never touches one. Asserting the VERBATIM constants (not a
    paraphrase) is what keeps the two delivery channels from drifting into two
    different policies.
    """

    text = _handshake_instructions(_build_server(tmp_path, monkeypatch))
    assert STYLE.strip() in text
    assert ABSENCE.strip() in text


def test_the_handshake_states_the_seven_day_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A free-tier read comes back short, and the wrong diagnosis is expensive.

    Without this sentence an agent reads a 7-day answer to a 30-day question as
    a sync that has not finished, and tells the user to wait for data that is
    never coming — a plan boundary rendered as a fault in our own product.
    """

    text = _handshake_instructions(_build_server(tmp_path, monkeypatch))
    assert "7 days" in text
    assert "coverage.days_covered" in text


def test_demo_mode_says_so_in_the_handshake(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Invariant 61: instructions are quotable before any tool runs."""

    monkeypatch.setenv(demo_module.DEMO_ENV, "1")
    demo_module.reset_cache()
    text = _handshake_instructions(_build_server(tmp_path, monkeypatch))
    assert text.startswith(DEMO_PREFIX)


def test_a_real_server_does_not_watermark_the_handshake(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = _handshake_instructions(_build_server(tmp_path, monkeypatch))
    assert "SYNTHETIC" not in text


def test_the_plan_boundary_aligns_cloud_retention_with_privacy_policy() -> None:
    """P1-17(a): the handshake instructions must neither hardcode a cloud-purge
    day count (Invariant 108) nor promise that cloud copies stay indefinitely;
    everything on the iPhone stays untouched and cloud copies follow /privacy."""
    from vaultbeat_mcp_local.prompts import SERVER_INSTRUCTIONS

    text = SERVER_INSTRUCTIONS.lower()
    assert "three days after" not in text
    assert "3-day" not in text and "30-day" not in text
    assert "stays readable" not in text
    assert "https://vaultbeat.app/privacy" in text
    assert "iphone stays untouched" in text
