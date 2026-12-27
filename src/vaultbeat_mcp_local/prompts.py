"""The prompt library served over MCP `prompts/list` and `prompts/get`.

WHY THIS EXISTS
---------------
`prompts/*` is the only protocol channel through which an agent can ASK what a
server is good for. Without it, the usage of these tools exists solely in their
docstrings and every user's agent invents its own analysis routine — which means
the quality of the answer is a property of whichever agent happened to connect,
and we have no purchase at all on the two mistakes that do real damage with
health data: reporting an association as a cause, and reading a gap as a zero.

WHAT IS ACTUALLY WORTH COPYING FROM THE COMPETITOR
--------------------------------------------------
Not the count. `health-export-mcp` ships 22 prompts; the transferable idea is
that its safety layer is a pair of CONCATENATED CONSTANTS (`STYLE`, `ABSENCE`)
rather than a paragraph retyped into each entry. That is Invariant 58
(one-funnel-per-event) applied to prose: the discipline needs one place to be
edited, or half the library ends up describing an older policy than the other
half. This file keeps that shape and writes its own two constants, because ours
have to say different things (see `ABSENCE` — an empty result here has multiple
distinct causes, not one).

The set is deliberately small. Every entry below answers "whose problem, and
which specific way does an agent get this wrong without it"; a prompt that
cannot answer that is a tool list in a trench coat, and an agent that already
has `tools/list` does not need one.

HOUSE RULES FOR ADDING ONE
--------------------------
· Name the tools it should call, so the agent does not have to guess between
  `get_sleep_nights`, `get_sleep_detail` and `get_sleep` (there is no `get_sleep`).
· Append `STYLE`, and append `ABSENCE` too whenever the prompt reads a kind that
  can legitimately be empty — which is most of them.
· Never encode a threshold, band or grade. "Good HRV" is not ours to define, and
  a number invented in a prompt is indistinguishable, downstream, from one that
  came out of the data.
· Placeholders are `{{name}}`, and every argument carries its own `fallback`
  for when the caller omits it — never a dangling `{{...}}` left in the text for
  the model to read as literal content. Write the fallback and the surrounding
  sentence together; they have to make one grammatical sentence.
· Write the SUPPLIED value together with them too — the half this rule left out
  until 2026-08-27, and the half every real caller takes. `why_is_this_empty`
  read "…out of date. Work out which cause" with its aside omitted and "…out of
  date. get_sleep_detail returned zero nights.Work out which cause" with it
  given: the proof-read path was the rare one. An ASIDE (an argument whose
  fallback is empty — see `PromptArg.is_aside`) is written into the template as
  `sentence. {{aside}}Next sentence`: the space belongs BEFORE the slot, because
  the template has to read correctly with the slot empty, and `render_prompt`
  adds the one after it only when there is something to separate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from vaultbeat_mcp_local.app_paths import MEMBERSHIP
from vaultbeat_mcp_local.client import _ISO_TIMESTAMP, server_token

__all__ = [
    "ABSENCE",
    "PROMPTS",
    "PRO_PLANS",
    "SERVER_INSTRUCTIONS",
    "STYLE",
    "PromptArg",
    "VaultbeatPrompt",
    "format_trial_expired_markdown",
    "parse_trial_deadline",
    "register_prompts",
    "render_prompt",
    "server_instructions",
    "trial_expired_structured_payload",
]

#: Single source of truth for Pro pricing surfaced in MCP upgrade guidance.
#: Plus is retired; never hardcode trial day counts here (Invariant 108).
PRO_PLANS: tuple[dict[str, str], ...] = (
    {"tier": "Pro", "billing": "monthly", "price": "$9.99/mo"},
    {"tier": "Pro", "billing": "yearly", "price": "$29.99/yr"},
    {"tier": "Pro", "billing": "lifetime", "price": "$74.99 lifetime"},
)
_PRO_PLANS_LINE = " · ".join(plan["price"] for plan in PRO_PLANS)
_EXPIRING_SOON_WINDOW = timedelta(hours=24)


# ── The two constants the whole library shares ──────────────────────────────

#: Appended to every prompt. The rules an answer about someone's body has to
#: obey regardless of which kind it is reading.
#:
#: The last clause is the one that is ours rather than industry-standard, and it
#: is lifted deliberately from the Product Positioning rule at the top of
#: `AGENTS.md`: the app may state what was OBSERVED and may not state what was
#: inferred from the clock. That rule was written after a lock screen rendered a
#: guess ("partner asleep", derived from the hour) in the same typeface as a
#: fact. An agent holding these tools is one more surface where a guess can be
#: dressed as a reading, and it is the surface with the most fluent voice.
STYLE = (
    " Style rules: say what the data covers before you conclude anything — quote "
    "`coverage.days_covered` (distinct days, not the row count) and "
    "`coverage.span_days` from the tool result, name how recent the newest day "
    "is. `coverage.window_satisfied: false` alone does not mean a short history: "
    "it is also false when older days exist beyond your window. Before you tell anyone how far back "
    "their records go, read `coverage.more_available`: when it is `true` there "
    "are older days this server can decrypt that your `limit` simply did not "
    "ask for, so widen the `limit` or quote `coverage.oldest_available` — a "
    "default-sized page is never evidence that someone's history is short. "
    "Describe, do not prescribe: no diagnosis, no treatment advice, no invented "
    "scores, grades or verdicts. State an association as an association, never as "
    "a cause. Quote the actual numbers, units and dates you used. And when the "
    "honest answer is that you do not know, give the last thing that IS known "
    "with its timestamp and stop there, rather than filling the gap with "
    "something that reads like a measurement."
)

#: Appended wherever a kind can legitimately come back empty, which is nearly
#: everywhere.
#:
#: 🔴 Ours is longer than the competitor's one-liner on purpose: their absence
#: has a single cause (not exported), ours has multiple distinct causes, and
#: they call for opposite actions. `service.py`'s `_capability_report` documents
#: the cost of getting this wrong — its note used to omit the cause a brand-new
#: user actually hits (a freshly bound server starts with an empty history
#: because every server gets its own encrypted copy) and sent people to check
#: their iOS version and Health permissions, both dead ends. That is Invariant
#: 57 (absence-has-more-than-one-cause), and an agent guessing between causes is
#: the same failure with a friendlier voice.
ABSENCE = (
    " Absence rule: an empty result never means the value was zero. It means one "
    "of several different things — the data was never recorded, Apple Health "
    "permission was not granted for that type, the account has no membership or "
    "live trial so the phone is not uploading new history (from app 1.2.9 Free "
    "uploads nothing; on 1.2.8 and earlier Free and the trial upload only the "
    "last 7 days), a sensitive or partner sharing toggle is off in the app, the "
    "iOS app predates the feature, or this server was bound recently and its own "
    "encrypted copy of the history has not finished syncing yet. Those need "
    "opposite fixes, so do not pick one. Call `vaultbeat_doctor`, which is the "
    "tool that tells them apart, and report what it says."
)

#: Prefixed when the server is running on synthetic data. Prompts are answers
#: too — Invariant 61 (demo-is-a-boundary-not-a-flag) asks that every surface
#: say so, and `prompts/list` is a surface a client can read before it calls a
#: single tool.
DEMO_PREFIX = (
    "[SYNTHETIC DEMO DATA] This server is in demo mode: every number these tools "
    "return is generated locally and belongs to no real person. Follow the "
    "instruction below as written, but say plainly in your answer that it "
    "describes a demo. "
)


# ── The handshake channel ───────────────────────────────────────────────────

#: The orientation text that rides in the `initialize` response, before the
#: client has called anything.
#:
#: WHY IT EXISTS, given that `STYLE` and `ABSENCE` were already written: they
#: were unreachable for most agents. Both are appended to PROMPTS, and
#: `prompts/*` is opt-in — a client has to go looking. The overwhelmingly common
#: shape is `initialize` → `tools/list` → call a tool, which never touches a
#: prompt, so the two rules that exist specifically to stop an agent reporting a
#: gap as a zero were being delivered only to the agents that already cared
#: enough to browse. `instructions` is the one channel every MCP client receives
#: by construction.
#:
#: 🔑 It CONCATENATES those constants rather than restating them (Invariant 58
#: applied to prose, same as the prompt library): two deliveries, one text. A
#: paraphrase here would be a mirror, and mirrors of a safety rule rot into two
#: different policies — which is the exact failure the prompt library's own
#: header warns about.
#:
#: Kept short on purpose. This is sent once per session, but it is spent from
#: the same context budget as the answer, and an orientation nobody finishes
#: reading orients nobody. Everything here is a rule an agent gets WRONG
#: without it; anything merely nice to know belongs in `skill.md`.
_INSTRUCTIONS_BODY = (
    "Vaultbeat serves one person's Apple Health history, end-to-end encrypted in "
    "the cloud and decrypted only on this machine. You are reading a real body's "
    "record, so the cost of a confident wrong sentence is higher than the cost of "
    "saying you do not know.\n\n"
    "Order of operations: call `vaultbeat_doctor` first — it reports which kinds "
    "actually have data and is the only tool that can tell apart the several "
    "reasons a kind might be empty. `list_metric_series` then names every "
    "one-number-per-day series with how much data backs it; read them with "
    "`get_metric` (one name, a list, or all — it aggregates server-side, so do not "
    "pull raw days to average them yourself). Sleep has two tools: "
    "`get_sleep_nights` — every night as one compact row, a year in one call, the "
    "tool for any period — and `get_sleep_detail` for one or two nights in depth; "
    "its timing, stages and awakenings are also `get_metric` series. There is no "
    "`get_sleep`. Workouts, strength, food, notes, symptoms, states of mind "
    "(moods), sexual activity and cycle have their own tools, and sex, age and height are "
    "`get_user_profile`.\n\n"
    "A short result has three different causes and `coverage.more_available` "
    "separates them, so read it before you explain a short history to anyone.\n"
    "· `more_available: true` — YOUR `limit` is the boundary, nothing else. "
    "Older days are sealed here and decryptable right now; you simply did not "
    "ask for them. Every `limit` defaults to a page size, not to a lifetime, and "
    "on the dense kinds it counts SAMPLES: 30 rows of hourly data is a day and a "
    "quarter, not a month. Re-read with a larger `limit`, or quote "
    "`coverage.oldest_available` as the real start of their history. Reporting "
    "this as 'you only have N days' tells a person their records are missing "
    "when they are sitting right here.\n"
    "· `more_available: false` and the history is still short — THEN it is a "
    "plan boundary or a fresh pairing. From app 1.2.9 the cloud is the paid "
    "product: an account uploads its whole history while it or its partner has a "
    "membership or a live trial, and nothing new otherwise (encrypted cloud copies "
    "from an earlier trial or membership follow the retention policy at "
    "https://vaultbeat.app/privacy while everything on the iPhone stays "
    "untouched). On app 1.2.8 and earlier a free account and a "
    "trial upload only the last 7 days. Either way that is all this server can "
    "decrypt, and re-syncing in the iOS app will not change it.\n"
    "· `more_available: null` — the tool did not say. Do not read it as either.\n\n"
    "Writes (`log_*`) record what the user told you, not what you inferred. Read "
    "the day first, append rather than replace when a tool offers both, and never "
    "invent a value to fill a field the user did not give you."
)

#: Assembled once at import so both halves are impossible to update separately.
SERVER_INSTRUCTIONS = _INSTRUCTIONS_BODY + "\n\n" + STYLE.strip() + "\n\n" + ABSENCE.strip()


def parse_trial_deadline(trial_ends_at: str | None) -> datetime | None:
    """Parse a server-provided ISO-8601 trial timestamp into UTC, or None.

    Validates shape through `server_token` first (Anti-pattern 23) so arbitrary
    server prose can never enter prompts or upgrade cards, and attaches UTC to
    timezone-naive timestamps so comparisons never raise `TypeError`.
    """

    safe = server_token(trial_ends_at, _ISO_TIMESTAMP)
    if safe is None:
        return None
    try:
        parsed = datetime.fromisoformat(safe)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _utc_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _format_utc(moment: datetime) -> tuple[str, str]:
    utc_moment = moment.astimezone(UTC)
    return utc_moment.date().isoformat(), utc_moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _trial_status_instructions(
    trial_ends_at: str | None, *, is_bound: bool, now: datetime | None = None
) -> str:
    """Dynamic trial/license addendum for `initialize` instructions (GitHub #129).

    Reads only the local pairing-time timestamp (`trial_ends_at`), never
    hardcoding trial durations (Invariant 108). Returns empty string for
    unbound installs, active Pro/lifetime/grandfathered bindings (no deadline),
    or unparseable timestamps.
    """

    if not is_bound or not trial_ends_at:
        return ""
    deadline = parse_trial_deadline(trial_ends_at)
    if deadline is None:
        return ""

    moment = _utc_now(now)
    deadline_date, deadline_iso = _format_utc(deadline)

    if deadline > moment + _EXPIRING_SOON_WINDOW:
        return (
            f"\n\nLicense status (pairing snapshot): a Vaultbeat Pro free trial is active "
            f"and ends on {deadline_date} ({deadline_iso}). Answer health queries normally "
            "without nagging about subscription. This timestamp was captured at pairing "
            "time and the cloud enforces live entitlement on every request (if the user "
            "already upgraded to Pro in the iPhone app, no trial applies)."
        )

    if deadline >= moment:
        return (
            f"\n\nLicense status (pairing snapshot): this account's Vaultbeat Pro free "
            f"trial is expiring soon - it ends within 24 hours on {deadline_date} "
            f"({deadline_iso}). When answering health queries, gently and briefly mention "
            f"that the free trial ends at {deadline_iso} and that choosing a Pro plan "
            f"({_PRO_PLANS_LINE}) in the Vaultbeat iPhone app ({MEMBERSHIP}) keeps AI "
            "access active with no re-pairing and no data loss. This timestamp is a "
            "pairing-time snapshot: if the user already upgraded to Pro in the iPhone app, "
            "do not repeat the reminder."
        )

    return (
        f"\n\nLicense status (pairing snapshot): the Vaultbeat Pro free trial ended on "
        f"{deadline_date} ({deadline_iso}). This timestamp is a local snapshot from "
        "pairing time - the cloud enforces live entitlement on every request. If health "
        "tool calls succeed normally, the user already has active Pro access and you "
        "should proceed normally without mentioning trial expiry. If a tool call returns "
        "a trial-ended upgrade card instead of health data, do NOT treat it as a crash, "
        "bug, or data loss: reassure the user warmly that nothing on their iPhone was "
        "deleted; all Apple Health and local Vaultbeat records stay on their iPhone; "
        "end-to-end encrypted cloud copies follow the retention policy at "
        "https://vaultbeat.app/privacy - "
        f"guide them to open Vaultbeat on their iPhone -> {MEMBERSHIP} to pick a Pro "
        f"plan ({_PRO_PLANS_LINE}) - AI access resumes automatically with no re-pairing. "
        "`vaultbeat_doctor` remains available to inspect connection and license status."
    )


def format_trial_expired_markdown(trial_ended_at: str | None = None) -> str:
    """Friendly non-error Markdown upgrade card for `VaultbeatTrialExpiredError` (#129).

    Every sentence is generated client-side from validated timestamps (Anti-pattern
    23) and never hardcodes trial durations (Invariant 108).
    """

    deadline = parse_trial_deadline(trial_ended_at)
    if deadline is not None:
        ended_date, ended_iso = _format_utc(deadline)
        lead = f"Your Vaultbeat Pro free trial ended on **{ended_date}** (`{ended_iso}`)."
    else:
        lead = "Your Vaultbeat Pro free trial has ended."

    return (
        "### Vaultbeat Pro Trial Ended\n\n"
        f"{lead} AI tool reads and writes are paused until Pro is active - "
        "nothing crashed and nothing is broken.\n\n"
        "- **Your data on iPhone is safe:** Nothing on your iPhone was deleted. All of "
        "your Apple Health and local Vaultbeat records remain safely on your iPhone; "
        "end-to-end encrypted cloud copies follow the retention policy at "
        "https://vaultbeat.app/privacy and AI access resumes the moment Pro is active.\n"
        f"- **How to restore access:** Open **Vaultbeat** on your iPhone -> **{MEMBERSHIP}** "
        "and pick a **Pro** plan. No re-pairing is needed.\n"
        f"- **Pro plans:** **{_PRO_PLANS_LINE}**\n"
        "- **Inspect status anytime:** `vaultbeat_doctor` still works to check your "
        "connection, pairing, and license status."
    )


def trial_expired_structured_payload(trial_ended_at: str | None = None) -> dict[str, Any]:
    """Schema-compliant structured payload paired with the Markdown upgrade card (#129)."""

    deadline = parse_trial_deadline(trial_ended_at)
    ended_iso = _format_utc(deadline)[1] if deadline is not None else None
    when = f" on {ended_iso[:10]}" if ended_iso else ""
    return {
        "status": "trial_expired",
        "error": "trial_expired",
        "trial_ended_at": ended_iso,
        "data_preserved": True,
        "upgrade_required": True,
        "upgrade_path": f"Open Vaultbeat on iPhone -> {MEMBERSHIP}",
        "plans": [dict(plan) for plan in PRO_PLANS],
        "re_pair_required": False,
        "doctor_available": True,
        "message": (
            f"Your Vaultbeat Pro free trial ended{when}. Nothing on your iPhone was "
            "deleted - your health data remains on your iPhone, and end-to-end encrypted "
            "cloud copies follow the retention policy at https://vaultbeat.app/privacy - "
            f"open Vaultbeat on iPhone -> {MEMBERSHIP} to pick a "
            f"Pro plan ({_PRO_PLANS_LINE}); AI access resumes with no re-pairing. "
            "`vaultbeat_doctor` remains available to inspect connection and license status."
        ),
    }


def server_instructions(
    *,
    demo: bool,
    trial_ends_at: str | None = None,
    is_bound: bool = False,
    now: datetime | None = None,
) -> str:
    """The `initialize` orientation text, watermarked in demo mode and enriched
    with local trial/license state when bound (GitHub #129).

    Demo mode reuses `DEMO_PREFIX` for the reason Invariant 61 gives: a boundary
    has to be visible on every surface that can be quoted, and `serverInfo` plus
    `instructions` are the two a client renders before any tool runs. The name
    already carries the suffix; this carries the sentence explaining it.
    """

    if demo:
        return DEMO_PREFIX + SERVER_INSTRUCTIONS
    return SERVER_INSTRUCTIONS + _trial_status_instructions(
        trial_ends_at, is_bound=is_bound, now=now
    )


@dataclass(frozen=True)
class PromptArg:
    """One optional argument, and what the text should say without it.

    🔴 The fallback is PER ARGUMENT rather than one generic sentence, because a
    generic one has to fit every grammatical slot and does not. "…looked out of
    date(unspecified context — pick a sensible one)" was the first draft's real
    output: correct by the rule, unreadable in place. Arguments split into two
    kinds and they need opposite treatment — a window length has a sensible
    default the model should pick and announce, while an optional aside should
    simply not be there when it was not given.
    """

    name: str
    description: str
    fallback: str
    """Substituted verbatim when the caller omits the argument. May be empty."""

    @property
    def is_aside(self) -> bool:
        """True for the second kind named above: an aside, not a default value.

        Derived from the fallback rather than declared beside it, because they
        are one fact stated twice — a fallback of `""` IS "when this is missing,
        nothing stands here" — and a second field could come to disagree with
        the first. What follows from it is a rendering rule rather than a
        cosmetic one: the text around an aside is authored for its ABSENCE, so
        it has no separator to spare on the far side of the slot and a supplied
        value has to bring its own (see `render_prompt`).
        """

        return not self.fallback


@dataclass(frozen=True)
class VaultbeatPrompt:
    """One entry. Plain data — no functions, no environment reads.

    Kept serialisable so the same table can be rendered somewhere that is not a
    running MCP server (a docs page, the website's tool list) without importing
    the SDK.
    """

    name: str
    title: str
    description: str
    template: str
    arguments: tuple[PromptArg, ...] = field(default=())
    """All optional, per the MCP spec — see `render_prompt`."""


# ── The library ─────────────────────────────────────────────────────────────
#
# Eight. Each line of the comment above each entry is the "whose problem" test.

PROMPTS: tuple[VaultbeatPrompt, ...] = (
    # Anyone, every morning. Without it an agent reaches for whichever three
    # kinds it thought of first and calls the result a readiness score.
    VaultbeatPrompt(
        name="daily_brief",
        title="Daily brief",
        description="A short readout of the most recent day, set against the fortnight behind it.",
        template=(
            "Give me a brief on my most recent day of Vaultbeat data. Call "
            "`list_metric_series` first and name the newest `last_date` you can see; if it is "
            "older than yesterday, say so plainly and keep every claim inside that "
            "date. Then read `get_sleep_detail` for the latest night, and "
            "`get_metric` with series [\"hrv_sdnn\", \"resting_hr\", \"steps\", "
            "\"active_energy\", \"exercise_minutes\"] and days=15, so the latest day "
            "can be set against the 14 before it and a number has something to be "
            "compared with. Finish with the "
            "single largest change and the numbers behind it. Under 150 words."
            + STYLE
            + ABSENCE
        ),
    ),
    # Anyone who wears the watch to bed. The specific trap is ours: this schema
    # distinguishes "in bed, never measured" from "slept zero minutes"
    # (Invariant 39 (in-bed-is-not-zero)) and an agent that averages the first
    # into the second reports nights that did not happen.
    VaultbeatPrompt(
        name="sleep_review",
        title="Sleep review",
        description="A descriptive read of recent nights: duration, stages, and the nights that were not measured.",
        template=(
            "Describe my recent sleep over the {{nights}} nights. Read "
            "`get_sleep_nights` (one row per night; read its `legend` once) and, for "
            "averages, `get_metric` with the sleep series rather than computing them "
            "yourself. Report duration, timing and the stage breakdown where stages "
            "exist. 🔴 Treat the `flag` column as its own categories: `unworn` nights "
            "recorded time in bed without ever measuring sleep, and folding them in as "
            "zero-minute nights invents bad nights that did not happen; `motion_inferred` "
            "was guessed from phone motion with no wearable (runs long — leave it out of "
            "averages, as `get_metric` does); `motion_extended` means the Watch stopped "
            "mid-night and the wake tail was estimated from phone motion (`deep_pct`, "
            "`rem_pct`, `awake` / `awake_minutes`, `wakeups` / `awakenings`, and "
            "`longest_bout` / `longest_sleep_bout_minutes` are null, and `get_metric` "
            "leaves it out of nightly duration/stage/continuity averages); `daytime` is a "
            "nap that was the only sleep that day — not a night, but mention it; `short` is under 3 h "
            "with no stages — a nap or a partly recorded night, not a short night you "
            "can count on; `no_stages` has a total but no breakdown. Say how many nights of the window actually "
            "carried measurements before you describe any trend."
            + STYLE
            + ABSENCE
        ),
        arguments=(PromptArg("nights", "How many nights to read. Defaults to 14.", "last 14"),),
    ),
    # Anyone eating to a target. The trap is arithmetic and silent: basal energy
    # arrives one blob per UTC hour, so a day missing hours produces a TDEE that
    # is simply too low, and nothing about the number looks wrong.
    VaultbeatPrompt(
        name="energy_balance",
        title="Energy balance",
        description="Calories in against calories out, with the incomplete days excluded rather than averaged in.",
        template=(
            "Work out my energy balance over the {{days}} days. Read "
            "`get_metric` with series \"total_energy\" and `get_food_log` for the same "
            "window. "
            "🔴 Before averaging anything, check the coverage fields the burn data "
            "carries: basal energy is stored one record per hour, so a day with only "
            "part of its hours present reports a total that is too low for a reason "
            "that has nothing to do with me. The tool already excludes short days from "
            "every aggregate and names them in `excluded_days` — ask for "
            "aggregation=\"avg\" and quote that value with its `days_used`, rather than "
            "re-averaging the daily points yourself, and tell me which days were dropped. "
            "Food logging is manual, so a day with no "
            "entries is a day I did not log, not a day I did not eat: never subtract "
            "from an unlogged day."
            + STYLE
            + ABSENCE
        ),
        arguments=(PromptArg("days", "Window length in days. Defaults to 14.", "last 14"),),
    ),
    # Anyone lifting. Strength data here is hand-logged sets rather than watch
    # exports, so the useful comparison is volume over weeks, and the recovery
    # signals sit in different tools entirely.
    VaultbeatPrompt(
        name="training_block_review",
        title="Training block review",
        description="Recent lifting and cardio volume, next to the recovery signals from the same weeks.",
        template=(
            "Review my recent training. Use `get_strength_log` for the {{days}} "
            "days and report per-session volume (sets, reps, load) and how the working "
            "weights moved per movement. Add `get_workouts` for the cardio in the same "
            "window, and `get_metric` series \"vo2max\" if it has anything — it is sparse "
            "by nature, computed only during outdoor brisk bouts, so days apart is normal "
            "and not a gap to explain. Then put `get_metric` series \"resting_hr\" and "
            "\"hrv_sdnn\" beside it for the same dates. Those two are context, not a verdict: say what moved "
            "together and leave it there, because a week where both moved is still one "
            "person and one week."
            + STYLE
            + ABSENCE
        ),
        arguments=(PromptArg("days", "Window length in days. Defaults to 28.", "last 28"),),
    ),
    # For the person tracking a cycle. The trap is comparing to the adjacent
    # week, which mixes phases and manufactures a trend out of the rhythm.
    VaultbeatPrompt(
        name="cycle_aware_read",
        title="Cycle-aware read",
        description="Read a metric against the same phase of earlier cycles instead of against last week.",
        template=(
            "Give me a cycle-aware read of {{metric}}. Start with "
            "`get_menstrual_cycle` to get the recorded cycle starts and the observed "
            "cycle lengths — it reads MY data by default; if the cycle is my "
            "partner's, pass `partner=true` to it and to every read below, and never "
            "mix their metric with mine. Then compare the current phase with the SAME phase of "
            "earlier cycles, using date ranges you build from those starts — not with "
            "the adjacent weeks, which mix phases together and manufacture a trend out "
            "of an ordinary rhythm. `get_metric` series \"wrist_temp\" (absolute °C, not a "
            "deviation — compute the deviation against my own mean) and `get_symptoms` "
            "belong in this "
            "picture where they have data. Say how many prior cycles you actually had "
            "to compare against; with fewer than two, say a like-phase comparison is "
            "not possible yet and stop rather than substituting a weekly one. Phase "
            "labels are coarse and derived from logged periods; they predict nothing."
            + STYLE
            + ABSENCE
        ),
        arguments=(PromptArg("metric", "Which metric to read through the cycle, e.g. sleep, HRV, resting heart rate.",
                             "whichever metric has the most complete history — say which you picked"),),
    ),
    # Both people in a paired account — the thing no competitor has. Two traps:
    # results can silently mix owners, and the moment a partner's numbers get an
    # opinion attached, sharing stops being safe to leave on.
    VaultbeatPrompt(
        name="partner_check_in",
        title="Partner check-in",
        description="Read both people's shared data side by side, without turning either into a judgement.",
        template=(
            "Show me how both of us are doing over the {{days}} days. Every read "
            "returns MY data by default; call each tool twice — once as it is, once "
            "with `partner=true` — and never merge the two, because an average across "
            "two bodies is a number that was true of neither. Start with "
            "`list_metric_series(partner=true)` to see which series your partner "
            "shares, then read `get_sleep_nights` and the shared `get_metric` series "
            "(such as `sleep_minutes`, `weight_kg`, `water_liters`, and any shared "
            "activity or vitals — plus `get_workouts` or `get_intraday` when "
            "relevant). Report the two "
            "columns plainly. 🔴 Sharing is opt-in per data type and is a kindness, not "
            "a monitoring feature: describe what my partner's numbers show and stop "
            "there. No assessment of them, no advice for them, nothing they would be "
            "unhappy to read over my shoulder. If a type is present for one of us and "
            "not the other, that is a sharing toggle, never a finding."
            + STYLE
            + ABSENCE
        ),
        arguments=(PromptArg("days", "Window length in days. Defaults to 14.", "last 14"),),
    ),
    # Anyone who talks to their agent while at the gym or the table. The trap is
    # that a helpful model fills in a set it was not told about; here that writes
    # a fabricated number into someone's permanent health record.
    VaultbeatPrompt(
        name="log_from_conversation",
        title="Log what I just told you",
        description="Turn something I said in passing into a Vaultbeat entry, without inventing the parts I left out.",
        template=(
            "Log this into Vaultbeat: {{entry}}. Pick the right tool — "
            "`log_strength_entry` for sets and reps, `log_food_entry` for a meal, "
            "`log_weight_entry` for a weigh-in, `log_symptom` for something wrong "
            "with my body (one call per symptom, so each one can later be matched "
            "against sleep, food and heart rate), `log_state_of_mind` when I say how "
            "I feel (a valence and Apple Health's feeling words — only the ones my "
            "words support, and its `note` for why), `log_sexual_activity` for "
            "sexual activity (intercourse or masturbation, with only the protection "
            "or duration details I stated), `log_note` for events or how a "
            "session went. Use the `_append` variants "
            "when adding to something already logged today, so an afternoon meal does "
            "not overwrite the morning one. 🔴 Write only what I actually said. If a "
            "weight, a rep count, a portion or a time is missing, ask me — do not "
            "reach for a plausible value and do not carry one over from a previous "
            "session. This goes into a permanent record I will later read as fact, and "
            "a number I never said is worse than a gap. Read the entry back to me "
            "after writing it."
            + STYLE
        ),
        arguments=(PromptArg("entry", "What to log, in plain words — e.g. 'squat 5x5 at 80kg' or 'ate two eggs and oats'.",
                             "(nothing was given — ask me what to log and write nothing until I answer)"),),
    ),
    # Anyone who just installed this and sees nothing. Documented as the most
    # expensive wrong turn in the product: the causes need opposite fixes, and
    # the natural guess (permissions) is usually the wrong one on day one.
    #
    # 🔴 The count is deliberately absent here and in `description`. Both said
    # "four" from 2026-08-27 until 2026-09-07, and 0.6.7 (7e1aa08) made that
    # false the day it added the free-tier 7-day cause to the body below —
    # leaving this prompt telling the agent "four" while its own last line said
    # "all five". Same shape as the `clampDays` copy drift: true when written,
    # invalidated by a later change, with nothing that could go red. A number
    # nobody needs is a number that can only rot, so there is no longer one to
    # keep in sync (same reasoning as the tool counts in code-map.md).
    VaultbeatPrompt(
        name="why_is_this_empty",
        title="Why is this empty?",
        description="Work out which cause is behind an empty or stale result, instead of guessing.",
        template=(
            "A Vaultbeat read came back empty or looked out of date. {{context}}Work "
            "out which cause it is before suggesting anything. Call `vaultbeat_doctor` "
            "and read all of it, including the checks it says it did NOT run and the "
            "scope note about what it structurally cannot see — this process is a "
            "subprocess of my AI client, so it cannot inspect the command line, the "
            "environment or the config file the client actually used, and a green "
            "check is not evidence about that half. Then say which of these it is: "
            "the account has no membership or live trial, so from app 1.2.9 its phone "
            "uploads nothing new to the cloud (on app 1.2.8 and earlier the free plan "
            "and the trial upload only the last 7 days), and what was never sent no "
            "amount of re-syncing will produce; nothing was ever recorded; Apple Health "
            "permission is missing for that type; the iOS app predates the feature; "
            "or this server was bound recently and its own encrypted copy of the "
            "history is still filling in. Name one, give the single next action for "
            "that one, and say what would prove you right. Do not hand me a checklist "
            "of all of them."
            + STYLE
        ),
        arguments=(PromptArg("context", "Optional — which tool was empty, and what you expected to see.", ""),),
    ),
)


# ── Rendering ───────────────────────────────────────────────────────────────


def render_prompt(prompt: VaultbeatPrompt, arguments: dict[str, Any] | None = None, *, demo: bool = False) -> str:
    """Fill `{{placeholders}}` and return the final instruction text.

    🔴 An argument the caller left out becomes an instruction to choose, never a
    surviving `{{days}}`. A dangling placeholder is not a neutral failure: the
    model reads it as literal content and either quotes it back or invents a
    binding for it, and both look like the prompt worked. Every argument here is
    optional by design (the MCP `prompts/get` spec lets a client omit them), so
    this path is the normal one, not the error one.

    A SUPPLIED value gets the same care: an aside carries its own trailing
    separator, because the sentence it lands in was written to read correctly
    without it. Both paths are pinned by tests — they cannot both be right by
    accident, and for eight days only one of them was.
    """

    text = prompt.template
    supplied = arguments or {}
    for argument in prompt.arguments:
        value = supplied.get(argument.name)
        # A blank string is a client sending nothing, not a value of nothing.
        given = str(value).strip() if value is not None and str(value).strip() else ""
        if not given:
            rendered = argument.fallback
        elif argument.is_aside:
            # 🔴 An aside's surroundings are written for the omitted case
            # (`…out of date. {{context}}Work out…`), so the slot has a space in
            # front of it and nothing behind: a value dropped in plain fuses the
            # two sentences at `…zero nights.Work out`. The value is stripped one
            # line up, deliberately, so a client cannot fix this from its side —
            # which leaves it to the one place that knows the slot is an aside.
            rendered = given + " "
        else:
            rendered = given
        text = text.replace("{{" + argument.name + "}}", rendered)
    return (DEMO_PREFIX + text) if demo else text


def register_prompts(mcp: Any, *, demo: bool = False) -> int:
    """Install every prompt on a MCPServer instance. Returns how many.

    ⚠️ `demo` is PASSED IN rather than read from the environment here, matching
    how `run_mcp_server` freezes it once at startup and hands it down. The
    reason is recorded there in full: the server used to re-read the environment
    per call, so flipping it mid-session left half the surfaces saying "real"
    while the data had already become synthetic. Every surface that can say
    "demo" has to learn it from the same frozen value or they can disagree.

    Built with `Prompt(...)` directly rather than the `@mcp.prompt()` decorator
    because the decorator derives a prompt's arguments from a Python function
    signature, and these are table data — the alternative is synthesising eight
    functions with eight signatures to describe strings we already have.
    """

    from mcp.server.mcpserver.prompts.base import Prompt, PromptArgument

    for entry in PROMPTS:
        def _render(_entry: VaultbeatPrompt = entry, **arguments: Any) -> str:
            return render_prompt(_entry, arguments, demo=demo)

        mcp.add_prompt(
            Prompt(
                name=entry.name,
                title=entry.title,
                description=entry.description,
                arguments=[
                    PromptArgument(name=a.name, description=a.description, required=False)
                    for a in entry.arguments
                ],
                fn=_render,
                # Explicit despite defaulting to None in the model: the SDK
                # declares it without a default, so mypy requires it. It is the
                # name of the parameter MCPServer would inject a `Context` into,
                # and these renderers take none.
                context_kwarg=None,
            )
        )
    return len(PROMPTS)
