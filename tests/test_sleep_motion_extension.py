"""Tests for #144 motion-extended sleep nights in MCP service, analysis and table output."""

from __future__ import annotations

from pathlib import Path

import pytest

from vaultbeat_mcp_local.analysis import daily_series, excluded_days, lookup
from vaultbeat_mcp_local.mcp_server import _sleep_nights_table
from vaultbeat_mcp_local.service import (
    _MOTION_EXTENSION_SOURCE_ID,
    _sleep_source,
    sleep_night_row,
)


def test_sleep_source_ignores_motion_extension_tail() -> None:
    samples = [
        {
            "startDate": "2026-10-19T14:06:00Z",
            "endDate": "2026-10-19T17:16:00Z",
            "stage": "asleepCore",
            "sourceID": "com.apple.health.watch",
        },
        {
            "startDate": "2026-10-19T17:16:00Z",
            "endDate": "2026-10-19T23:30:00Z",
            "stage": "asleepUnspecified",
            "sourceID": _MOTION_EXTENSION_SOURCE_ID,
        },
    ]
    assert _sleep_source(samples, provenance="healthkitSleep") == "apple"


def test_motion_extended_night_is_flagged_and_excluded_from_averages() -> None:
    extended_night = {
        "local_date": "2026-10-20",
        "bedtime": "2026-10-19T22:06:00",
        "wake_time": "2026-10-20T07:30:00",
        "total_sleep_minutes": 564,
        "measured_asleep_minutes": 190,
        "motion_extension_minutes": 374,
        "motion_extended": True,
        "motion_extension": {"start": "2026-10-20T01:16:00", "end": "2026-10-20T07:30:00"},
        "has_stage_detail": True,
        "is_in_bed_only": False,
        "stage_minutes": {
            "asleepDeep": 60,
            "asleepCore": 100,
            "asleepREM": 30,
            "asleepUnspecified": 374,
        },
        "source": "apple",
        "awakenings": 1,
        "longest_sleep_bout_minutes": 95,
    }
    clean_night = {
        "local_date": "2026-10-21",
        "bedtime": "2026-10-20T23:00:00",
        "wake_time": "2026-10-21T07:00:00",
        "total_sleep_minutes": 450,
        "measured_asleep_minutes": None,
        "motion_extension_minutes": None,
        "motion_extended": False,
        "motion_extension": None,
        "has_stage_detail": True,
        "is_in_bed_only": False,
        "stage_minutes": {"asleepDeep": 90, "asleepCore": 260, "asleepREM": 100},
        "source": "apple",
        "awakenings": 1,
        "longest_sleep_bout_minutes": 180,
    }

    summary = {"nights": [sleep_night_row(extended_night), sleep_night_row(clean_night)]}
    rows_by_date = {n["local_date"]: n for n in summary["nights"]}

    ext = rows_by_date["2026-10-20"]
    assert ext["motion_extended"] is True
    assert ext["measured_asleep_minutes"] == 190
    assert ext["motion_extension_minutes"] == 374
    assert ext["asleep_minutes"] == 564
    assert ext["deep_percent"] is None, "estimated tail must not dilute measured deep %"
    assert ext["rem_percent"] is None, "estimated tail must not dilute measured REM %"
    assert ext["awake_minutes"] is None, "unmonitored phone tail cannot prove whole-night awake minutes"
    assert ext["awakenings"] is None, "unmonitored phone tail cannot prove whole-night awakenings"
    assert ext["longest_sleep_bout_minutes"] is None, "unmonitored phone tail must not extend unbroken bout"

    clean = rows_by_date["2026-10-21"]
    assert clean["motion_extended"] is False
    assert clean["deep_percent"] == 20.0
    assert clean["awake_minutes"] == 0
    assert clean["awakenings"] == 1
    assert clean["longest_sleep_bout_minutes"] == 180

    table = _sleep_nights_table(summary, since="2026-10-20")
    flag_col = table["columns"].index("flag")
    date_col = table["columns"].index("date")
    flags_by_date = {r[date_col]: r[flag_col] for r in table["rows"]}
    assert "motion_extended" in str(flags_by_date["2026-10-20"])
    assert flags_by_date["2026-10-21"] is None

    for series_name in ("sleep_minutes", "wake_minutes", "deep_sleep_percent", "rem_sleep_percent"):
        spec = lookup(series_name)
        assert spec is not None
        points, consumed = daily_series(summary, spec)
        assert consumed == 1
        assert list(points.keys()) == ["2026-10-21"]
        excluded = {e["day"]: e["reason"] for e in excluded_days(summary, spec)}
        assert excluded.get("2026-10-20") == "motion_extended"


def test_motion_extended_docs_and_prompt_document_null_continuity_fields(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """M1 regression (#184): legend, `get_sleep_nights` docstring, and `sleep_review`
    prompt all document that `awake_minutes`, `awakenings`, and
    `longest_sleep_bout_minutes` are null on `motion_extended` nights."""
    from test_mcp_server import _capture_tools

    from vaultbeat_mcp_local.mcp_server import _SLEEP_NIGHT_LEGEND, run_mcp_server
    from vaultbeat_mcp_local.prompts import PROMPTS
    from vaultbeat_mcp_local.store import ConfigStore

    legend_flag = _SLEEP_NIGHT_LEGEND["flag"]
    for token in ("awake_minutes", "awakenings", "longest_sleep_bout_minutes"):
        assert token in legend_flag

    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")
    doc = tools["get_sleep_nights"].__doc__ or ""
    for token in ("awake_minutes", "awakenings", "longest_sleep_bout_minutes"):
        assert token in doc

    sleep_prompt = next(p for p in PROMPTS if p.name == "sleep_review")
    for token in ("awake_minutes", "awakenings", "longest_sleep_bout_minutes"):
        assert token in sleep_prompt.template
