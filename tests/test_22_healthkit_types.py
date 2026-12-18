"""End-to-end tests for the 22 restored HealthKit types (14 activity + 8 reproductive/cycle)."""

from __future__ import annotations

import asyncio
import json
import math
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest
from test_mcp_server import _capture_tools
from test_service import (
    _basal_day_envelopes,
    _bound_service,
    _bound_service_with_owner_identity,
    _make_envelope,
)

from vaultbeat_mcp_local.analysis import (
    SERIES,
    compare_periods,
    lookup,
    series_catalog,
    trend,
)
from vaultbeat_mcp_local.demo import DEMO_OWNER_ID, reset_cache
from vaultbeat_mcp_local.mcp_server import MAX_RESULT_BYTES, run_mcp_server
from vaultbeat_mcp_local.service import (
    _BLEEDING_LEVELS,
    MENSTRUAL_FLOW_VALUES,
    CycleCodedSample,
    CycleIntervalSample,
    MenstrualDay,
    MenstrualSample,
    SexualActivitySample,
    VaultbeatCryptoError,
    VaultbeatLocalService,
    _cycle_starts,
    parse_activity_day,
    parse_menstrual_day,
    summarize_menstrual_cycle,
)
from vaultbeat_mcp_local.store import ConfigStore

# Exact pinned wire contract for the 14 new activity fields:
# (json_key, ActivityDay/to_dict attr, SERIES name, unit, cumulative, ratio_scale, sample_value)
_ACTIVITY_14_CONTRACT: tuple[tuple[str, str, str, str, bool, bool, int | float], ...] = (
    ("flightsClimbed", "flights_climbed", "flights_climbed", "flights", True, True, 14),
    (
        "timeInDaylightMinutes",
        "time_in_daylight_minutes",
        "time_in_daylight_minutes",
        "minutes",
        True,
        True,
        62.5,
    ),
    ("walkingHeartRateAvgBpm", "walking_hr_avg_bpm", "walking_hr_avg", "bpm", False, True, 96.4),
    (
        "heartRateRecovery1MinBpm",
        "hr_recovery_1min_bpm",
        "hr_recovery_1min",
        "bpm",
        False,
        True,
        33.0,
    ),
    ("bodyTemperatureCelsius", "body_temp_c", "body_temp_c", "°C", False, False, 36.75),
    ("oxygenSaturationPct", "spo2_pct", "spo2_pct", "%", False, True, 98.6),
    (
        "breathingDisturbancesPerHour",
        "breathing_disturbances_per_hr",
        "breathing_disturbances",
        "count",
        False,
        True,
        1.8,
    ),
    ("walkingSpeedMps", "walking_speed_mps", "walking_speed_mps", "m/s", False, True, 1.38),
    (
        "walkingStepLengthMeters",
        "walking_step_length_m",
        "walking_step_length_m",
        "m",
        False,
        True,
        0.74,
    ),
    (
        "walkingAsymmetryPct",
        "walking_asymmetry_pct",
        "walking_asymmetry_pct",
        "%",
        False,
        True,
        1.7,
    ),
    (
        "walkingDoubleSupportPct",
        "walking_double_support_pct",
        "walking_double_support_pct",
        "%",
        False,
        True,
        27.4,
    ),
    (
        "walkingSteadinessPct",
        "walking_steadiness_pct",
        "walking_steadiness_pct",
        "%",
        False,
        True,
        91.2,
    ),
    ("environmentalAudioDb", "env_audio_db", "env_audio_db", "dBA", False, False, 64.3),
    ("headphoneAudioDb", "headphone_audio_db", "headphone_audio_db", "dBA", False, False, 70.1),
)


def _full_activity_payload(day_iso: str, *, offset: float = 0.0) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "dayID": f"activity-{day_iso}",
        "dayStartDate": f"{day_iso}T12:00:00Z",
        "stepCount": 8500 + int(offset * 100),
        "activeEnergyKcal": 410.0 + offset * 10.0,
        "exerciseMinutes": 35,
        "standMinutes": 190,
        "distanceMeters": 6120.5,
    }
    for json_key, _attr, _series, _unit, _cum, _ratio, sample in _ACTIVITY_14_CONTRACT:
        if isinstance(sample, int):
            payload[json_key] = sample + int(offset)
        else:
            payload[json_key] = round(sample + offset * 0.2, 3)
    return payload


def _full_menstrual_payload(
    day_iso: str, *, include_flow: bool = True, bbt: float | None = 36.52
) -> dict[str, Any]:
    samples = (
        [{"startDate": f"{day_iso}T08:00:00Z", "endDate": f"{day_iso}T20:00:00Z", "flow": "medium"}]
        if include_flow
        else []
    )
    payload: dict[str, Any] = {
        "dayID": f"menstrual-{day_iso}",
        "dayStartDate": f"{day_iso}T12:00:00Z",
        "samples": samples,
        "ovulationTests": [
            {
                "startDate": f"{day_iso}T07:30:00Z",
                "endDate": f"{day_iso}T07:35:00Z",
                "value": "lh_surge",
            }
        ],
        "cervicalMucus": [
            {
                "startDate": f"{day_iso}T09:00:00Z",
                "endDate": f"{day_iso}T09:01:00Z",
                "value": "egg_white",
            }
        ],
        "intermenstrualBleeding": [
            {"startDate": f"{day_iso}T11:00:00Z", "endDate": f"{day_iso}T12:00:00Z"}
        ],
        "sexualActivity": [
            {
                "startDate": f"{day_iso}T21:00:00Z",
                "endDate": f"{day_iso}T21:30:00Z",
                "protectionUsed": True,
            },
            {
                "startDate": f"{day_iso}T22:00:00Z",
                "endDate": f"{day_iso}T22:20:00Z",
                "protectionUsed": False,
            },
            {"startDate": f"{day_iso}T23:00:00Z", "endDate": f"{day_iso}T23:15:00Z"},
        ],
        "contraceptives": [
            {
                "startDate": f"{day_iso}T08:00:00Z",
                "endDate": f"{day_iso}T08:01:00Z",
                "value": "oral",
            }
        ],
        "pregnancyTests": [
            {
                "startDate": f"{day_iso}T07:00:00Z",
                "endDate": f"{day_iso}T07:05:00Z",
                "value": "negative",
            }
        ],
        "progesteroneTests": [
            {
                "startDate": f"{day_iso}T07:10:00Z",
                "endDate": f"{day_iso}T07:15:00Z",
                "value": "positive",
            }
        ],
    }
    if bbt is not None:
        payload["basalBodyTemperatureCelsius"] = bbt
    return payload


# ── Part 1: 14 General Quantity Types inside `activity` ──────────────────────


def test_parse_activity_day_decodes_all_14_extended_fields() -> None:
    raw = _full_activity_payload("2026-11-10")
    day = parse_activity_day(raw, owner_user_id="owner-1")
    as_dict = day.to_dict()

    assert day.is_optional_metrics_only is False
    assert day.step_count == 8500
    assert as_dict["step_count"] == 8500
    assert as_dict["active_energy_kcal"] == 410.0

    for _json_key, attr, _series, _unit, _cum, _ratio, expected in _ACTIVITY_14_CONTRACT:
        assert getattr(day, attr) == expected, attr
        assert as_dict[attr] == expected, attr
    assert type(day.flights_climbed) is int

    # Whole-number float for flightsClimbed is accepted as int.
    whole_float = {**raw, "flightsClimbed": 14.0}
    assert parse_activity_day(whole_float).flights_climbed == 14


def test_parse_activity_day_backward_compat_without_14_keys() -> None:
    legacy = {
        "dayID": "activity-legacy",
        "dayStartDate": "2026-06-01T12:00:00Z",
        "stepCount": 7200,
        "activeEnergyKcal": 360.5,
        "exerciseMinutes": 25,
        "standMinutes": 180,
        "distanceMeters": 5100.0,
    }
    day = parse_activity_day(legacy)
    as_dict = day.to_dict()
    assert day.is_optional_metrics_only is False
    assert as_dict["step_count"] == 7200
    assert as_dict["active_energy_kcal"] == 360.5
    for _json_key, attr, *_rest in _ACTIVITY_14_CONTRACT:
        assert getattr(day, attr) is None
        assert as_dict[attr] is None


@pytest.mark.parametrize(
    "bad_key,bad_value",
    [
        ("stepCount", float("nan")),
        ("stepCount", float("inf")),
        ("stepCount", True),
        ("activeEnergyKcal", float("-inf")),
        ("exerciseMinutes", float("nan")),
        ("standMinutes", False),
        ("distanceMeters", float("nan")),
        ("flightsClimbed", float("nan")),
        ("flightsClimbed", 3.5),
        ("flightsClimbed", True),
        ("timeInDaylightMinutes", float("inf")),
        ("walkingHeartRateAvgBpm", float("nan")),
        ("heartRateRecovery1MinBpm", float("-inf")),
        ("bodyTemperatureCelsius", float("nan")),
        ("oxygenSaturationPct", float("inf")),
        ("breathingDisturbancesPerHour", float("nan")),
        ("walkingSpeedMps", float("inf")),
        ("walkingStepLengthMeters", float("nan")),
        ("walkingAsymmetryPct", float("-inf")),
        ("walkingDoubleSupportPct", float("nan")),
        ("walkingSteadinessPct", float("inf")),
        ("environmentalAudioDb", float("nan")),
        ("headphoneAudioDb", float("inf")),
        ("headphoneAudioDb", "70"),
        ("headphoneAudioDb", False),
    ],
)
def test_parse_activity_day_rejects_non_finite_and_invalid_values(
    bad_key: str, bad_value: Any
) -> None:
    payload = _full_activity_payload("2026-11-10")
    payload[bad_key] = bad_value
    with pytest.raises(VaultbeatCryptoError):
        parse_activity_day(payload)


def test_optional_only_activity_day_never_fabricates_zero_activity_or_tdee(
    tmp_path: Path,
) -> None:
    service, cloud, public_key = _bound_service(tmp_path)
    today = date.today()
    d_normal = today - timedelta(days=1)
    d_opt_with_basal = today - timedelta(days=2)
    d_opt_no_basal = today - timedelta(days=3)

    envelopes: list[dict[str, Any]] = []
    # Normal day: basal 1800 + real activity (active 100 kcal via helper)
    envelopes += _basal_day_envelopes(
        public_key, d_normal, 1800.0, tag="norm", with_activity=True
    )
    # Day 2: full basal 1800 + optional-only activity blob (core rings all 0)
    envelopes += _basal_day_envelopes(
        public_key, d_opt_with_basal, 1800.0, tag="optb", with_activity=False
    )
    envelopes.append(
        _make_envelope(
            public_key,
            json.dumps(
                {
                    "dayID": f"activity-{d_opt_with_basal.isoformat()}",
                    "dayStartDate": f"{d_opt_with_basal.isoformat()}T12:00:00Z",
                    "stepCount": 0,
                    "activeEnergyKcal": 0.0,
                    "exerciseMinutes": 0,
                    "standMinutes": 0,
                    "distanceMeters": None,
                    "headphoneAudioDb": 71.2,
                    "bodyTemperatureCelsius": 37.1,
                }
            ).encode(),
            metric_type="activity",
            envelope_id="env-act-opt-with-basal",
            blob_id=f"activity-{d_opt_with_basal.isoformat()}",
            owner_user_id="a1a1a1a1-0000-0000-0000-000000000000",
        )
    )
    # Day 3: NO basal + optional-only activity blob (with 0.0 distance)
    envelopes.append(
        _make_envelope(
            public_key,
            json.dumps(
                {
                    "dayID": f"activity-{d_opt_no_basal.isoformat()}",
                    "dayStartDate": f"{d_opt_no_basal.isoformat()}T12:00:00Z",
                    "stepCount": 0,
                    "activeEnergyKcal": 0.0,
                    "exerciseMinutes": 0,
                    "standMinutes": 0,
                    "distanceMeters": 0.0,
                    "environmentalAudioDb": 62.4,
                }
            ).encode(),
            metric_type="activity",
            envelope_id="env-act-opt-no-basal",
            blob_id=f"activity-{d_opt_no_basal.isoformat()}",
            owner_user_id="a1a1a1a1-0000-0000-0000-000000000000",
        )
    )
    cloud.envelopes = envelopes

    # 1. activity_summary blanks zero core activity on optional-only days while keeping optional metrics.
    act = asyncio.run(service.activity_summary(owner="a1a1"))
    by_day = {d["local_date"]: d for d in act["days"]}
    assert by_day[d_normal.isoformat()]["step_count"] == 1000
    assert by_day[d_normal.isoformat()]["active_energy_kcal"] == 100.0

    for opt_day in (d_opt_with_basal, d_opt_no_basal):
        row = by_day[opt_day.isoformat()]
        assert row["step_count"] is None
        assert row["active_energy_kcal"] is None
        assert row["exercise_minutes"] is None
        assert row["stand_minutes"] is None
        assert row["distance_meters"] is None
    assert by_day[d_opt_with_basal.isoformat()]["headphone_audio_db"] == 71.2
    assert by_day[d_opt_with_basal.isoformat()]["body_temp_c"] == 37.1
    assert by_day[d_opt_no_basal.isoformat()]["env_audio_db"] == 62.4

    # 2. total_energy_burned NEVER fabricates active_kcal=0 on optional-only days.
    tdee = asyncio.run(service.total_energy_burned(days=7, owner="a1a1"))
    tdee_by_day = {row["day"]: row for row in tdee["days"]}
    assert d_opt_no_basal.isoformat() not in tdee_by_day
    assert tdee_by_day[d_normal.isoformat()]["total_kcal"] == 1900.0
    assert tdee_by_day[d_opt_with_basal.isoformat()]["active_kcal"] is None
    assert tdee_by_day[d_opt_with_basal.isoformat()]["active_missing"] is True
    assert tdee["average_tdee_kcal"] == 1900.0
    assert tdee["average_day_count"] == 1
    assert {"day": d_opt_with_basal.isoformat(), "reason": "active_missing"} in tdee[
        "average_excluded_days"
    ]

    # 3. Core activity series skip optional-only days while optional series keep them.
    metrics = asyncio.run(
        service.metric_values(
            series=[
                "steps",
                "active_energy",
                "exercise_minutes",
                "stand_minutes",
                "total_energy",
                "headphone_audio_db",
                "body_temp_c",
                "env_audio_db",
            ],
            days=10,
            owner="a1a1",
        )
    )
    by_series = {m["series"]: m for m in metrics["metrics"]}
    for core_name in ("steps", "active_energy", "exercise_minutes", "stand_minutes", "total_energy"):
        dates = [pt["date"] for pt in by_series[core_name]["points"]]
        assert dates == [d_normal.isoformat()], core_name

    assert by_series["headphone_audio_db"]["points"] == [
        {"date": d_opt_with_basal.isoformat(), "value": 71.2}
    ]
    assert by_series["body_temp_c"]["points"] == [
        {"date": d_opt_with_basal.isoformat(), "value": 37.1}
    ]
    assert by_series["env_audio_db"]["points"] == [
        {"date": d_opt_no_basal.isoformat(), "value": 62.4}
    ]


# ── Part 2: 8 Reproductive / Cycle Types inside `menstrual` ──────────────────


def test_parse_menstrual_day_decodes_all_8_reproductive_fields_and_stays_compact() -> None:
    full = parse_menstrual_day(_full_menstrual_payload("2026-11-12"), owner_user_id="owner-1")
    as_dict = full.to_dict()

    assert full.ovulation_tests == (
        CycleCodedSample("2026-11-12T07:30:00Z", "2026-11-12T07:35:00Z", "lh_surge"),
    )
    assert full.cervical_mucus == (
        CycleCodedSample("2026-11-12T09:00:00Z", "2026-11-12T09:01:00Z", "egg_white"),
    )
    assert full.intermenstrual_bleeding == (
        CycleIntervalSample("2026-11-12T11:00:00Z", "2026-11-12T12:00:00Z"),
    )
    assert full.sexual_activity == (
        SexualActivitySample("2026-11-12T21:00:00Z", "2026-11-12T21:30:00Z", True),
        SexualActivitySample("2026-11-12T22:00:00Z", "2026-11-12T22:20:00Z", False),
        SexualActivitySample("2026-11-12T23:00:00Z", "2026-11-12T23:15:00Z", None),
    )
    assert full.contraceptives == (
        CycleCodedSample("2026-11-12T08:00:00Z", "2026-11-12T08:01:00Z", "oral"),
    )
    assert full.pregnancy_tests == (
        CycleCodedSample("2026-11-12T07:00:00Z", "2026-11-12T07:05:00Z", "negative"),
    )
    assert full.progesterone_tests == (
        CycleCodedSample("2026-11-12T07:10:00Z", "2026-11-12T07:15:00Z", "positive"),
    )
    assert full.basal_body_temp_c == 36.52

    assert [s["protection_used"] for s in as_dict["sexual_activity"]] == [True, False, None]
    assert as_dict["basal_body_temp_c"] == 36.52
    for key in (
        "ovulation_tests",
        "cervical_mucus",
        "intermenstrual_bleeding",
        "sexual_activity",
        "contraceptives",
        "pregnancy_tests",
        "progesterone_tests",
        "basal_body_temp_c",
    ):
        assert key in as_dict

    # Legacy flow-only blob omits all 8 optional keys from to_dict() (compactness).
    legacy = parse_menstrual_day(
        {
            "dayID": "menstrual-legacy",
            "dayStartDate": "2026-06-01T12:00:00Z",
            "samples": [
                {
                    "startDate": "2026-06-01T08:00:00Z",
                    "endDate": "2026-06-01T20:00:00Z",
                    "flow": "light",
                }
            ],
        }
    )
    legacy_dict = legacy.to_dict()
    for key in (
        "ovulation_tests",
        "cervical_mucus",
        "intermenstrual_bleeding",
        "sexual_activity",
        "contraceptives",
        "pregnancy_tests",
        "progesterone_tests",
        "basal_body_temp_c",
    ):
        assert key not in legacy_dict


@pytest.mark.parametrize(
    "mutation",
    [
        {"ovulationTests": "not-a-list"},
        {"ovulationTests": [{"startDate": "2026-11-12T07:00:00Z", "endDate": "2026-11-12T07:05:00Z"}]},
        {"cervicalMucus": [{"startDate": "", "endDate": "2026-11-12T09:00:00Z", "value": "dry"}]},
        {"intermenstrualBleeding": [{"startDate": "2026-11-12T11:00:00Z"}]},
        {
            "sexualActivity": [
                {
                    "startDate": "2026-11-12T21:00:00Z",
                    "endDate": "2026-11-12T21:30:00Z",
                    "protectionUsed": "yes",
                }
            ]
        },
        {
            "sexualActivity": [
                {
                    "startDate": "2026-11-12T21:00:00Z",
                    "endDate": "2026-11-12T21:30:00Z",
                    "protectionUsed": 1,
                }
            ]
        },
        {"basalBodyTemperatureCelsius": float("nan")},
        {"basalBodyTemperatureCelsius": float("inf")},
        {"basalBodyTemperatureCelsius": True},
        {"basalBodyTemperatureCelsius": "36.5"},
    ],
)
def test_parse_menstrual_day_rejects_malformed_reproductive_fields(
    mutation: dict[str, Any],
) -> None:
    payload: dict[str, Any] = {
        "dayID": "menstrual-bad",
        "dayStartDate": "2026-11-12T12:00:00Z",
        "samples": [],
        **mutation,
    }
    with pytest.raises(VaultbeatCryptoError):
        parse_menstrual_day(payload)


def test_non_bleeding_reproductive_days_never_skew_cycle_starts_or_predictions(
    tmp_path: Path,
) -> None:
    assert _BLEEDING_LEVELS == MENSTRUAL_FLOW_VALUES - {"none"}

    bleeding_only = [
        MenstrualDay("m1", "2026-03-01T12:00:00Z", [MenstrualSample("a", "b", "medium")]),
        MenstrualDay("m2", "2026-03-02T12:00:00Z", [MenstrualSample("a", "b", "light")]),
        MenstrualDay("m3", "2026-03-29T12:00:00Z", [MenstrualSample("a", "b", "heavy")]),
        MenstrualDay("m4", "2026-04-26T12:00:00Z", [MenstrualSample("a", "b", "unspecified")]),
    ]
    non_bleeding_repro = [
        parse_menstrual_day(
            _full_menstrual_payload("2026-03-14", include_flow=False, bbt=36.58)
        ),
        MenstrualDay(
            "m-none-flow",
            "2026-04-12T12:00:00Z",
            [MenstrualSample("a", "b", "none")],
            intermenstrual_bleeding=(CycleIntervalSample("2026-04-12T10:00:00Z", "2026-04-12T11:00:00Z"),),
            sexual_activity=(SexualActivitySample("2026-04-12T22:00:00Z", "2026-04-12T22:30:00Z", True),),
            basal_body_temp_c=36.64,
        ),
        MenstrualDay(
            "m-bbt-only",
            "2026-05-05T12:00:00Z",
            [],
            basal_body_temp_c=36.31,
        ),
    ]

    combined = bleeding_only + non_bleeding_repro
    assert _cycle_starts(combined) == _cycle_starts(bleeding_only)
    assert [d.strftime("%Y-%m-%d") for d in _cycle_starts(combined)] == [
        "2026-03-01",
        "2026-03-29",
        "2026-04-26",
    ]

    base_summary = summarize_menstrual_cycle(bleeding_only)
    full_summary = summarize_menstrual_cycle(combined)
    assert "reproductive_counts" not in base_summary
    assert full_summary["average_cycle_length_days"] == base_summary["average_cycle_length_days"] == 28
    assert full_summary["last_cycle_start_date"] == base_summary["last_cycle_start_date"] == "2026-04-26"
    assert (
        full_summary["predicted_next_period_start_date"]
        == base_summary["predicted_next_period_start_date"]
        == "2026-05-24"
    )
    assert full_summary["reproductive_counts"] == {
        "ovulation_test_days": 1,
        "cervical_mucus_days": 1,
        "intermenstrual_bleeding_days": 2,
        "sexual_activity_days": 2,
        "contraceptive_days": 1,
        "pregnancy_test_days": 1,
        "progesterone_test_days": 1,
        "basal_body_temp_days": 3,
    }

    # Verify limit slicing keeps whole-history prediction intact while scoping reproductive_counts.
    service, cloud, public_key = _bound_service_with_owner_identity(tmp_path)
    raw_blobs = [
        {"dayID": "m1", "dayStartDate": "2026-03-01T12:00:00Z", "samples": [{"startDate": "2026-03-01T08:00:00Z", "endDate": "2026-03-01T18:00:00Z", "flow": "medium"}]},
        _full_menstrual_payload("2026-03-14", include_flow=False, bbt=36.58),
        {"dayID": "m2", "dayStartDate": "2026-03-29T12:00:00Z", "samples": [{"startDate": "2026-03-29T08:00:00Z", "endDate": "2026-03-29T18:00:00Z", "flow": "heavy"}]},
        {"dayID": "m3", "dayStartDate": "2026-04-26T12:00:00Z", "samples": [{"startDate": "2026-04-26T08:00:00Z", "endDate": "2026-04-26T18:00:00Z", "flow": "light"}]},
    ]
    cloud.envelopes = [
        _make_envelope(
            public_key,
            json.dumps(blob).encode(),
            metric_type="menstrual",
            envelope_id=f"env-m-{idx}",
            blob_id=blob["dayID"],
            owner_user_id=cloud.owner_user_id,
        )
        for idx, blob in enumerate(raw_blobs)
    ]
    sliced = asyncio.run(service.menstrual_cycle_summary(limit=2, owner=cloud.owner_user_id))
    assert sliced["day_count"] == 2
    assert sliced["average_cycle_length_days"] == 28
    assert sliced["predicted_next_period_start_date"] == "2026-05-24"
    # The newest 2 days (04-26, 03-29) are flow-only, so reproductive_counts is omitted on the slice.
    assert "reproductive_counts" not in sliced


# ── Part 3: Series Registry, ratio_scale, Self + Partner End-to-End ──────────


def test_all_15_new_series_registered_with_exact_specs_and_ratio_scale() -> None:
    catalog = {entry["series"]: entry for entry in series_catalog()}
    expected_new = [
        *(
            (series_name, "activity_summary", "days", attr, unit, cumulative, ratio_scale)
            for _jk, attr, series_name, unit, cumulative, ratio_scale, _val in _ACTIVITY_14_CONTRACT
        ),
        (
            "basal_body_temp_c",
            "menstrual_cycle_summary",
            "days",
            "basal_body_temp_c",
            "°C",
            False,
            False,
        ),
    ]
    assert len(expected_new) == 15

    for name, method, array, field, unit, cumulative, ratio_scale in expected_new:
        spec = lookup(name)
        assert spec is not None, f"missing series {name}"
        assert spec.method == method
        assert spec.array == array
        assert spec.field == field
        assert spec.unit == unit
        assert spec.cumulative is cumulative
        assert spec.ratio_scale is ratio_scale
        assert name in catalog
        assert catalog[name]["unit"] == unit
        assert catalog[name]["cumulative"] is cumulative

    # Non-ratio scales omit change_pct / mean_change_pct.
    for non_ratio in ("body_temp_c", "basal_body_temp_c", "env_audio_db", "headphone_audio_db"):
        spec = lookup(non_ratio)
        assert spec is not None and spec.ratio_scale is False
        t = trend({"2026-10-01": 36.2, "2026-10-02": 36.4, "2026-10-03": 36.6}, spec)
        assert t["slope_per_day"] == pytest.approx(0.2)
        assert t["change"] == pytest.approx(0.4)
        assert t["change_pct"] is None
        c = compare_periods(
            {"2026-10-04": 36.7, "2026-10-05": 36.8},
            {"2026-10-01": 36.2, "2026-10-02": 36.3},
            spec,
        )
        assert c["mean_change"] == pytest.approx(0.5)
        assert c["mean_change_pct"] is None

    # Ratio scales compute change_pct cleanly.
    for ratio_name in ("flights_climbed", "spo2_pct", "walking_speed_mps"):
        spec = lookup(ratio_name)
        assert spec is not None and spec.ratio_scale is True
        t = trend({"2026-10-01": 10.0, "2026-10-02": 15.0, "2026-10-03": 20.0}, spec)
        assert t["change_pct"] == pytest.approx(100.0)


def test_mcp_tools_surface_all_22_types_for_self_and_partner(
    monkeypatch: Any, tmp_path: Path
) -> None:
    service, cloud, public_key = _bound_service_with_owner_identity(tmp_path)
    owner_id = cloud.owner_user_id
    partner_id = "bbbb2222-0000-4000-8000-000000000002"

    envelopes: list[dict[str, Any]] = []
    for idx in range(4):
        day_iso = (date(2026, 10, 1) + timedelta(days=idx)).isoformat()
        envelopes.append(
            _make_envelope(
                public_key,
                json.dumps(_full_activity_payload(day_iso, offset=float(idx))).encode(),
                metric_type="activity",
                envelope_id=f"env-act-o-{idx}",
                blob_id=f"activity-o-{idx}",
                owner_user_id=owner_id,
            )
        )
        envelopes.append(
            _make_envelope(
                public_key,
                json.dumps(_full_activity_payload(day_iso, offset=float(idx + 5))).encode(),
                metric_type="activity",
                envelope_id=f"env-act-p-{idx}",
                blob_id=f"activity-p-{idx}",
                owner_user_id=partner_id,
            )
        )
        envelopes.append(
            _make_envelope(
                public_key,
                json.dumps(
                    _full_menstrual_payload(
                        day_iso, include_flow=(idx == 0), bbt=round(36.2 + idx * 0.1, 2)
                    )
                ).encode(),
                metric_type="menstrual",
                envelope_id=f"env-men-o-{idx}",
                blob_id=f"menstrual-o-{idx}",
                owner_user_id=owner_id,
            )
        )
        envelopes.append(
            _make_envelope(
                public_key,
                json.dumps(
                    _full_menstrual_payload(
                        day_iso, include_flow=(idx == 0), bbt=round(36.6 + idx * 0.05, 2)
                    )
                ).encode(),
                metric_type="menstrual",
                envelope_id=f"env-men-p-{idx}",
                blob_id=f"menstrual-p-{idx}",
                owner_user_id=partner_id,
            )
        )
    cloud.envelopes = envelopes

    # Inject our bound service into run_mcp_server.
    tools = _capture_tools(monkeypatch)
    monkeypatch.setattr(
        "vaultbeat_mcp_local.mcp_server.VaultbeatLocalService",
        lambda *_args, **_kwargs: service,
    )
    run_mcp_server(service.store, transport="stdio")

    all_15_names = [row[2] for row in _ACTIVITY_14_CONTRACT] + ["basal_body_temp_c"]
    for is_partner, expected_bbt_latest, expected_flights_latest in (
        (False, 36.5, 17),
        (True, 36.75, 22),
    ):
        listed = {
            row["series"]: row
            for row in asyncio.run(tools["list_metric_series"](partner=is_partner))["series"]
        }
        for name in all_15_names:
            assert listed[name]["available"] is True, (name, is_partner)
            assert listed[name]["rows"] == 4, (name, is_partner)
        assert listed["basal_body_temp_c"]["latest"] == pytest.approx(expected_bbt_latest)
        assert listed["flights_climbed"]["latest"] == pytest.approx(expected_flights_latest)

        metric_res = asyncio.run(
            tools["get_metric"](series=all_15_names, days=10, partner=is_partner)
        )
        by_name = {m["series"]: m for m in metric_res["metrics"]}
        for name in all_15_names:
            assert len(by_name[name]["points"]["rows"]) == 4, (name, is_partner)

        for non_ratio in ("body_temp_c", "basal_body_temp_c", "env_audio_db", "headphone_audio_db"):
            trend_res = asyncio.run(
                tools["get_metric_trend"](series=non_ratio, days=10, partner=is_partner)
            )
            assert trend_res["change_pct"] is None, (non_ratio, is_partner)
            assert trend_res["slope_per_day"] is not None
            assert math.isfinite(trend_res["slope_per_day"])

        cycle_res = asyncio.run(tools["get_menstrual_cycle"](limit=10, partner=is_partner))
        assert cycle_res["day_count"] == 4
        assert cycle_res["reproductive_counts"]["ovulation_test_days"] == 4
        assert cycle_res["reproductive_counts"]["sexual_activity_days"] == 4
        assert cycle_res["reproductive_counts"]["basal_body_temp_days"] == 4
        expected_owner = partner_id if is_partner else owner_id
        assert all(d["owner_user_id"] == expected_owner for d in cycle_res["days"])

    # Cumulative vs state aggregation rules on the new series.
    sum_res = asyncio.run(
        tools["get_metric"](
            series=["flights_climbed", "time_in_daylight_minutes", "body_temp_c", "basal_body_temp_c"],
            days=10,
            aggregation="sum",
        )
    )
    sum_by_name = {m["series"]: m for m in sum_res["metrics"]}
    assert sum_by_name["flights_climbed"]["aggregate"]["value"] == 62
    assert sum_by_name["time_in_daylight_minutes"]["aggregate"]["value"] == pytest.approx(251.2)
    assert sum_by_name["body_temp_c"]["aggregate"]["value"] is None
    assert "reason" in sum_by_name["body_temp_c"]["aggregate"]
    assert sum_by_name["basal_body_temp_c"]["aggregate"]["value"] is None
    assert "reason" in sum_by_name["basal_body_temp_c"]["aggregate"]


# ── Part 4: Demo Mode Sanity ─────────────────────────────────────────────────


def test_demo_mode_populates_all_22_new_types_and_stays_compact(
    monkeypatch: Any, tmp_path: Path
) -> None:
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    reset_cache()
    service = VaultbeatLocalService(ConfigStore(tmp_path / "config.json"), demo=True)

    # Owner: all 15 new series available in list_metric_series.
    owner_catalog = {
        row["series"]: row
        for row in asyncio.run(service.series_overview(owner=DEMO_OWNER_ID))
    }
    assert len(owner_catalog) == len(SERIES)
    for _jk, _attr, series_name, *_rest in _ACTIVITY_14_CONTRACT:
        assert owner_catalog[series_name]["available"] is True, series_name
        assert owner_catalog[series_name]["rows"] > 0, series_name
    assert owner_catalog["basal_body_temp_c"]["available"] is True
    assert owner_catalog["basal_body_temp_c"]["rows"] >= 30

    # Partner: all 14 new activity series available.
    partner_catalog = {
        row["series"]: row
        for row in asyncio.run(service.series_overview(owner=f"!{DEMO_OWNER_ID}"))
    }
    for _jk, _attr, series_name, *_rest in _ACTIVITY_14_CONTRACT:
        assert partner_catalog[series_name]["available"] is True, series_name
        assert partner_catalog[series_name]["rows"] > 0, series_name

    # Menstrual demo: all 8 reproductive types present, ovulation calibration preserved, compact wire size.
    cycle = asyncio.run(service.menstrual_cycle_summary(owner=DEMO_OWNER_ID))
    assert cycle["prediction_calibrated_by_ovulation"] is True
    assert cycle["average_cycle_length_days"] == 29
    counts = cycle["reproductive_counts"]
    for key in (
        "ovulation_test_days",
        "cervical_mucus_days",
        "intermenstrual_bleeding_days",
        "sexual_activity_days",
        "contraceptive_days",
        "pregnancy_test_days",
        "progesterone_test_days",
        "basal_body_temp_days",
    ):
        assert counts.get(key, 0) >= 1, key
    assert len(json.dumps(cycle).encode("utf-8")) < MAX_RESULT_BYTES
