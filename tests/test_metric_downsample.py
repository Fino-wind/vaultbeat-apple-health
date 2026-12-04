"""`get_metric` must answer an over-wide request, not refuse it (GitHub #135).

A real user's Codex session called `get_metric` with no arguments, the whole
history exceeded the 60 KB client cap, and the server answered
`{"ok": false, "error_code": "result_too_large"}` — an answer that stops the
agent mid-sentence and tells the user nothing about their data.

Three layers are pinned here, in the order they apply:

1. an unbounded `days` is clamped to the safe window and the reply says what
   window it actually used;
2. an oversized result is re-read at coarser granularity through the same
   service arithmetic (week, then month), carrying `downsampled: true`,
   the original row counts, and exact count/avg/min/max of the rows that were
   replaced;
3. if even month buckets overflow, a statistics-only answer is returned rather
   than `result_too_large`.

The long-span test drives the REAL service: one monkeypatched read method
returns 5,000 daily rows, and the week/month buckets are computed by
`metric_values` itself — not by a second implementation in the wrapper.
"""

from __future__ import annotations

import asyncio
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from test_mcp_server import _capture_tools

from vaultbeat_mcp_local.mcp_server import (
    MAX_RESULT_BYTES,
    METRIC_SAFE_WINDOW_DAYS,
    _json_size,
    run_mcp_server,
)
from vaultbeat_mcp_local.service import VaultbeatLocalService
from vaultbeat_mcp_local.store import ConfigStore


def _tools(monkeypatch: Any, tmp_path: Path) -> dict[str, Any]:
    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")
    return tools


def test_an_unbounded_days_is_clamped_and_reported(monkeypatch: Any, tmp_path: Path) -> None:
    tools = _tools(monkeypatch, tmp_path)
    calls: list[dict[str, Any]] = []

    async def metric_values(self: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        return {"metrics": [], "requested_days": kwargs["days"]}

    monkeypatch.setattr(VaultbeatLocalService, "metric_values", metric_values)
    get_metric = tools["get_metric"]

    # `series=None` (every series at once) with days > 90 is clamped.
    wide = asyncio.run(get_metric(days=5000))
    assert calls[-1]["days"] == METRIC_SAFE_WINDOW_DAYS
    assert wide["requested_days"] == 5000
    assert wide["applied_days"] == METRIC_SAFE_WINDOW_DAYS
    assert wide["window_clamped"]["requested_days"] == 5000
    assert wide["window_clamped"]["applied_days"] == METRIC_SAFE_WINDOW_DAYS
    assert "safe 90-day window" in wide["window_clamped"]["reason"]

    # At or below the ceiling nothing changes.
    asyncio.run(get_metric(days=METRIC_SAFE_WINDOW_DAYS))
    assert calls[-1]["days"] == METRIC_SAFE_WINDOW_DAYS
    asyncio.run(get_metric(days=METRIC_SAFE_WINDOW_DAYS + 1))
    assert calls[-1]["days"] == METRIC_SAFE_WINDOW_DAYS

    # Named series with explicit `days > 90` are NOT clamped — single/few-series
    # annual queries fit comfortably (or downsample gracefully if huge).
    named_one = asyncio.run(get_metric(series="weight_kg", days=365))
    assert calls[-1]["days"] == 365
    assert named_one["requested_days"] == 365
    assert named_one["applied_days"] == 365
    assert "window_clamped" not in named_one

    named_list = asyncio.run(get_metric(series=["steps", "weight_kg"], days=180))
    assert calls[-1]["days"] == 180
    assert named_list["applied_days"] == 180
    assert "window_clamped" not in named_list

    # `until` with no `since` used to read the whole history up to that day.
    # It is now the safe window ENDING at `until`, and says so.
    asyncio.run(get_metric(until="2026-07-31"))
    expected_since = (
        date.fromisoformat("2026-07-31") - timedelta(days=METRIC_SAFE_WINDOW_DAYS - 1)
    ).isoformat()
    assert calls[-1]["since"] == expected_since
    bound = asyncio.run(get_metric(until="2026-07-31"))
    assert bound["window_clamped"]["applied_since"] == expected_since
    assert bound["window_clamped"]["requested_since"] is None

    # An explicit `since` is the caller's bound: never clamped, never narrowed.
    explicit = asyncio.run(get_metric(since="2020-01-01", until="2026-07-31", days=5000))
    assert calls[-1]["since"] == "2020-01-01"
    assert calls[-1]["until"] == "2026-07-31"
    assert "window_clamped" not in explicit


def test_a_malformed_until_is_left_to_the_structured_refusal(monkeypatch: Any, tmp_path: Path) -> None:
    tools = _tools(monkeypatch, tmp_path)
    result = asyncio.run(tools["get_metric"](until="2026-13-01"))
    assert result["error"] == "invalid_until"
    assert "window_clamped" not in result


def test_a_long_span_downsamples_with_exact_statistics(monkeypatch: Any, tmp_path: Path) -> None:
    tools = _tools(monkeypatch, tmp_path)

    count = 5000
    start = date(2012, 1, 1)
    values = [(index * 37) % 1000 + 1 for index in range(count)]
    days = [(start + timedelta(days=index)).isoformat() for index in range(count)]

    async def activity_summary(self: Any, **kwargs: Any) -> dict[str, Any]:
        return {
            "days": [
                {"day": day, "step_count": value}
                for day, value in zip(days, values, strict=True)
            ]
        }

    monkeypatch.setattr(VaultbeatLocalService, "activity_summary", activity_summary)

    result = asyncio.run(
        tools["get_metric"](
            series="steps",
            since=days[0],
            until=days[-1],
            aggregation="avg",
            granularity="day",
        )
    )

    # Not the refusal the user received.
    assert "error" not in result
    assert result["downsampled"] is True
    assert result["granularity"] in ("week", "month")
    metadata = result["downsample"]
    assert metadata["mode"] == "coarser_granularity"
    assert metadata["from_granularity"] == "day"
    assert metadata["to_granularity"] == result["granularity"]
    assert metadata["original_rows"]["steps"] == count
    assert metadata["original_bytes"] > MAX_RESULT_BYTES
    assert metadata["returned_bytes"] <= MAX_RESULT_BYTES
    assert _json_size(result) <= MAX_RESULT_BYTES

    expected = {
        "count": count,
        "avg": round(sum(values) / count, 3),
        "min": float(min(values)),
        "max": float(max(values)),
    }
    assert metadata["series_stats"]["steps"] == expected

    # The buckets really are the coarse series, not the original day rows.
    table = result["metrics"][0]["buckets"]
    assert isinstance(table, dict)
    assert len(table["rows"]) < count
    assert result["metrics"][0]["bucket_fn"] == "avg"


def _dense_steps(
    monkeypatch: Any, tmp_path: Path, count: int = 5000
) -> tuple[dict[str, Any], list[str], list[int]]:
    tools = _tools(monkeypatch, tmp_path)
    start = date(2012, 1, 1)
    values = [index % 100 + 1 for index in range(count)]
    days = [(start + timedelta(days=index)).isoformat() for index in range(count)]

    async def activity_summary(self: Any, **kwargs: Any) -> dict[str, Any]:
        return {
            "days": [
                {"day": day, "step_count": value}
                for day, value in zip(days, values, strict=True)
            ]
        }

    monkeypatch.setattr(VaultbeatLocalService, "activity_summary", activity_summary)
    return tools, days, values


def test_a_sum_aggregation_is_preserved_when_downsampling(monkeypatch: Any, tmp_path: Path) -> None:
    tools, days, values = _dense_steps(monkeypatch, tmp_path)
    result = asyncio.run(
        tools["get_metric"](
            series="steps",
            since=days[0],
            until=days[-1],
            aggregation="sum",
            granularity="day",
        )
    )
    assert result["downsampled"] is True
    assert result["downsample"]["aggregation"] == "sum"
    assert result["metrics"][0]["bucket_fn"] == "sum"
    assert result["downsample"]["series_stats"]["steps"] == {
        "count": 5000,
        "avg": round(sum(values) / 5000, 3),
        "min": float(min(values)),
        "max": float(max(values)),
    }


def test_a_week_request_that_is_too_large_falls_back_to_months(
    monkeypatch: Any, tmp_path: Path
) -> None:
    tools, days, _values = _dense_steps(monkeypatch, tmp_path, count=20000)
    result = asyncio.run(
        tools["get_metric"](
            series="steps",
            since=days[0],
            until=days[-1],
            aggregation="avg",
            granularity="week",
        )
    )
    assert result["downsampled"] is True
    assert result["downsample"]["from_granularity"] == "week"
    assert result["downsample"]["to_granularity"] == "month"
    assert result["granularity"] == "month"
    assert result["downsample"]["original_rows"]["steps"] == 2858  # weekly buckets


def test_a_month_request_too_large_goes_straight_to_summary_only(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """Downsampling means FEWER rows. A month answer must never be re-read by
    week (more buckets than the request that already overflowed)."""

    tools = _tools(monkeypatch, tmp_path)
    rows = [{"date": f"2026-01-{(index % 28) + 1:02d}", "value": index} for index in range(5000)]

    async def metric_values(self: Any, **kwargs: Any) -> dict[str, Any]:
        return {
            "metrics": [{"series": "steps", "unit": "steps", "buckets": rows}],
            "requested_days": kwargs["days"],
            "aggregation": kwargs["aggregation"],
            "granularity": kwargs["granularity"],
        }

    monkeypatch.setattr(VaultbeatLocalService, "metric_values", metric_values)

    result = asyncio.run(tools["get_metric"](series="steps", granularity="month"))
    assert result["downsampled"] is True
    assert result["downsample"]["mode"] == "summary_only"
    assert result["downsample"]["attempts"] == []
    assert result["granularity"] == "summary_only"


def test_an_oversized_default_read_answers_instead_of_result_too_large(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """No arguments at all: the exact call from the report, over 1,000+ rows.

    The service boundary is mocked because this test is about the wrapper's
    three-layer degradation, not about one read method's parsing.
    """
    tools = _tools(monkeypatch, tmp_path)
    values = [(index * 11) % 500 + 1 for index in range(5000)]
    rows = [
        {"date": (date(2026, 1, 1) + timedelta(days=index)).isoformat(), "value": value}
        for index, value in enumerate(values)
    ]

    async def metric_values(self: Any, **kwargs: Any) -> dict[str, Any]:
        # Every granularity is deliberately oversized, so this also exercises
        # the summary-only fallback.
        return {
            "metrics": [
                {
                    "series": "steps",
                    "unit": "steps",
                    "cumulative": True,
                    "points": rows,
                    "coverage": {"days_covered": len(rows)},
                }
            ],
            "requested_days": kwargs["days"],
            "aggregation": kwargs["aggregation"],
            "granularity": kwargs["granularity"],
        }

    monkeypatch.setattr(VaultbeatLocalService, "metric_values", metric_values)

    result = asyncio.run(tools["get_metric"]())
    assert "error" not in result
    assert result["downsampled"] is True
    assert result["downsample"]["mode"] == "summary_only"
    assert result["granularity"] == "summary_only"
    assert result["metrics"][0]["series"] == "steps"
    assert "points" not in result["metrics"][0]
    assert result["downsample"]["series_stats"]["steps"] == {
        "count": len(values),
        "avg": round(sum(values) / len(values), 3),
        "min": float(min(values)),
        "max": float(max(values)),
    }
    assert _json_size(result) <= MAX_RESULT_BYTES

    # The metadata must keep the payload honest about which window it covers.
    assert result["requested_days"] == 30
    assert result["applied_days"] == 30


def test_downsample_metadata_never_pushes_answer_past_the_60kb_cap(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """When a candidate is 58 KB BEFORE attaching `downsample` (~3 KB), measuring
    first let `_bounded` reject the finished payload with `result_too_large`."""
    tools = _tools(monkeypatch, tmp_path)

    async def metric_values(self: Any, **kwargs: Any) -> dict[str, Any]:
        if kwargs["granularity"] == "day":
            return {
                "metrics": [
                    {
                        "series": f"s_{i}",
                        "unit": "u",
                        "points": [{"date": "2026-01-01", "value": j} for j in range(120)],
                    }
                    for i in range(40)
                ],
                "requested_days": kwargs["days"],
                "aggregation": kwargs["aggregation"],
                "granularity": "day",
            }
        # ~58.5 KB before `downsample`, >60 KB once `series_stats` is attached.
        pad = "x" * 1350
        return {
            "metrics": [
                {
                    "series": f"s_{i}",
                    "unit": pad,
                    "buckets": [{"period": "2026-W01", "value": 1.0}],
                    "coverage": {"days_covered": 120},
                }
                for i in range(40)
            ],
            "requested_days": kwargs["days"],
            "aggregation": kwargs["aggregation"],
            "granularity": kwargs["granularity"],
        }

    monkeypatch.setattr(VaultbeatLocalService, "metric_values", metric_values)
    result = asyncio.run(tools["get_metric"]())
    assert "error" not in result
    assert result["downsampled"] is True
    assert result["downsample"]["mode"] == "summary_only"
    assert _json_size(result) <= MAX_RESULT_BYTES


def test_weekday_overflow_goes_straight_to_summary_only_and_retries_reuse_cache(
    monkeypatch: Any, tmp_path: Path
) -> None:
    tools = _tools(monkeypatch, tmp_path)
    seen: list[tuple[str, bool]] = []

    async def metric_values(self: Any, **kwargs: Any) -> dict[str, Any]:
        seen.append((kwargs["granularity"], kwargs["fresh"]))
        return {
            "metrics": [
                {
                    "series": "steps",
                    "unit": "steps",
                    "buckets": [{"period": f"p{i}", "value": i} for i in range(6000)],
                    "coverage": {"days_covered": 6000, "more_available": False},
                },
                {"series": "bogus", "error": "unknown_series"},
            ],
            "range": {"since": "2010-01-01", "until": "2026-06-01"},
            "requested_days": kwargs["days"],
            "aggregation": kwargs["aggregation"],
            "granularity": kwargs["granularity"],
        }

    monkeypatch.setattr(VaultbeatLocalService, "metric_values", metric_values)

    weekday_res = asyncio.run(tools["get_metric"](series="steps", granularity="weekday", fresh=True))
    assert seen == [("weekday", True)]
    assert weekday_res["downsample"]["mode"] == "summary_only"
    # Coverage, range and per-series errors survive summary_only (Invariant 62).
    assert weekday_res["range"] == {"since": "2010-01-01", "until": "2026-06-01"}
    assert weekday_res["metrics"][0]["coverage"] == {"days_covered": 6000, "more_available": False}
    assert weekday_res["metrics"][1]["error"] == "unknown_series"

    seen.clear()
    asyncio.run(tools["get_metric"](series="steps", granularity="day", fresh=True))
    # Only the initial read hits the cloud with fresh=True; coarser retries reuse cache.
    assert seen == [("day", True), ("week", False), ("month", False)]


def test_series_stats_excludes_partial_today_row(monkeypatch: Any, tmp_path: Path) -> None:
    """Vaultbeat's honesty rule: a cumulative series' partial today row never enters
    any aggregate — including `downsample.series_stats`."""
    from datetime import UTC, datetime

    tools = _tools(monkeypatch, tmp_path)
    today = datetime.now(UTC).astimezone().date()
    days_list = [(today - timedelta(days=i)).isoformat() for i in range(4000)]

    async def activity_summary(self: Any, **kwargs: Any) -> dict[str, Any]:
        return {
            "days": [
                {"day": d, "step_count": (10 if d == today.isoformat() else 10000)}
                for d in days_list
            ]
        }

    monkeypatch.setattr(VaultbeatLocalService, "activity_summary", activity_summary)
    result = asyncio.run(
        tools["get_metric"](series="steps", since=days_list[-1], until=days_list[0])
    )
    assert result["downsampled"] is True
    assert result["downsample"]["series_stats"]["steps"] == {
        "count": 3999,
        "avg": 10000.0,
        "min": 10000.0,
        "max": 10000.0,
    }


def test_named_series_huge_days_is_not_clamped_and_downsamples_instead(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """Explicit `series="steps", days=5000` is NOT chopped to 90 days; it reads
    the full span and downsamples cleanly under 60 KB."""
    tools, _days, _values = _dense_steps(monkeypatch, tmp_path, count=5000)
    result = asyncio.run(tools["get_metric"](series="steps", days=5000))
    assert "error" not in result
    assert "window_clamped" not in result
    assert result["requested_days"] == 5000
    assert result["applied_days"] == 5000
    assert result["downsampled"] is True
    assert result["downsample"]["original_rows"]["steps"] == 5000
    assert _json_size(result) <= MAX_RESULT_BYTES
