"""Boundary matrix for the food tools added on 2026-12-03 (GitHub #157).

The new surface is batch writes, compact reads/writes and single-item edits, so
the boundaries that matter are the ones each of those can turn into silent data
loss or a wrong window:

· batch: empty list, wrong types, a note that is not a string, a 30-day run,
  repeating the same replace twice (no duplicate day, same entry id);
· compact: an empty account, an item with no nutrition at all (None totals, not
  zeros), and the cut-by-limit fields surviving compact mode;
· edits: booleans and out-of-range indexes, malformed nutrition, unknown
  `clear_fields`, and a local-midnight write under a negative UTC offset;
· metric downsample: `until`-only injection combined with the ordinary window.

Every refusal asserts that the cloud was NOT written — "refused" and "refused
after half a write" look identical in a result that only carries an exception.
"""

from __future__ import annotations

import asyncio
import time
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest
from test_mcp_server import _capture_tools
from test_service import _bound_service_with_owner_identity

from vaultbeat_mcp_local.mcp_server import MAX_RESULT_BYTES, _json_size, run_mcp_server
from vaultbeat_mcp_local.service import (
    VaultbeatArgumentRefusedError,
    VaultbeatLocalService,
)
from vaultbeat_mcp_local.store import ConfigStore


def test_batch_rejects_empty_and_mistyped_inputs_before_writing(tmp_path: Path) -> None:
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    writes_before = len(cloud.write_calls)

    with pytest.raises(VaultbeatArgumentRefusedError, match="non-empty"):
        asyncio.run(service.log_food_batch(entries=[]))

    result = asyncio.run(
        service.log_food_batch(
            entries=[
                "not-an-object",
                {"date": 20261124, "meals": [{"items": [{"food": "apple"}]}]},
                {"date": "2026-11-24", "meals": [{"items": [{"food": "apple"}]}], "note": 42},
                {"date": "2026-11-24"},
            ]
        )
    )
    assert result["error"] == "invalid_batch_entry"
    assert result["written_days"] == 0
    assert [failure["index"] for failure in result["failures"]] == [0, 1, 2, 3]
    assert all(failure["ok"] is False for failure in result["failures"])
    assert len(cloud.write_calls) == writes_before


def test_a_thirty_day_batch_is_one_call_and_no_day_is_lost(tmp_path: Path) -> None:
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    days = [(date(2026, 11, 1) + timedelta(days=index)).isoformat() for index in range(30)]

    result = asyncio.run(
        service.log_food_batch(
            entries=[
                {
                    "date": day,
                    "meals": [{"name": "lunch", "items": [{"food": f"day-{day}", "kcal": 100}]}],
                }
                for day in days
            ],
            mode="append",
            compact=True,
        )
    )
    assert result["ok"] is True
    assert (result["requested_days"], result["written_days"], result["failed_days"]) == (30, 30, 0)
    assert len(cloud.write_calls) == 30
    assert [day["date"] for day in result["results"]] == days
    assert all(day["day"]["totals"]["kcal"] == 100 for day in result["results"])
    assert _json_size(result) < MAX_RESULT_BYTES

    summary = asyncio.run(service.food_summary(since=days[0], until=days[-1], compact=True))
    assert len(summary["days"]) == 30
    assert {day["date"] for day in summary["days"]} == set(days)
    assert _json_size(summary) < 60_000


def test_repeating_a_replace_batch_reuses_the_day_and_does_not_duplicate_it(tmp_path: Path) -> None:
    service, _cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    entry = {
        "date": "2026-11-30",
        "meals": [{"name": "lunch", "items": [{"food": "rice", "kcal": 230}]}],
    }

    first = asyncio.run(service.log_food_batch(entries=[entry], mode="replace", compact=True))
    second = asyncio.run(service.log_food_batch(entries=[entry], mode="replace", compact=True))
    assert first["results"][0]["entry_id"] == second["results"][0]["entry_id"]
    assert second["results"][0]["updated_existing_day"] is True
    assert second["results"][0]["replaced_meals"] == ["lunch"]

    summary = asyncio.run(service.food_summary(fresh=True))
    assert summary["day_count"] == 1
    assert summary["days"][0]["meals"][0]["items"] == [{"food": "rice", "kcal": 230}]


def test_compact_with_no_nutrition_uses_null_not_zero(tmp_path: Path) -> None:
    service, _cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    asyncio.run(
        service.log_food_entry(
            date="2026-11-30",
            meals=[{"name": "lunch", "items": [{"food": "apple"}, {"food": "banana", "proteinGrams": 1}]}],
        )
    )
    compact = asyncio.run(
        service.food_summary(since="2026-11-30", until="2026-11-30", compact=True)
    )
    totals = compact["days"][0]["totals"]
    assert totals["kcal"] is None
    assert totals["fatGrams"] is None
    assert totals["carbGrams"] is None
    assert totals["proteinGrams"] == 1
    assert totals["items_with_nutrition"] == 1
    assert totals["items_without_nutrition"] == 1


def test_compact_an_empty_account_still_reports_coverage(tmp_path: Path) -> None:
    service, _cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    empty = asyncio.run(service.food_summary(limit=14, compact=True))
    assert empty["days"] == []
    assert empty["compact"] is True
    assert empty["coverage"]["days_covered"] == 0
    assert empty["coverage"]["window_satisfied"] is False


def test_compact_and_window_limit_together_keep_both_signals(tmp_path: Path) -> None:
    service, _cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    days = [(date(2026, 11, 1) + timedelta(days=index)).isoformat() for index in range(10)]
    asyncio.run(
        service.log_food_batch(
            entries=[
                {"date": day, "meals": [{"items": [{"food": f"day-{day}", "kcal": 10}]}]}
                for day in days
            ]
        )
    )

    cut = asyncio.run(
        service.food_summary(
            since=days[0], until=days[-1], limit=3, compact=True
        )
    )
    assert len(cut["days"]) == 3
    assert cut["coverage"]["cut_within_range"] is True
    assert cut["coverage"]["rows_in_window"] == 10
    assert cut["coverage"]["rows_returned"] == 3
    assert cut["coverage"]["rows_cut_within_range"] == 7
    assert all(day["totals"]["kcal"] == 10 for day in cut["days"])
    assert all("note" not in day for day in cut["days"])


def test_edit_selectors_refuse_booleans_and_out_of_range_indexes(tmp_path: Path) -> None:
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    asyncio.run(
        service.log_food_entry(
            date="2026-11-30",
            meals=[{"name": "lunch", "items": [{"food": "apple"}]}],
        )
    )
    writes_before = len(cloud.write_calls)

    with pytest.raises(VaultbeatArgumentRefusedError, match="name or a 0-based index"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal=True, item=0, kcal=1))
    with pytest.raises(VaultbeatArgumentRefusedError, match="out of range"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal=0, item=1, kcal=1))
    with pytest.raises(VaultbeatArgumentRefusedError, match="out of range"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal=1, item=0, kcal=1))
    with pytest.raises(VaultbeatArgumentRefusedError, match="must be a number"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal=0, item=0, kcal=True))
    with pytest.raises(VaultbeatArgumentRefusedError, match="must be a number"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal=0, item=0, kcal="1"))
    with pytest.raises(VaultbeatArgumentRefusedError, match="cannot be negative"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal=0, item=0, kcal=-1))
    with pytest.raises(VaultbeatArgumentRefusedError, match="must be a string"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal=0, item=0, note=5))
    with pytest.raises(VaultbeatArgumentRefusedError, match="allowed"):
        asyncio.run(
            service.update_food_item(date="2026-11-30", meal=0, item=0, clear_fields=["food"])
        )
    assert len(cloud.write_calls) == writes_before


def test_batch_and_compact_write_the_local_day_under_a_negative_offset(
    tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.setenv("TZ", "America/New_York")
    time.tzset()
    try:
        service, _cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
        result = asyncio.run(
            service.log_food_batch(
                entries=[
                    {"date": "2026-07-05", "meals": [{"items": [{"food": "apple"}]}]},
                    {"date": "2026-07-06", "meals": [{"items": [{"food": "banana"}]}]},
                ],
                compact=True,
            )
        )
        assert [day["day"]["date"] for day in result["results"]] == ["2026-07-05", "2026-07-06"]
        summary = asyncio.run(
            service.food_summary(since="2026-07-05", until="2026-07-06", compact=True)
        )
        assert [day["date"] for day in summary["days"]] == ["2026-07-06", "2026-07-05"]
        assert summary["coverage"]["days_covered"] == 2
    finally:
        monkeypatch.undo()
        time.tzset()


def test_until_only_metric_reads_the_safe_window_and_stays_small(
    monkeypatch: Any, tmp_path: Path
) -> None:
    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")

    start = date(2010, 1, 1)
    days = [(start + timedelta(days=index)).isoformat() for index in range(5000)]

    async def activity_summary(self: Any, **kwargs: Any) -> dict[str, Any]:
        return {"days": [{"day": day, "step_count": index} for index, day in enumerate(days)]}

    monkeypatch.setattr(VaultbeatLocalService, "activity_summary", activity_summary)

    result = asyncio.run(tools["get_metric"](series="steps", until=days[-1]))
    assert result["window_clamped"]["requested_since"] is None
    assert result["window_clamped"]["applied_since"] == (
        date.fromisoformat(days[-1]) - timedelta(days=90 - 1)
    ).isoformat()
    table = result["metrics"][0]["points"]
    assert len(table["rows"]) == 90
    assert "downsampled" not in result
    assert _json_size(result) < MAX_RESULT_BYTES


def test_batch_syncs_twice_refuses_append_notes_and_duplicates_and_auto_compacts(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """Batch write regressions:
    1. A 9-day batch runs ONLY 2 cloud syncs (upfront + trailing confirm), not 2N.
    2. `mode="append"` refuses `note` so it cannot overwrite/erase day notes.
    3. Duplicate dates in one batch are refused before any write.
    4. Even with explicit `compact=False`, a >60 KB post-write reply auto-compacts
       instead of returning `result_too_large` after already mutating the cloud.
    """
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    asyncio.run(
        service.log_food_entry(
            date="2026-11-24",
            meals=[{"name": "lunch", "items": [{"food": "egg"}]}],
            note="important note",
        )
    )
    writes_before = len(cloud.write_calls)

    bad_append_note = asyncio.run(
        service.log_food_batch(
            entries=[
                {
                    "date": "2026-11-24",
                    "meals": [{"name": "dinner", "items": [{"food": "milk"}]}],
                    "note": "",
                }
            ],
            mode="append",
        )
    )
    assert bad_append_note["error"] == "invalid_batch_entry"
    assert bad_append_note["written_days"] == 0
    assert "cannot modify or clear the day `note`" in bad_append_note["failures"][0]["error"]

    dup_dates = asyncio.run(
        service.log_food_batch(
            entries=[
                {"date": "2026-11-25", "meals": [{"items": [{"food": "apple"}]}]},
                {"date": "2026-11-25", "meals": [{"items": [{"food": "banana"}]}]},
            ],
            mode="replace",
        )
    )
    assert dup_dates["error"] == "invalid_batch_entry"
    assert dup_dates["written_days"] == 0
    assert "duplicate date 2026-11-25" in dup_dates["failures"][0]["error"]
    assert len(cloud.write_calls) == writes_before
    assert asyncio.run(service.food_summary(fresh=True))["days"][0]["note"] == "important note"

    sync_calls = 0
    original_sync = cloud.sync

    async def counted_sync(*args: Any, **kwargs: Any) -> Any:
        nonlocal sync_calls
        sync_calls += 1
        return await original_sync(*args, **kwargs)

    cloud.sync = counted_sync  # type: ignore[method-assign]
    entries9 = [
        {
            "date": (date(2026, 11, 10) + timedelta(days=i)).isoformat(),
            "meals": [
                {
                    "name": meal_name,
                    "items": [
                        {
                            "food": f"dish-{k}",
                            "portion": "1 serving 300g",
                            "note": "detailed note " * 40,
                            "kcal": 300,
                        }
                        for k in range(4)
                    ],
                }
                for meal_name in ("breakfast", "lunch", "dinner")
            ],
        }
        for i in range(9)
    ]
    batch_default = asyncio.run(service.log_food_batch(entries=entries9, mode="append"))
    assert batch_default["ok"] is True
    assert batch_default["compact"] is True
    assert batch_default["written_days"] == 9
    # 1 upfront sync + 1 trailing confirm sync (NOT 18).
    assert sync_calls == 2
    assert _json_size(batch_default) < MAX_RESULT_BYTES
    # Receipt date matches local day, not UTC instant.
    assert batch_default["results"][0]["receipt"]["date"] == "2026-11-10"

    # Explicit compact=False through the MCP tool auto-compacts instead of result_too_large.
    tools = _capture_tools(monkeypatch)
    run_mcp_server(service.store, transport="stdio")
    real_batch = service.log_food_batch

    async def bound_batch(_self: Any, **kwargs: Any) -> dict[str, Any]:
        return await real_batch(**kwargs)

    monkeypatch.setattr(VaultbeatLocalService, "log_food_batch", bound_batch)
    fat_reply = asyncio.run(
        tools["log_food_batch"](entries=entries9, mode="replace", compact=False)
    )
    assert "error" not in fat_reply
    assert fat_reply["ok"] is True
    assert fat_reply["auto_compacted"] is True
    assert _json_size(fat_reply) <= MAX_RESULT_BYTES


def test_update_food_item_refuses_nan_conflicts_and_skips_noop_writes(tmp_path: Path) -> None:
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    asyncio.run(
        service.log_food_entry(
            date="2026-11-30",
            meals=[{"name": "lunch", "items": [{"food": "apple", "kcal": 80}]}],
        )
    )
    writes_before = len(cloud.write_calls)

    with pytest.raises(VaultbeatArgumentRefusedError, match="at least one field"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal="lunch", item="apple"))
    with pytest.raises(VaultbeatArgumentRefusedError, match="finite"):
        asyncio.run(
            service.update_food_item(date="2026-11-30", meal="lunch", item="apple", kcal=float("nan"))
        )
    with pytest.raises(VaultbeatArgumentRefusedError, match="finite"):
        asyncio.run(
            service.update_food_item(date="2026-11-30", meal="lunch", item="apple", kcal=float("inf"))
        )
    with pytest.raises(VaultbeatArgumentRefusedError, match="both set and clear"):
        asyncio.run(
            service.update_food_item(
                date="2026-11-30", meal="lunch", item="apple", kcal=100, clear_fields=["kcal"]
            )
        )
    assert len(cloud.write_calls) == writes_before

    # Idempotent update (same value) skips cloud write cleanly.
    noop = asyncio.run(
        service.update_food_item(date="2026-11-30", meal="lunch", item="apple", kcal=80)
    )
    assert noop["skipped_write"] is True
    assert noop["item"]["changed_fields"] == []
    assert len(cloud.write_calls) == writes_before
