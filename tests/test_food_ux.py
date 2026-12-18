"""Food-log UX at the three pain points recorded on 2026-12-02 (GitHub #157).

1. Catching up nine days took nine separate tool calls; a batch must validate
   every day BEFORE writing and must name any day that fails.
2. Nine days of full day objects exceeded a client's result cap, and every
   write handed the whole day back; compact mode must keep the arithmetic and
   drop the long text.
3. Correcting one item required rewriting the whole day; the local editor must
   touch exactly one item, refuse ambiguity, and preserve every other meal.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from test_service import _bound_service_with_owner_identity

from vaultbeat_mcp_local.mcp_server import MAX_RESULT_BYTES, _bounded, _json_size
from vaultbeat_mcp_local.service import (
    VaultbeatArgumentRefusedError,
    VaultbeatLocalService,
)


def _seed(service: VaultbeatLocalService, days: list[str]) -> None:
    """Write `days` with three meals, structured nutrition and long notes."""

    for day in days:
        asyncio.run(
            service.log_food_entry(
                date=day,
                note="day note " + "x" * 1200,
                meals=[
                    {
                        "name": "breakfast",
                        "items": [
                            {
                                "food": "oats",
                                "portion": "50g",
                                "kcal": 180,
                                "proteinGrams": 6,
                                "fatGrams": 3,
                                "carbGrams": 30,
                                "note": "long item note " + "y" * 400,
                            },
                            {"food": "milk", "portion": "250ml", "kcal": 120, "proteinGrams": 8},
                        ],
                    },
                    {
                        "name": "lunch",
                        "items": [
                            {"food": "rice", "kcal": 230, "carbGrams": 50},
                            {
                                "food": "lemonade",
                                "portion": "1 cup",
                                "kcal": 120,
                                "carbGrams": 30,
                                "note": "estimated with sugar",
                            },
                        ],
                    },
                    {
                        "name": "dinner",
                        "items": [
                            {"food": "beef", "kcal": 250, "proteinGrams": 30, "fatGrams": 10},
                        ],
                    },
                ],
            )
        )


def test_compact_food_log_keeps_the_arithmetic_and_drops_the_prose(tmp_path: Path) -> None:
    service, _cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    days = [f"2026-11-{day:02d}" for day in range(1, 31)]  # 30 days
    _seed(service, days)

    full = asyncio.run(service.food_summary(since=days[0], until=days[-1]))
    compact = asyncio.run(
        service.food_summary(since=days[0], until=days[-1], compact=True)
    )

    assert compact["compact"] is True
    assert len(compact["days"]) == 30
    assert _json_size(compact) < MAX_RESULT_BYTES, _json_size(compact)
    # The full payload is the shape that overflowed; `_bounded` proves the
    # compact one is what an MCP client would actually receive.
    assert _json_size(full) > MAX_RESULT_BYTES
    assert _bounded(full, "get_food_log")["error"] == "result_too_large"
    assert _bounded(compact, "get_food_log") == compact

    for day in compact["days"]:
        assert set(day) >= {"entry_id", "date", "meal_count", "item_count", "totals", "meals"}
        assert "note" not in day, "the long day note must be omitted"
        assert day["note_present"] is True
        # 2 + 2 + 1 items, all with at least one nutrition field.
        assert day["item_count"] == 5
        assert day["totals"]["items_with_nutrition"] == 5
        assert day["totals"]["kcal"] == 180 + 120 + 230 + 120 + 250
        assert day["totals"]["proteinGrams"] == 6 + 8 + 30
        assert day["totals"]["fatGrams"] == 3 + 10
        assert day["totals"]["carbGrams"] == 30 + 50 + 30
        assert [meal["name"] for meal in day["meals"]] == ["breakfast", "lunch", "dinner"]
        breakfast = day["meals"][0]
        assert breakfast["foods"] == ["oats", "milk"]
        assert breakfast["totals"]["kcal"] == 300
        assert breakfast["note_present"] is False
        # No item object survives compact mode, so no item note can leak.
        assert all(isinstance(food, str) for food in breakfast["foods"])


def test_compact_write_receipt_does_not_echo_the_whole_day(tmp_path: Path) -> None:
    service, _cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    receipt = asyncio.run(
        service.log_food_entry(
            date="2026-11-30",
            note="day note " + "x" * 300,
            meals=[
                {
                    "name": "lunch",
                    "items": [
                        {"food": "rice", "kcal": 230, "note": "long item note " + "y" * 200}
                    ],
                }
            ],
            compact=True,
        )
    )
    assert receipt["compact"] is True
    assert receipt["day"]["note_present"] is True
    assert "note" not in receipt["day"]
    assert receipt["day"]["totals"]["kcal"] == 230
    assert receipt["receipt"]["meal_count"] == 1
    assert receipt["receipt"]["item_count"] == 1
    assert receipt["receipt"]["totals"]["kcal"] == 230
    assert _json_size(receipt) < 2000

    written = json.dumps(receipt, ensure_ascii=False)
    assert "long item note" not in written
    assert "day note" not in written


def test_the_mcp_food_tools_forward_compact_and_are_registered(monkeypatch: Any, tmp_path: Path) -> None:
    from test_mcp_server import _capture_tools

    from vaultbeat_mcp_local.mcp_server import run_mcp_server
    from vaultbeat_mcp_local.store import ConfigStore

    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")
    assert {"log_food_batch", "update_food_item", "delete_food_item"} <= set(tools)

    calls: dict[str, dict[str, Any]] = {}

    async def food_summary(self: Any, **kwargs: Any) -> dict[str, Any]:
        calls["read"] = kwargs
        return {"days": [], "errors": []}

    async def log_food_entry(self: Any, **kwargs: Any) -> dict[str, Any]:
        calls["write"] = kwargs
        return {"entry_id": "x"}

    async def log_food_batch(self: Any, **kwargs: Any) -> dict[str, Any]:
        calls["batch"] = kwargs
        return {"ok": True, "results": [], "failures": []}

    monkeypatch.setattr(VaultbeatLocalService, "food_summary", food_summary)
    monkeypatch.setattr(VaultbeatLocalService, "log_food_entry", log_food_entry)
    monkeypatch.setattr(VaultbeatLocalService, "log_food_batch", log_food_batch)

    asyncio.run(tools["get_food_log"](compact=True))
    assert calls["read"]["compact"] is True
    asyncio.run(
        tools["log_food_entry"](
            date="2026-11-30", meals=[{"items": [{"food": "rice"}]}], compact=True
        )
    )
    assert calls["write"]["compact"] is True
    asyncio.run(
        tools["log_food_append"](
            date="2026-11-30", meals=[{"items": [{"food": "rice"}]}], compact=True
        )
    )
    assert calls["write"]["merge"] is True and calls["write"]["compact"] is True
    asyncio.run(
        tools["log_food_batch"](
            entries=[{"date": "2026-11-30", "meals": [{"items": [{"food": "rice"}]}]}],
            mode="replace",
            compact=True,
        )
    )
    assert calls["batch"]["mode"] == "replace"
    assert calls["batch"]["compact"] is True


def test_food_batch_append_keeps_every_existing_meal(tmp_path: Path) -> None:
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    asyncio.run(
        service.log_food_entry(
            date="2026-11-24",
            meals=[{"name": "lunch", "items": [{"food": "apple"}]}],
        )
    )
    writes_before = len(cloud.write_calls)

    result = asyncio.run(
        service.log_food_batch(
            entries=[
                {"date": "2026-11-24", "meals": [{"name": "lunch", "items": [{"food": "banana"}]}]},
                {"date": "2026-11-25", "meals": [{"name": "lunch", "items": [{"food": "rice"}]}]},
                {"date": "2026-11-26", "meals": [{"name": "dinner", "items": [{"food": "beef"}]}]},
            ],
            mode="append",
        )
    )
    assert result["ok"] is True
    assert (result["requested_days"], result["written_days"], result["failed_days"]) == (3, 3, 0)
    assert result["failures"] == []
    assert len(cloud.write_calls) - writes_before == 3
    assert all(day["ok"] is True for day in result["results"])

    summary = asyncio.run(service.food_summary(fresh=True))
    by_day = {day["date"]: day for day in summary["days"]}
    assert [item["food"] for item in by_day["2026-11-24"]["meals"][0]["items"]] == [
        "apple",
        "banana",
    ]
    assert by_day["2026-11-25"]["meals"][0]["items"][0]["food"] == "rice"
    assert by_day["2026-11-26"]["meals"][0]["items"][0]["food"] == "beef"


def test_food_batch_replace_reports_what_it_replaced(tmp_path: Path) -> None:
    service, _cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    asyncio.run(
        service.log_food_entry(
            date="2026-11-24",
            meals=[
                {"name": "lunch", "items": [{"food": "apple"}]},
                {"name": "dinner", "items": [{"food": "beef"}]},
            ],
        )
    )
    asyncio.run(
        service.log_food_entry(
            date="2026-11-25",
            meals=[{"name": "lunch", "items": [{"food": "rice"}]}],
        )
    )

    result = asyncio.run(
        service.log_food_batch(
            entries=[
                {"date": "2026-11-24", "meals": [{"name": "brunch", "items": [{"food": "noodles"}]}]}
            ],
            mode="replace",
        )
    )
    assert result["ok"] is True
    day = result["results"][0]
    assert day["replaced_meals"] == ["lunch", "dinner"]

    summary = asyncio.run(service.food_summary(fresh=True))
    by_day = {item["date"]: item for item in summary["days"]}
    assert [meal["name"] for meal in by_day["2026-11-24"]["meals"]] == ["brunch"]
    # The other day is untouched by a replace of a DIFFERENT day.
    assert by_day["2026-11-25"]["meals"][0]["items"][0]["food"] == "rice"


def test_food_batch_validates_every_day_before_writing_anything(tmp_path: Path) -> None:
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    writes_before = len(cloud.write_calls)

    result = asyncio.run(
        service.log_food_batch(
            entries=[
                {"date": "2026-11-24", "meals": [{"items": [{"food": "apple"}]}]},
                {"date": "2026-13-01", "meals": [{"items": [{"food": "banana"}]}]},
                {"date": "2026-11-25", "meals": []},
            ],
            mode="append",
        )
    )
    assert result["ok"] is False
    assert result["error"] == "invalid_batch_entry"
    assert result["written_days"] == 0
    assert result["results"] == []
    assert len(result["failures"]) == 2
    assert result["failures"][0]["index"] == 1
    assert result["failures"][0]["date"] == "2026-13-01"
    assert result["failures"][1]["index"] == 2
    assert "non-empty" in result["failures"][1]["error"]
    assert len(cloud.write_calls) == writes_before, "a bad batch must write nothing"

    assert asyncio.run(
        service.log_food_batch(
            entries=[{"date": "2026-11-24", "meals": [{"items": [{"food": "apple"}]}]}],
            mode="upsert",
        )
    )["error"] == "invalid_mode"


def test_food_batch_names_the_day_a_write_failed(tmp_path: Path) -> None:
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    original_write = cloud.write_food_blob
    write_attempt = 0

    async def flaky_write(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal write_attempt
        write_attempt += 1
        if write_attempt == 3:
            raise RuntimeError("cloud refused this one")
        return await original_write(*args, **kwargs)

    cloud.write_food_blob = flaky_write  # type: ignore[method-assign]

    result = asyncio.run(
        service.log_food_batch(
            entries=[
                {"date": "2026-11-24", "meals": [{"items": [{"food": "apple"}]}]},
                {"date": "2026-11-25", "meals": [{"items": [{"food": "banana"}]}]},
                {"date": "2026-11-26", "meals": [{"items": [{"food": "rice"}]}]},
            ],
            mode="append",
        )
    )
    assert result["ok"] is False
    assert result["written_days"] == 2
    assert result["failed_days"] == 1
    assert result["failures"] == [
        {
            "date": "2026-11-26",
            "ok": False,
            "error_class": "RuntimeError",
            "error": "cloud refused this one",
        }
    ]
    assert [day["date"] for day in result["results"]] == ["2026-11-24", "2026-11-25"]
    assert len(cloud.write_calls) == 2


def _editable_day(service: VaultbeatLocalService, items: list[dict[str, Any]], **meals: Any) -> None:
    meal_list = [{"name": "lunch", "items": items}]
    meal_list.extend(meals.get("extra", []))
    asyncio.run(
        service.log_food_entry(date="2026-11-30", note="the day note survives", meals=meal_list)
    )


def test_update_food_item_touches_exactly_one_item(tmp_path: Path) -> None:
    service, _cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    _editable_day(
        service,
        [
            {"food": "lemonade", "portion": "1 cup", "kcal": 120, "carbGrams": 30, "note": "sugar"},
            {"food": "rice", "kcal": 230, "carbGrams": 50, "note": "keep me"},
        ],
        extra=[{"name": "dinner", "items": [{"food": "beef", "kcal": 250, "proteinGrams": 30}]}],
    )

    result = asyncio.run(
        service.update_food_item(
            date="2026-11-30",
            meal="lunch",
            item="lemonade",
            food="unsweetened lemonade",
            kcal=0,
            carbGrams=0,
            clear_fields=["note"],
        )
    )
    assert result["action"] == "update"
    assert result["meal"]["index"] == 0
    assert result["item"]["index"] == 0
    assert result["item"]["food_before"] == "lemonade"
    assert set(result["item"]["changed_fields"]) == {"food", "kcal", "carbGrams", "note"}
    assert result["replaced_meals"] == []

    summary = asyncio.run(service.food_summary(fresh=True))
    day = next(day for day in summary["days"] if day["date"] == "2026-11-30")
    lunch = day["meals"][0]
    assert lunch["items"][0] == {
        "food": "unsweetened lemonade",
        "portion": "1 cup",
        "kcal": 0.0,
        "carbGrams": 0.0,
    }
    assert lunch["items"][1] == {"food": "rice", "kcal": 230, "carbGrams": 50, "note": "keep me"}
    assert day["meals"][1]["items"] == [{"food": "beef", "kcal": 250, "proteinGrams": 30}]
    assert day["note"] == "the day note survives"


def test_an_edit_preserves_fields_this_server_does_not_know(tmp_path: Path) -> None:
    """`parse_food` passes items through verbatim for a reason: a newer iOS can
    add a field this server predates. Rewriting the day from raw rows must not
    strip it — normalization is for INPUT, never for what was already stored."""
    from test_service import _food_payload, _make_envelope

    service, cloud, public_key = _bound_service_with_owner_identity(tmp_path)
    cloud.envelopes = [
        _make_envelope(
            public_key,
            _food_payload(
                "food-00000000000000000000000000000001",
                "2026-11-30T00:00:00Z",
                [
                    {
                        "name": "lunch",
                        "items": [
                            {"food": "apple", "futureField": {"nested": [1, 2, 3]}},
                            {"food": "banana", "kcal": 90},
                        ],
                    }
                ],
            ),
            metric_type="food",
            envelope_id="env-unknown-field",
            blob_id="food-00000000000000000000000000000001",
            owner_user_id="a1a1a1a1-0000-0000-0000-000000000000",
        )
    ]

    asyncio.run(
        service.update_food_item(date="2026-11-30", meal="lunch", item="banana", kcal=95)
    )
    summary = asyncio.run(service.food_summary(fresh=True))
    items = summary["days"][0]["meals"][0]["items"]
    assert items[0] == {"food": "apple", "futureField": {"nested": [1, 2, 3]}}
    assert items[1] == {"food": "banana", "kcal": 95}

    asyncio.run(service.delete_food_item(date="2026-11-30", meal="lunch", item="banana"))
    summary = asyncio.run(service.food_summary(fresh=True))
    assert summary["days"][0]["meals"][0]["items"] == [
        {"food": "apple", "futureField": {"nested": [1, 2, 3]}}
    ]


def test_update_refuses_an_ambiguous_name(tmp_path: Path) -> None:
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    _editable_day(service, [{"food": "apple", "kcal": 80}, {"food": "apple", "kcal": 90}])
    writes_before = len(cloud.write_calls)

    with pytest.raises(VaultbeatArgumentRefusedError) as caught:
        asyncio.run(
            service.update_food_item(date="2026-11-30", meal="lunch", item="apple", kcal=1)
        )
    assert "matches 2 items" in str(caught.value)
    assert "[0, 1]" in str(caught.value)
    assert len(cloud.write_calls) == writes_before, "a refused selector must not write"

    # The index is unambiguous and edits only that row.
    result = asyncio.run(
        service.update_food_item(date="2026-11-30", meal=0, item=1, kcal=95)
    )
    assert result["item"]["index"] == 1
    summary = asyncio.run(service.food_summary(fresh=True))
    items = summary["days"][0]["meals"][0]["items"]
    assert [item["kcal"] for item in items] == [80, 95]


def test_update_refuses_ambiguous_meals_and_missing_targets(tmp_path: Path) -> None:
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    _editable_day(
        service,
        [{"food": "apple"}],
        extra=[{"name": "lunch", "items": [{"food": "banana"}]}],
    )
    writes_before = len(cloud.write_calls)

    with pytest.raises(VaultbeatArgumentRefusedError) as caught:
        asyncio.run(
            service.update_food_item(date="2026-11-30", meal="lunch", item="apple", kcal=1)
        )
    assert "matches 2 meals" in str(caught.value)

    with pytest.raises(VaultbeatArgumentRefusedError, match="no meal named"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal="brunch", item="apple", kcal=1))
    with pytest.raises(VaultbeatArgumentRefusedError, match="no item named"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal=0, item="watermelon", kcal=1))
    with pytest.raises(VaultbeatArgumentRefusedError, match="no food log"):
        asyncio.run(service.update_food_item(date="2026-12-09", meal=0, item=0, kcal=1))
    with pytest.raises(VaultbeatArgumentRefusedError, match="at least one field"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal=0, item=0))
    with pytest.raises(VaultbeatArgumentRefusedError, match="cannot be empty"):
        asyncio.run(service.update_food_item(date="2026-11-30", meal=0, item=0, food="  "))
    with pytest.raises(VaultbeatArgumentRefusedError, match="allowed"):
        asyncio.run(
            service.update_food_item(date="2026-11-30", meal=0, item=0, clear_fields=["food"])
        )
    assert len(cloud.write_calls) == writes_before


def test_delete_food_item_preserves_other_meals_and_refuses_emptying_the_day(tmp_path: Path) -> None:
    service, _cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    _editable_day(
        service,
        [{"food": "apple"}, {"food": "banana"}],
        extra=[{"name": "dinner", "items": [{"food": "beef"}]}],
    )

    first = asyncio.run(
        service.delete_food_item(date="2026-11-30", meal="lunch", item="apple")
    )
    assert first["action"] == "delete"
    assert first["item"]["food"] == "apple"
    assert first["meal_removed"] is False
    summary = asyncio.run(service.food_summary(fresh=True))
    day = summary["days"][0]
    assert [item["food"] for item in day["meals"][0]["items"]] == ["banana"]
    assert day["meals"][1]["items"][0]["food"] == "beef"

    # The only item of its meal removes that now-empty meal, and nothing else.
    second = asyncio.run(
        service.delete_food_item(date="2026-11-30", meal="dinner", item="beef")
    )
    assert second["meal_removed"] is True
    summary = asyncio.run(service.food_summary(fresh=True))
    day = summary["days"][0]
    assert [meal["name"] for meal in day["meals"]] == ["lunch"]
    assert [item["food"] for item in day["meals"][0]["items"]] == ["banana"]


def test_delete_refuses_to_empty_the_whole_day(tmp_path: Path) -> None:
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    _editable_day(service, [{"food": "apple"}])
    writes_before = len(cloud.write_calls)

    with pytest.raises(VaultbeatArgumentRefusedError, match="no food at all"):
        asyncio.run(service.delete_food_item(date="2026-11-30", meal="lunch", item="apple"))
    assert len(cloud.write_calls) == writes_before


def test_delete_refuses_an_ambiguous_item(tmp_path: Path) -> None:
    service, cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    _editable_day(service, [{"food": "apple"}, {"food": "apple"}])
    writes_before = len(cloud.write_calls)

    with pytest.raises(VaultbeatArgumentRefusedError, match="matches 2 items"):
        asyncio.run(service.delete_food_item(date="2026-11-30", meal="lunch", item="apple"))
    assert len(cloud.write_calls) == writes_before
