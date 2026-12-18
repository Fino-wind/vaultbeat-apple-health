"""A `limit` inside a `since`/`until` window must never read as the window (GitHub #87).

`more_available` answers "does history exist OLDER than this window's start".
It is structurally blind to a limit that cut rows out of the MIDDLE of the
window: the answer stays false, `window_satisfied` used to be nulled, and an
agent holding a five-row page from a thirty-day request was told nothing was
missing. These tests pin the explicit signal (`cut_within_range` plus both
counts) for every tool that takes a window AND a limit: `get_food_log`,
`get_state_of_mind`, `get_sleep_detail` and `get_sleep_nights`.

The matrix is deliberately exhaustive on the boundary that matters:
rows inside the window `< limit`, `== limit`, `> limit`, an empty window, only
`since`, only `until`, both bounds, and `limit_days` stacking on `limit`.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from test_service import (
    _bound_service_with_owner_identity,
    _food_payload,
    _make_envelope,
    _sleep_payload,
)

from vaultbeat_mcp_local.service import VaultbeatLocalService

OWNER = "a1a1a1a1-0000-0000-0000-000000000000"


def _food_service(tmp_path: Path, days: list[str]) -> tuple[VaultbeatLocalService, Any]:
    service, cloud, public_key = _bound_service_with_owner_identity(tmp_path)
    cloud.envelopes = [
        _make_envelope(
            public_key,
            _food_payload(
                f"food-{index:032x}",
                f"{day}T00:00:00Z",
                [{"name": "lunch", "items": [{"food": f"day-{day}"}]}],
            ),
            metric_type="food",
            envelope_id=f"env-food-{index}",
            blob_id=f"food-{index:032x}",
            owner_user_id=OWNER,
        )
        for index, day in enumerate(days)
    ]
    return service, cloud


def _assert_cut(result: dict[str, Any], *, window_rows: int, returned_rows: int) -> None:
    coverage = result["coverage"]
    hidden = window_rows - returned_rows
    assert coverage["rows_in_window"] == window_rows
    assert coverage["rows_returned"] == returned_rows
    assert coverage["rows_cut_within_range"] == hidden
    assert coverage["cut_within_range"] is (hidden > 0)
    if hidden:
        # The one flag the old code nulled, and a sentence naming the remedy.
        assert coverage["window_satisfied"] is False
        assert "larger `limit`" in coverage["cut_note"]
    else:
        # No cut: "did the count satisfy you" still has no count to answer.
        assert coverage["window_satisfied"] is None
        assert "cut_note" not in coverage


def test_food_window_limit_reports_only_the_rows_it_hid(tmp_path: Path) -> None:
    days = [f"2026-07-{day:02d}" for day in range(5, 15)]  # ten logged days
    service, _cloud = _food_service(tmp_path, days)

    def read(**kwargs: Any) -> dict[str, Any]:
        return asyncio.run(service.food_summary(fresh=True, **kwargs))

    window = {"since": "2026-07-01", "until": "2026-07-31"}

    below = read(limit=5, **window)
    assert len(below["days"]) == 5
    assert below["range"] == window
    _assert_cut(below, window_rows=10, returned_rows=5)
    # The bug: it stays false because nothing is older than the window's start,
    # which is what made the cut invisible.
    assert below["coverage"]["more_available"] is False

    equal = read(limit=10, **window)
    assert len(equal["days"]) == 10
    _assert_cut(equal, window_rows=10, returned_rows=10)

    above = read(limit=50, **window)
    assert len(above["days"]) == 10
    _assert_cut(above, window_rows=10, returned_rows=10)

    # A second cap (`limit_days`) cuts after `limit` has already been applied;
    # the window's pre-cut size is what makes both cuts visible together.
    stacked = read(limit=20, limit_days=3, **window)
    assert len(stacked["days"]) == 3
    _assert_cut(stacked, window_rows=10, returned_rows=3)

    empty = read(since="2026-08-01", until="2026-08-31", limit=5)
    assert empty["days"] == []
    _assert_cut(empty, window_rows=0, returned_rows=0)
    assert empty["coverage"]["days_covered"] == 0

    only_since = read(since="2026-07-10", limit=2)
    assert len(only_since["days"]) == 2
    _assert_cut(only_since, window_rows=5, returned_rows=2)
    # True here: history really does start before the 10th.
    assert only_since["coverage"]["more_available"] is True
    assert only_since["range"] == {"since": "2026-07-10", "until": None}

    only_until = read(until="2026-07-08", limit=2)
    assert len(only_until["days"]) == 2
    _assert_cut(only_until, window_rows=4, returned_rows=2)
    assert only_until["coverage"]["more_available"] is False
    assert only_until["range"] == {"since": None, "until": "2026-07-08"}

    # limit=1 is the tightest valid cut; limit=0 and negative limits are refused.
    one = read(limit=1, **window)
    assert len(one["days"]) == 1
    _assert_cut(one, window_rows=10, returned_rows=1)

    zero = read(limit=0, **window)
    assert zero["error"] == "invalid_limit"
    neg = read(limit=-1, **window)
    assert neg["error"] == "invalid_limit"


def test_state_of_mind_window_limit_reports_only_the_rows_it_hid(tmp_path: Path) -> None:
    service, _cloud, _public_key = _bound_service_with_owner_identity(tmp_path)
    for day in range(10, 16):  # six daily moods
        asyncio.run(
            service.log_state_of_mind(valence=0.1, kind="daily", date=f"2026-07-{day:02d}")
        )

    def read(**kwargs: Any) -> dict[str, Any]:
        return asyncio.run(service.state_of_mind_summary(fresh=True, **kwargs))

    def rows(result: dict[str, Any]) -> int:
        return sum(len(owner["records"]) for owner in result["owners"])

    below = read(since="2026-07-01", until="2026-07-31", limit=2)
    assert rows(below) == 2
    _assert_cut(below, window_rows=6, returned_rows=2)

    equal = read(since="2026-07-01", until="2026-07-31", limit=6)
    assert rows(equal) == 6
    _assert_cut(equal, window_rows=6, returned_rows=6)

    above = read(since="2026-07-01", until="2026-07-31", limit=50)
    assert rows(above) == 6
    _assert_cut(above, window_rows=6, returned_rows=6)

    only_since = read(since="2026-07-13", limit=1)
    assert rows(only_since) == 1
    _assert_cut(only_since, window_rows=3, returned_rows=1)
    assert only_since["coverage"]["more_available"] is True

    only_until = read(until="2026-07-12", limit=1)
    assert rows(only_until) == 1
    _assert_cut(only_until, window_rows=3, returned_rows=1)


def _sleep_service(tmp_path: Path, count: int = 6) -> tuple[VaultbeatLocalService, Any]:
    service, cloud, public_key = _bound_service_with_owner_identity(tmp_path)
    envelopes = []
    for index in range(count):
        day = f"2026-07-{5 + index:02d}"
        payload = _sleep_payload(
            f"{day}T16:00:00Z",  # local midnight at UTC+8, where these tests run
            f"{day}T15:00:00Z",
            f"{day}T22:00:00Z",
            [
                {
                    "stage": "asleepCore",
                    "startDate": f"{day}T15:00:00Z",
                    "endDate": f"{day}T19:00:00Z",
                }
            ],
        )
        envelopes.append(
            _make_envelope(
                public_key,
                payload,
                metric_type="sleep",
                envelope_id=f"env-sleep-{index}",
                blob_id=f"blob-sleep-{index}",
                owner_user_id=OWNER,
            )
        )
    cloud.envelopes = envelopes
    return service, cloud


def test_sleep_detail_window_limit_reports_only_the_rows_it_hid(tmp_path: Path) -> None:
    service, _cloud = _sleep_service(tmp_path)
    every = asyncio.run(service.sleep_detail_records(limit=None))
    nights = [night["local_date"] for night in every["nights"]]
    assert len(nights) == 6
    window = {"since": min(nights), "until": max(nights)}

    below = asyncio.run(service.sleep_detail_records(limit=2, **window))
    assert len(below["nights"]) == 2
    _assert_cut(below, window_rows=6, returned_rows=2)

    equal = asyncio.run(service.sleep_detail_records(limit=6, **window))
    assert len(equal["nights"]) == 6
    _assert_cut(equal, window_rows=6, returned_rows=6)

    above = asyncio.run(service.sleep_detail_records(limit=50, **window))
    assert len(above["nights"]) == 6
    _assert_cut(above, window_rows=6, returned_rows=6)

    only_until = asyncio.run(service.sleep_detail_records(until=max(nights), limit=1))
    assert len(only_until["nights"]) == 1
    _assert_cut(only_until, window_rows=6, returned_rows=1)


def test_sleep_nights_gained_a_range_and_a_cut_signal(tmp_path: Path) -> None:
    """`get_sleep_nights(since=…)` applied the bound but returned no `range` at
    all, so the window it used was invisible as well as its limit's cut."""
    service, _cloud = _sleep_service(tmp_path)
    every = asyncio.run(service.sleep_nights(limit=None))
    nights = [night["local_date"] for night in every["nights"]]
    assert len(nights) == 6

    cut = asyncio.run(service.sleep_nights(since=min(nights), limit=2))
    assert len(cut["nights"]) == 2
    assert cut["range"] == {"since": min(nights), "until": None}
    _assert_cut(cut, window_rows=6, returned_rows=2)

    whole = asyncio.run(service.sleep_nights(since=min(nights), limit=6))
    assert len(whole["nights"]) == 6
    _assert_cut(whole, window_rows=6, returned_rows=6)

    empty = asyncio.run(service.sleep_nights(since="2026-09-01", limit=2))
    assert empty["nights"] == []
    _assert_cut(empty, window_rows=0, returned_rows=0)


def test_food_version_rows_do_not_trigger_false_cut_within_range(tmp_path: Path) -> None:
    """GitHub #93 writes version blobs sharing the same `entry_id`. Counting
    `window_rows` before dedup made every edited day report `cut_within_range: true`
    even with NO limit at all."""
    import json
    from datetime import date

    from test_service import _bound_service_with_owner_identity, _make_envelope

    from vaultbeat_mcp_local.service import _local_midnight_iso

    service, cloud, public_key = _bound_service_with_owner_identity(tmp_path)
    day_iso = _local_midnight_iso(date(2026, 11, 30))
    cloud.envelopes = [
        _make_envelope(
            public_key,
            json.dumps(
                {
                    "entryID": "food-11111111111111111111111111111111",
                    "date": day_iso,
                    "meals": [{"name": "lunch", "items": [{"food": "rice"}]}],
                    "createdAt": "2026-11-30T04:00:00Z",
                    "updatedAt": "2026-11-30T04:00:00Z",
                }
            ).encode(),
            blob_id="food-11111111111111111111111111111111",
            metric_type="food",
        ),
        _make_envelope(
            public_key,
            json.dumps(
                {
                    "entryID": "food-11111111111111111111111111111111",
                    "date": day_iso,
                    "meals": [{"name": "lunch", "items": [{"food": "rice"}, {"food": "chicken breast"}]}],
                    "createdAt": "2026-11-30T04:00:00Z",
                    "updatedAt": "2026-11-30T05:00:00Z",
                }
            ).encode(),
            blob_id="food-11111111111111111111111111111111-v1",
            metric_type="food",
        ),
    ]

    whole = asyncio.run(service.food_summary(since="2026-11-30", until="2026-11-30"))
    assert len(whole["days"]) == 1
    _assert_cut(whole, window_rows=1, returned_rows=1)
