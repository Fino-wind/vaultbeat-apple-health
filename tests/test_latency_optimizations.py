"""Regression tests for MCP latency optimizations across cache, client, service, and doctor."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from vaultbeat_mcp_local.cache import LocalRecordCache
from vaultbeat_mcp_local.client import VaultbeatCloudClient
from vaultbeat_mcp_local.crypto import generate_x25519_keypair
from vaultbeat_mcp_local.service import (
    _CONCURRENT_DIGESTS,
    KNOWN_METRIC_TYPES,
    METRIC_ACTIVITY,
    METRIC_BASAL_ENERGY,
    METRIC_SLEEP,
    VaultbeatLocalService,
)
from vaultbeat_mcp_local.store import ConfigStore, LocalServerConfig


def _make_service_with_warm_cache(
    tmp_path: Path,
    *,
    days: int = 10,
) -> tuple[VaultbeatLocalService, LocalRecordCache, LocalServerConfig]:
    priv, pub = generate_x25519_keypair()
    cfg = LocalServerConfig(
        server_name="perf-test",
        api_base_url="https://api.vaultbeat.app/functions/v1",
        private_key_base64=priv,
        public_key_base64=pub,
        server_id="11111111-1111-1111-1111-111111111111",
        server_token="tok-perf",
        owner_user_id="22222222-2222-2222-2222-222222222222",
    )
    store = ConfigStore(tmp_path / "config.json")
    store.save(cfg)

    cache = LocalRecordCache(tmp_path / "cache", ttl_seconds=600.0)
    base = date(2026, 12, 19)

    sleep_recs = []
    act_recs = []
    basal_recs = []
    for i in range(days):
        d = (base - timedelta(days=i)).isoformat()
        sleep_recs.append(
            {
                "envelope_id": f"env-s-{i}",
                "blob_id": f"sleep-{d}",
                "metric_type": METRIC_SLEEP,
                "created_at": f"{d}T08:00:00Z",
                "owner_user_id": cfg.owner_user_id,
                "payload": {
                    "session": {
                        "sessionDate": f"{d}T07:30:00Z",
                        "bedtime": f"{d}T00:00:00+08:00",
                        "wakeTime": f"{d}T07:30:00+08:00",
                        "timeZoneIdentifier": "Asia/Shanghai",
                        "samples": [
                            {
                                "stage": "asleepCore",
                                "startDate": f"{d}T00:00:00+08:00",
                                "endDate": f"{d}T03:00:00+08:00",
                            },
                            {
                                "stage": "asleepDeep",
                                "startDate": f"{d}T03:00:00+08:00",
                                "endDate": f"{d}T04:30:00+08:00",
                            },
                            {
                                "stage": "asleepREM",
                                "startDate": f"{d}T04:30:00+08:00",
                                "endDate": f"{d}T07:30:00+08:00",
                            },
                        ],
                    },
                    "heartRateSamples": [
                        {"startDate": f"{d}T01:00:00+08:00", "value": 58.0},
                        {"startDate": f"{d}T02:00:00+08:00", "value": 56.0},
                        {"startDate": f"{d}T03:30:00+08:00", "value": 54.0},
                        {"startDate": f"{d}T05:00:00+08:00", "value": 60.0},
                        {"startDate": f"{d}T06:00:00+08:00", "value": 62.0},
                    ],
                    "respiratoryRateSamples": [
                        {"startDate": f"{d}T01:00:00+08:00", "value": 14.0},
                        {"startDate": f"{d}T03:30:00+08:00", "value": 13.5},
                        {"startDate": f"{d}T05:00:00+08:00", "value": 14.5},
                    ],
                },
            }
        )
        act_recs.append(
            {
                "envelope_id": f"env-a-{i}",
                "blob_id": f"activity-{d}",
                "metric_type": METRIC_ACTIVITY,
                "created_at": f"{d}T23:00:00Z",
                "owner_user_id": cfg.owner_user_id,
                "payload": {
                    "dayID": f"activity-{d}",
                    "dayStartDate": f"{d}T00:00:00+08:00",
                    "stepCount": 8000 + i * 100,
                    "activeEnergyKcal": 420.0,
                    "exerciseMinutes": 40,
                    "standMinutes": 60,
                    "distanceMeters": 5800.0,
                },
            }
        )
        for h in range(24):
            basal_recs.append(
                {
                    "envelope_id": f"env-b-{i}-{h}",
                    "blob_id": f"basal-{d}-{h:02d}",
                    "metric_type": METRIC_BASAL_ENERGY,
                    "created_at": f"{d}T{h:02d}:59:00Z",
                    "owner_user_id": cfg.owner_user_id,
                    "payload": {
                        "sampleID": f"basal-sample-{d}-{h:02d}",
                        "sampleStartDate": f"{d}T{h:02d}:00:00Z",
                        "basalEnergyKcal": 70.0,
                    },
                }
            )

    cache.save(sleep_recs, server_id=cfg.server_id, metric_type=METRIC_SLEEP)
    cache.save(act_recs, server_id=cfg.server_id, metric_type=METRIC_ACTIVITY)
    cache.save(basal_recs, server_id=cfg.server_id, metric_type=METRIC_BASAL_ENERGY)
    for kind in KNOWN_METRIC_TYPES:
        if kind not in (METRIC_SLEEP, METRIC_ACTIVITY, METRIC_BASAL_ENERGY):
            cache.save([], server_id=cfg.server_id, metric_type=kind)

    service = VaultbeatLocalService(store, cache=cache, demo=False)
    return service, cache, cfg


def test_local_record_cache_reuses_in_memory_snapshot_until_disk_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stat-validated in-memory cache avoids re-parsing multi-MB JSON while
    immediately observing cross-process atomic writes, in-place edits, and expire()."""
    cache = LocalRecordCache(tmp_path / "cache", ttl_seconds=600.0)
    recs_v1 = [{"blob_id": "b1", "payload": {"v": 1}}]
    cache.save(recs_v1, server_id="srv-1", metric_type="sleep")

    parse_calls = 0
    real_loads = json.loads

    def spy_loads(s: str, *args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls
        if '"blob_id"' in s:
            parse_calls += 1
        return real_loads(s, *args, **kwargs)

    monkeypatch.setattr("vaultbeat_mcp_local.cache.json.loads", spy_loads)

    first = cache.load(server_id="srv-1", metric_type="sleep")
    second = cache.load(server_id="srv-1", metric_type="sleep")
    persisted = cache.load_persisted(server_id="srv-1", metric_type="sleep")

    assert first is not None and second is not None and persisted is not None
    assert first[0] == recs_v1 and second[0] == recs_v1
    assert parse_calls == 1, "unchanged snapshot on disk must parse JSON only once"

    # Cross-process replacement must invalidate the in-memory snapshot immediately.
    other_proc_cache = LocalRecordCache(tmp_path / "cache", ttl_seconds=600.0)
    recs_v2 = [{"blob_id": "b2", "payload": {"v": 2}}]
    other_proc_cache.save(recs_v2, server_id="srv-1", metric_type="sleep")

    third = cache.load(server_id="srv-1", metric_type="sleep")
    assert third is not None and third[0] == recs_v2
    assert parse_calls == 2

    # Cross-process expire() tombstone must still force load() to miss.
    other_proc_cache.expire("sleep")
    assert cache.load(server_id="srv-1", metric_type="sleep") is None


def test_metric_values_reads_each_backing_method_once_across_all_series_and_downsample(
    tmp_path: Path,
) -> None:
    """`metric_values(series=None)` must read sleep/activity/basal ONCE rather
    than 16x/19x/2x, and sharing `_prefetched_summaries` across downsampling
    must add zero additional reads."""
    service, cache, cfg = _make_service_with_warm_cache(tmp_path, days=10)

    load_counts: dict[str | None, int] = {}
    orig_load = cache.load

    def tracked_load(**kw: Any) -> Any:
        mt = kw.get("metric_type")
        load_counts[mt] = load_counts.get(mt, 0) + 1
        return orig_load(**kw)

    cache.load = tracked_load  # type: ignore[method-assign]

    shared: dict[str, Any] = {}
    day_res = asyncio.run(
        service.metric_values(
            series=None,
            days=10,
            granularity="day",
            owner=cfg.owner_user_id,
            _prefetched_summaries=shared,
        )
    )
    week_res = asyncio.run(
        service.metric_values(
            series=None,
            days=10,
            granularity="week",
            aggregation="avg",
            owner=cfg.owner_user_id,
            _prefetched_summaries=shared,
        )
    )

    assert day_res["metrics"] and week_res["metrics"]
    assert load_counts.get(METRIC_SLEEP) == 1
    assert load_counts.get(METRIC_ACTIVITY) == 1
    assert load_counts.get(METRIC_BASAL_ENERGY) == 1
    # Verify composite TDEE reused basal + activity and still computed values accurately.
    tdee_entry = next(m for m in day_res["metrics"] if m["series"] == "total_energy")
    assert len(tdee_entry["points"]) >= 9


def test_series_overview_reuses_basal_and_activity_for_total_energy(tmp_path: Path) -> None:
    service, cache, cfg = _make_service_with_warm_cache(tmp_path, days=5)
    load_counts: dict[str | None, int] = {}
    orig_load = cache.load

    def tracked_load(**kw: Any) -> Any:
        mt = kw.get("metric_type")
        load_counts[mt] = load_counts.get(mt, 0) + 1
        return orig_load(**kw)

    cache.load = tracked_load  # type: ignore[method-assign]
    rows = asyncio.run(service.series_overview(owner=cfg.owner_user_id))
    by_name = {r["series"]: r for r in rows}

    assert by_name["total_energy"]["available"] is True
    assert load_counts.get(METRIC_BASAL_ENERGY) == 1
    assert load_counts.get(METRIC_ACTIVITY) == 1


def test_sleep_nights_matches_sleep_detail_vitals_without_building_timeline(tmp_path: Path) -> None:
    service, _cache, cfg = _make_service_with_warm_cache(tmp_path, days=3)
    detail_with = asyncio.run(
        service.sleep_detail_records(limit=None, owner=cfg.owner_user_id, include_timeline=True)
    )
    detail_without = asyncio.run(
        service.sleep_detail_records(limit=None, owner=cfg.owner_user_id, include_timeline=False)
    )
    nights = asyncio.run(service.sleep_nights(limit=None, owner=cfg.owner_user_id))

    assert len(detail_with["nights"]) == len(detail_without["nights"]) == len(nights["nights"]) == 3
    for n_with, n_without, n_row in zip(
        detail_with["nights"], detail_without["nights"], nights["nights"], strict=True
    ):
        assert "timeline" in n_with and len(n_with["timeline"]) == 8
        assert "timeline" not in n_without
        assert n_with["stage_vitals"] == n_without["stage_vitals"]
        assert n_with["sleep_hr_mean"] == n_without["sleep_hr_mean"] == n_row["sleep_hr_mean"]
        assert n_with["sleep_hr_min"] == n_without["sleep_hr_min"] == n_row["sleep_hr_min"]
        assert n_with["sleep_rr_mean"] == n_without["sleep_rr_mean"] == n_row["sleep_rr_mean"]


def test_doctor_overlaps_pypi_check_with_cloud_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PyPI version check runs concurrently with cloud checks instead of adding
    another serial timeout on top of `_probe_cloud` + `_data_roundtrip_check`."""
    service, _cache, _cfg = _make_service_with_warm_cache(tmp_path, days=1)

    def slow_probe(_url: str) -> tuple[bool, str]:
        time.sleep(0.15)
        return False, "offline"

    def slow_version() -> tuple[str, str | None, str]:
        time.sleep(0.15)
        return "0.9.5", "0.9.5", "0.9.5 installed (latest)"

    service._probe_cloud = slow_probe  # type: ignore[method-assign]
    service._client_version_status = slow_version  # type: ignore[method-assign]

    started = time.monotonic()
    report = asyncio.run(service.doctor())
    elapsed = time.monotonic() - started

    # Serial execution would take >= 0.30s; overlapping runs in ~0.15s.
    # Also proves unreachable cloud skips redundant capability fetches.
    assert elapsed < 0.27, f"expected PyPI + cloud probe to overlap, took {elapsed:.3f}s"
    assert report["capabilities"] == {"available": False, "reason": "could not read cloud data"}
    names = [c["name"] for c in report["checks"]]
    assert names[-1] == "client_version"


def test_doctor_digest_concurrency_fits_remaining_kinds_in_two_waves() -> None:
    """With 1 probe kind + remaining kinds, `_CONCURRENT_DIGESTS` must keep the
    remaining kinds within 2 waves (no 1-kind straggler wave)."""
    remaining = len(KNOWN_METRIC_TYPES) - 1
    waves = (remaining + _CONCURRENT_DIGESTS - 1) // _CONCURRENT_DIGESTS
    assert waves <= 2


def test_sync_blobs_fetches_multiple_chunks_concurrently_and_preserves_order() -> None:
    ids = [f"basal_energy-17887{i:05d}-ua1a1a1a1" for i in range(1200)]
    in_flight = 0
    peak = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        try:
            await asyncio.sleep(0.03)
            blob_ids = request.url.params["blob_ids"].split(",")
            return httpx.Response(200, json={"envelopes": [{"blob_id": b} for b in blob_ids]})
        finally:
            in_flight -= 1

    client = VaultbeatCloudClient(
        "https://example.test/functions/v1", transport=httpx.MockTransport(handler)
    )
    rows = asyncio.run(client.sync_blobs("tok", blob_ids=ids, metric_type="basal_energy"))
    assert [r["blob_id"] for r in rows] == ids
    assert peak > 1, "multi-chunk sync_blobs should overlap chunk fetches"
    assert peak <= VaultbeatCloudClient.MAX_CONCURRENT_BLOB_CHUNKS


def test_metric_values_with_ttl_zero_and_fresh_fetches_each_method_once_concurrently(
    tmp_path: Path,
) -> None:
    """When TTL=0 or fresh=True across multiple series sharing backing methods,
    each backing method must run once (and concurrently across distinct kinds)."""
    service, _cache, cfg = _make_service_with_warm_cache(tmp_path, days=3)
    service.cache.ttl_seconds = 0.0

    calls: dict[str, int] = {"sleep_nights": 0, "activity_summary": 0}
    in_flight = 0
    peak = 0

    async def fake_sleep(**_kw: Any) -> dict[str, Any]:
        nonlocal in_flight, peak
        calls["sleep_nights"] += 1
        in_flight += 1
        peak = max(peak, in_flight)
        try:
            await asyncio.sleep(0.05)
            return {"nights": [], "count": 0, "coverage": {"days_covered": 0, "total_available": 0}}
        finally:
            in_flight -= 1

    async def fake_activity(**_kw: Any) -> dict[str, Any]:
        nonlocal in_flight, peak
        calls["activity_summary"] += 1
        in_flight += 1
        peak = max(peak, in_flight)
        try:
            await asyncio.sleep(0.05)
            return {"days": [], "coverage": {"days_covered": 0, "total_available": 0}}
        finally:
            in_flight -= 1

    service.sleep_nights = fake_sleep  # type: ignore[method-assign]
    service.activity_summary = fake_activity  # type: ignore[method-assign]

    res = asyncio.run(
        service.metric_values(
            series=["sleep_minutes", "deep_sleep_minutes", "steps", "active_energy"],
            days=7,
            owner=cfg.owner_user_id,
            fresh=True,
        )
    )
    assert len(res["metrics"]) == 4
    assert calls == {"sleep_nights": 1, "activity_summary": 1}
    assert peak == 2, "distinct backing methods should overlap even with fresh=True and TTL=0"


def test_metric_correlate_fetches_distinct_series_concurrently(tmp_path: Path) -> None:
    service, _cache, cfg = _make_service_with_warm_cache(tmp_path, days=3)
    in_flight = 0
    peak = 0

    async def fake_sleep(**_kw: Any) -> dict[str, Any]:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        try:
            await asyncio.sleep(0.05)
            return {"nights": [], "count": 0, "coverage": {"days_covered": 0, "total_available": 0}}
        finally:
            in_flight -= 1

    async def fake_activity(**_kw: Any) -> dict[str, Any]:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        try:
            await asyncio.sleep(0.05)
            return {"days": [], "coverage": {"days_covered": 0, "total_available": 0}}
        finally:
            in_flight -= 1

    service.sleep_nights = fake_sleep  # type: ignore[method-assign]
    service.activity_summary = fake_activity  # type: ignore[method-assign]

    asyncio.run(
        service.metric_correlate(
            series_a="sleep_minutes",
            series_b="steps",
            days=14,
            owner=cfg.owner_user_id,
            fresh=True,
        )
    )
    assert peak == 2, "metric_correlate should fetch distinct backing kinds concurrently"


def test_local_record_cache_prevents_mutation_aliasing_and_uses_fstat_sig(
    tmp_path: Path,
) -> None:
    """Red-team #5: mutating returned records/payloads must never corrupt `_mem_cache`,
    and the stat signature includes `st_dev` from `os.fstat` on miss."""
    cache = LocalRecordCache(tmp_path / "cache", ttl_seconds=600.0)
    recs = [{"blob_id": "b1", "payload": {"nested": [1, 2], "flag": "ok"}}]
    cache.save(recs, server_id="srv-1", metric_type="sleep")

    loaded = cache.load(server_id="srv-1", metric_type="sleep")
    assert loaded is not None
    rows, errors = loaded
    assert len(cache._mem_cache["sleep"][0]) == 5  # (st_dev, st_ino, mtime_ns, ctime_ns, size)

    # Mutating the outer list does not affect `_mem_cache`.
    rows.append({"blob_id": "injected"})
    errors.append("injected-err")

    # Mutating cached record dicts or nested payload containers is blocked outright.
    with pytest.raises(TypeError):
        rows[0]["blob_id"] = "corrupted"
    with pytest.raises(TypeError):
        rows[0]["payload"]["flag"] = "corrupted"
    with pytest.raises(TypeError):
        rows[0]["payload"]["nested"].append(999)

    # Subsequent `load` and `load_persisted` still see the untouched snapshot.
    again = cache.load(server_id="srv-1", metric_type="sleep")
    persisted = cache.load_persisted(server_id="srv-1", metric_type="sleep")
    assert again is not None and persisted is not None
    assert again[0] == [{"blob_id": "b1", "payload": {"nested": [1, 2], "flag": "ok"}}]
    assert again[1] == []
    assert persisted.records == again[0]


def test_sync_blobs_cancels_remaining_chunks_on_first_failure_with_no_leaked_tasks() -> None:
    """Red-team #6: on `trial_expired` / `429` / `401`, queued chunks are cancelled
    immediately, exact exception propagates (no ExceptionGroup), and no sibling
    task leaves an unretrieved exception."""
    from vaultbeat_mcp_local.client import VaultbeatTrialExpiredError

    # 3000 long IDs -> ~10 URL-budgeted chunks (> MAX_CONCURRENT_BLOB_CHUNKS=4).
    ids = [f"basal_energy-17887{i:05d}-ua1a1a1a1" for i in range(3000)]
    started_chunks = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal started_chunks
        started_chunks += 1
        idx = started_chunks
        if idx == 1:
            return httpx.Response(
                403, json={"error": "trial_expired", "trial_ended_at": "2026-12-01T00:00:00Z"}
            )
        if idx == 2:
            # Second concurrent chunk also fails slightly later; must be retrieved/suppressed.
            await asyncio.sleep(0.01)
            return httpx.Response(429, json={"error": "rate_limited"})
        await asyncio.sleep(0.2)
        blob_ids = request.url.params["blob_ids"].split(",")
        return httpx.Response(200, json={"envelopes": [{"blob_id": b} for b in blob_ids]})

    unhandled: list[dict[str, Any]] = []

    async def run() -> None:
        loop = asyncio.get_running_loop()
        loop.set_exception_handler(lambda _loop, ctx: unhandled.append(ctx))
        client = VaultbeatCloudClient(
            "https://example.test/functions/v1", transport=httpx.MockTransport(handler)
        )
        with pytest.raises(VaultbeatTrialExpiredError):
            await client.sync_blobs("tok", blob_ids=ids, metric_type="basal_energy")
        # Give event loop a turn so any unretrieved task exceptions would fire.
        await asyncio.sleep(0.02)

    asyncio.run(run())
    assert started_chunks <= VaultbeatCloudClient.MAX_CONCURRENT_BLOB_CHUNKS, (
        f"queued chunks kept firing after first failure ({started_chunks} started)"
    )
    assert unhandled == [], f"leaked unhandled task exceptions: {unhandled}"


def test_doctor_and_total_energy_retrieve_failed_sibling_tasks_on_error(tmp_path: Path) -> None:
    """Red-team #7: completed failed sibling tasks must be awaited/suppressed in
    `except BaseException:` so no 'Task exception was never retrieved' leaks."""
    service, _cache, cfg = _make_service_with_warm_cache(tmp_path, days=2)

    # 1) doctor(): version_task fails quickly while _probe_cloud fails later.
    def boom_version() -> tuple[str, str | None, str]:
        raise RuntimeError("pypi thread boom")

    def boom_probe(_url: str) -> tuple[bool, str]:
        time.sleep(0.05)
        raise RuntimeError("probe boom")

    service._client_version_status = boom_version  # type: ignore[method-assign]
    service._probe_cloud = boom_probe  # type: ignore[method-assign]

    unhandled: list[dict[str, Any]] = []

    async def run_doctor_fail() -> None:
        loop = asyncio.get_running_loop()
        loop.set_exception_handler(lambda _loop, ctx: unhandled.append(ctx))
        with pytest.raises(RuntimeError, match="probe boom"):
            await service.doctor()
        await asyncio.sleep(0.02)

    asyncio.run(run_doctor_fail())
    assert unhandled == [], f"doctor leaked sibling task exception: {unhandled}"

    # 2) total_energy_burned(): both basal and activity fail concurrently.
    async def boom_basal(**_kw: Any) -> dict[str, Any]:
        await asyncio.sleep(0.03)
        raise RuntimeError("basal boom")

    async def boom_activity(**_kw: Any) -> dict[str, Any]:
        raise RuntimeError("activity boom")

    service.basal_energy_records = boom_basal  # type: ignore[method-assign]
    service.activity_summary = boom_activity  # type: ignore[method-assign]

    async def run_tdee_fail() -> None:
        loop = asyncio.get_running_loop()
        loop.set_exception_handler(lambda _loop, ctx: unhandled.append(ctx))
        with pytest.raises(RuntimeError, match="basal boom"):
            await service.total_energy_burned(days=7, owner=cfg.owner_user_id)
        await asyncio.sleep(0.02)

    asyncio.run(run_tdee_fail())
    assert unhandled == [], f"total_energy_burned leaked sibling task exception: {unhandled}"


def test_fetch_backing_methods_propagates_basal_or_activity_error_to_total_energy(
    tmp_path: Path,
) -> None:
    """Red-team #8: when `basal_energy_records` or `activity_summary` fails during
    a multi-series read, `total_energy_records` propagates that failure instead of
    triggering a redundant second cloud fetch."""
    from vaultbeat_mcp_local.client import VaultbeatCloudError

    service, _cache, cfg = _make_service_with_warm_cache(tmp_path, days=2)
    basal_calls = 0

    async def failing_basal(**_kw: Any) -> dict[str, Any]:
        nonlocal basal_calls
        basal_calls += 1
        raise VaultbeatCloudError("upstream 503", status_code=503)

    service.basal_energy_records = failing_basal  # type: ignore[method-assign]

    res = asyncio.run(
        service.metric_values(
            series=["basal_energy", "steps", "total_energy"],
            days=7,
            owner=cfg.owner_user_id,
        )
    )
    by_series = {m["series"]: m for m in res["metrics"]}
    assert basal_calls == 1, f"expected basal_energy_records to run once, ran {basal_calls}x"
    assert by_series["basal_energy"]["error"] == "read_failed"
    assert by_series["total_energy"]["error"] == "read_failed"
    assert "503" in by_series["total_energy"]["reason"]
    assert "error" not in by_series["steps"]
