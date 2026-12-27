"""Regression tests for Wave 10 MCP fixes (P0/P1/P2)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from test_catalog_sync import _catalog_service, _seed
from test_mcp_server import _capture_tools
from test_service import (
    _bound_service,
    _bound_service_with_owner_identity,
    _make_envelope,
    _sleep_payload,
)

from vaultbeat_mcp_local import cli
from vaultbeat_mcp_local.cache import LocalRecordCache
from vaultbeat_mcp_local.client import (
    VaultbeatCloudClient,
    VaultbeatCloudError,
    VaultbeatTrialExpiredError,
)
from vaultbeat_mcp_local.mcp_server import MAX_RESULT_BYTES, _json_size, run_mcp_server
from vaultbeat_mcp_local.prompts import (
    format_trial_expired_markdown,
    server_instructions,
    trial_expired_structured_payload,
)
from vaultbeat_mcp_local.service import (
    PARTNER_EMPTY_HINT,
    VaultbeatArgumentRefusedError,
    VaultbeatLocalService,
    _attach_errors,
)
from vaultbeat_mcp_local.store import ConfigStore, write_secret_file


def _corrupt_dek_envelope(
    public_key: str, *, metric_type: str, envelope_id: str, blob_id: str, owner_user_id: str | None = None
) -> dict[str, Any]:
    env = _make_envelope(
        public_key,
        b'{"ok":true}',
        metric_type=metric_type,
        envelope_id=envelope_id,
        blob_id=blob_id,
        owner_user_id=owner_user_id,
    )
    raw_ct = bytearray(base64.b64decode(env["encrypted_sleep_blobs"]["ciphertext"]))
    raw_ct[-1] ^= 0xFF
    env["encrypted_sleep_blobs"]["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    return env


# ── P0-1(a): _attach_errors caps wire errors & unbricks get_intraday ─────────


def test_attach_errors_caps_samples_and_unbricks_get_intraday(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, cloud, public_key = _bound_service_with_owner_identity(tmp_path)
    owner = cloud.owner_user_id

    # 3,500 corrupt DEK-mismatch envelopes + 2 valid hourly HRV rows.
    envelopes = [
        _corrupt_dek_envelope(
            public_key,
            metric_type="hrv_hourly",
            envelope_id=f"11111111-0000-4000-8000-{i:012x}",
            blob_id=f"hrv_hourly-170000{i:04d}",
            owner_user_id=owner,
        )
        for i in range(3500)
    ]
    envelopes.append(
        _make_envelope(
            public_key,
            json.dumps(
                {
                    "hourID": "hrv_hourly-1790000000",
                    "hourStartDate": "2026-12-07T08:00:00Z",
                    "avgSdnnMilliseconds": 64.2,
                    "sampleCount": 4,
                }
            ).encode(),
            metric_type="hrv_hourly",
            envelope_id="11111111-1111-4111-8111-000000000001",
            blob_id="hrv_hourly-1790000000",
            owner_user_id=owner,
        )
    )
    cloud.envelopes = envelopes

    # Exercise through the real get_intraday MCP tool (including `_bounded` 60 KB cap).
    tools = _capture_tools(monkeypatch)
    monkeypatch.setattr(
        "vaultbeat_mcp_local.mcp_server.VaultbeatLocalService",
        lambda *_args, **_kwargs: service,
    )
    run_mcp_server(service.store, transport="stdio")

    res = asyncio.run(tools["get_intraday"](limit=1))
    assert "error" not in res, res
    assert _json_size(res) <= MAX_RESULT_BYTES
    assert len(res["rows"]) == 1
    assert len(res["errors"]) == 20
    assert res["errors_total"] == 3500
    assert res["errors_truncated"] is True
    assert res["errors_omitted"] == 3480
    assert res["errors_by_reason"] == {"decrypt_failed (VaultbeatDekMismatchError)": 3500}
    assert "errors_note" in res


def test_attach_errors_collapses_parse_failed_details_and_sleep_nights_propagates(
    tmp_path: Path,
) -> None:
    # Distinct dynamic KeyError messages must collapse to one reason bucket.
    summary: dict[str, Any] = {}
    errors = [f"env-{i}: parse_failed (KeyError: 'field_{i}')" for i in range(50)]
    _attach_errors(summary, errors)
    assert len(summary["errors"]) == 20
    assert summary["errors_total"] == 50
    assert summary["errors_by_reason"] == {"parse_failed (KeyError)": 50}
    assert summary["errors_truncated"] is True
    assert summary["errors_omitted"] == 30

    # `sleep_nights` must preserve `errors_total` / `errors_truncated` from `sleep_detail_records`.
    service, cloud, public_key = _bound_service_with_owner_identity(tmp_path)
    cloud.envelopes = [
        _corrupt_dek_envelope(
            public_key,
            metric_type="sleep",
            envelope_id=f"22222222-0000-4000-8000-{i:012x}",
            blob_id=f"sleep-bad-{i}",
            owner_user_id=cloud.owner_user_id,
        )
        for i in range(35)
    ]
    nights = asyncio.run(service.sleep_nights(limit=10, owner=cloud.owner_user_id, fresh=True))
    assert len(nights["errors"]) == 20
    assert nights["errors_total"] == 35
    assert nights["errors_truncated"] is True
    assert nights["errors_omitted"] == 15
    assert nights["errors_by_reason"] == {"decrypt_failed (VaultbeatDekMismatchError)": 35}


# ── P0-1(b): client.report_decrypt_failures chunks <=500 & checks response ───


def test_report_decrypt_failures_chunks_to_500_dedupes_and_checks_response(
    caplog: pytest.LogCaptureFixture,
) -> None:
    batches_seen: list[list[dict[str, str]]] = []

    def ok_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        batches_seen.append(body["items"])
        assert len(body["items"]) <= 500
        return httpx.Response(200, json={"recorded": len(body["items"])})

    client = VaultbeatCloudClient(
        "https://api.example.test/functions/v1",
        transport=httpx.MockTransport(ok_handler),
    )
    items = [{"blob_id": f"hrv_hourly-{i}", "metric_type": "hrv_hourly"} for i in range(1250)]
    # Add duplicates to verify deduplication preserves unique order.
    items.extend(items[:10])
    asyncio.run(client.report_decrypt_failures("srv-tok", items=items))
    assert [len(b) for b in batches_seen] == [500, 500, 250]
    flattened = [item["blob_id"] for b in batches_seen for item in b]
    assert flattened == [f"hrv_hourly-{i}" for i in range(1250)]

    # HTTP 400 on batch 1 must NOT be silently discarded — logged & raised, while
    # remaining healthy batch 2 is still delivered!
    call_count = 0

    def partial_fail_handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return httpx.Response(400, json={"error": "invalid_request"})
        return httpx.Response(200, json={"recorded": 10})

    failing_client = VaultbeatCloudClient(
        "https://api.example.test/functions/v1",
        transport=httpx.MockTransport(partial_fail_handler),
    )
    items_two_batches = [
        {"blob_id": f"basal_energy-{i}", "metric_type": "basal_energy"} for i in range(510)
    ]
    with (
        caplog.at_level("WARNING", logger="vaultbeat_mcp_local.client"),
        pytest.raises(VaultbeatCloudError) as exc_info,
    ):
        asyncio.run(failing_client.report_decrypt_failures("srv-tok", items=items_two_batches))
    assert exc_info.value.status_code == 400
    assert call_count == 2
    assert any("report_decrypt_failures batch 1/2" in rec.message for rec in caplog.records)


# ── P0-3 & P0-4: Public package workflow scrub & sexual_activity 1.3.2 floor ─


def test_github_workflows_use_bark_url_secret_and_sexual_activity_floor_is_1_3_2(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = Path(__file__).resolve().parents[1]
    notify_yml = (root / ".github/workflows/notify-community-activity.yml").read_text(encoding="utf-8")
    release_yml = (root / ".github/workflows/release-on-publish.yml").read_text(encoding="utf-8")
    release_py = (root / ".github/scripts/release_on_publish.py").read_text(encoding="utf-8")
    readme = (root / "README.md").read_text(encoding="utf-8")

    assert "secrets.BARK_URL" in notify_yml
    assert "secrets.BARK_URL" in release_yml
    assert 'os.environ.get("BARK_URL"' in release_py
    for content in (notify_yml, release_yml, release_py):
        assert "https://" + "push." not in content
        assert "--data-binary @payload.json https://" not in content
    assert "carries an identical copy" not in notify_yml

    assert VaultbeatLocalService.KIND_MIN_APP_RELEASE["sexual_activity"] == "1.3.2"
    assert "iOS app 1.3.2 or later" in readme
    assert "1.3.1" not in readme

    service, _cloud, _pub = _bound_service_with_owner_identity(tmp_path)
    logged = asyncio.run(service.log_sexual_activity(activity_type="intercourse"))
    assert "1.3.2" in logged["apple_health_writeback_note"]
    assert "1.3.1" not in logged["apple_health_writeback_note"]

    tools = _capture_tools(monkeypatch)
    run_mcp_server(ConfigStore(tmp_path / "config2.json"), transport="stdio")
    assert "1.3.2+" in (tools["log_sexual_activity"].__doc__ or "")
    assert "1.3.1" not in (tools["log_sexual_activity"].__doc__ or "")


# ── P1-9: Sparse sub-series get_metric coverage truth & in-window consumed ───


def test_sparse_subseries_get_metric_reports_per_series_coverage_and_in_window_consumed(
    tmp_path: Path,
) -> None:
    service, cloud, public_key = _bound_service_with_owner_identity(tmp_path)
    owner = cloud.owner_user_id

    activity_envelopes: list[dict[str, Any]] = []
    for day_num in range(1, 21):
        payload: dict[str, Any] = {
            "dayID": f"activity-{day_num}",
            "dayStartDate": f"2026-10-{day_num:02d}T12:00:00Z",
            "stepCount": 8000 + day_num,
            "activeEnergyKcal": 450.0,
        }
        if day_num in (18, 19):
            payload["heartRateRecovery1MinBpm"] = 30.0 + day_num
        activity_envelopes.append(
            _make_envelope(
                public_key,
                json.dumps(payload).encode(),
                metric_type="activity",
                envelope_id=f"env-act-{day_num}",
                blob_id=f"activity-{day_num}",
                owner_user_id=owner,
            )
        )

    menstrual_envelopes: list[dict[str, Any]] = []
    for day_num in range(1, 11):
        m_payload: dict[str, Any] = {
            "dayID": f"menstrual-{day_num}",
            "dayStartDate": f"2026-11-{day_num:02d}T12:00:00Z",
            "samples": [],
        }
        if day_num == 8:
            m_payload["basalBodyTemperatureCelsius"] = 36.45
        menstrual_envelopes.append(
            _make_envelope(
                public_key,
                json.dumps(m_payload).encode(),
                metric_type="menstrual",
                envelope_id=f"env-men-{day_num}",
                blob_id=f"menstrual-{day_num}",
                owner_user_id=owner,
            )
        )

    cloud.envelopes = activity_envelopes + menstrual_envelopes

    # 1. Empty sub-series `body_temp_c` must NEVER claim parent `activity`'s 20 days.
    empty_temp = asyncio.run(
        service.metric_values(series="body_temp_c", since="2026-12-01", owner=owner)
    )["metrics"][0]
    assert empty_temp["points"] == []
    assert empty_temp["rows_consumed"] == 0
    assert empty_temp["coverage"]["total_available"] == 0
    assert empty_temp["coverage"]["oldest_available"] is None
    assert empty_temp["coverage"]["more_available"] is False
    assert "outside it" not in empty_temp["hint"]

    # 2. Sparse sub-series `hr_recovery_1min` (2 days total) on `days=10`: all 2 returned -> more_available=False!
    all_hrr = asyncio.run(
        service.metric_values(series="hr_recovery_1min", days=10, owner=owner)
    )["metrics"][0]
    assert len(all_hrr["points"]) == 2
    assert all_hrr["rows_consumed"] == 2
    assert all_hrr["coverage"]["total_available"] == 2
    assert all_hrr["coverage"]["oldest_available"] == "2026-10-18"
    assert all_hrr["coverage"]["more_available"] is False

    # 3. Asking for `days=1` on `hr_recovery_1min` honestly reports 1 older day available.
    one_hrr = asyncio.run(
        service.metric_values(series="hr_recovery_1min", days=1, owner=owner)
    )["metrics"][0]
    assert len(one_hrr["points"]) == 1
    assert one_hrr["rows_consumed"] == 1
    assert one_hrr["coverage"]["total_available"] == 2
    assert one_hrr["coverage"]["oldest_available"] == "2026-10-18"
    assert one_hrr["coverage"]["more_available"] is True

    # 4. Sparse `basal_body_temp_c` (1 day on Nov 8 inside 10 menstrual days) queried in Dec:
    #    rows_consumed=0 (in-window only), total_available=1, oldest_available="2026-11-08".
    bbt_dec = asyncio.run(
        service.metric_values(series="basal_body_temp_c", since="2026-12-01", owner=owner)
    )["metrics"][0]
    assert bbt_dec["points"] == []
    assert bbt_dec["rows_consumed"] == 0
    assert bbt_dec["coverage"]["days_covered"] == 0
    assert bbt_dec["coverage"]["total_available"] == 1
    assert bbt_dec["coverage"]["oldest_available"] == "2026-11-08"
    assert bbt_dec["coverage"]["more_available"] is True
    assert "2026-11-08" in bbt_dec["hint"]


# ── P1-10: Cold-cache full-fetch TOCTOU never hides concurrent blobs ─────────


def test_cold_cache_sync_fetches_catalog_before_sync_and_never_hides_concurrent_blob(
    tmp_path: Path,
) -> None:
    service, cloud, public_key = _catalog_service(tmp_path)
    _seed(cloud, public_key, ["2026-07-20"])
    call_order: list[str] = []
    orig_catalog = cloud.sync_catalog
    orig_sync = cloud.sync

    async def tracked_catalog(server_token: str, *, metric_type: str | None = None) -> Any:
        call_order.append("sync_catalog")
        return await orig_catalog(server_token, metric_type=metric_type)

    async def racing_sync(server_token: str, *, metric_type: str | None = None) -> Any:
        call_order.append("sync")
        # Return snapshot BEFORE concurrent insert finishes, then insert blob-2026-07-21
        # onto the server right after sync() captured the older page.
        older = await orig_sync(server_token, metric_type=metric_type)
        if "blob-2026-07-21" not in cloud.xmins:
            cloud.envelopes.append(
                _make_envelope(
                    public_key,
                    json.dumps(
                        {
                            "sessionID": "s-2026-07-21",
                            "sessionDate": "2026-07-21T00:00:00Z",
                            "bedtime": "2026-07-21T23:00:00Z",
                            "wakeTime": "2026-07-22T07:00:00Z",
                            "totalSleepMinutes": 460,
                            "stages": [],
                        }
                    ).encode(),
                    metric_type="sleep",
                    envelope_id="env-2026-07-21",
                    blob_id="blob-2026-07-21",
                )
            )
            cloud.xmins["blob-2026-07-21"] = "500"
        return older

    cloud.sync_catalog = tracked_catalog  # type: ignore[method-assign]
    cloud.sync = racing_sync  # type: ignore[method-assign]

    recs1, _ = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert call_order[:2] == ["sync_catalog", "sync"]
    assert [r.blob_id for r in recs1] == ["blob-2026-07-20"]

    # Next fresh=True MUST see the concurrent blob (digest mismatch vs pre-sync catalog!).
    recs2, _ = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert sorted(r.blob_id for r in recs2) == ["blob-2026-07-20", "blob-2026-07-21"]


def test_cold_cache_omits_digest_when_sync_disagrees_with_pre_sync_catalog(tmp_path: Path) -> None:
    """If a blob arrives between sync_catalog and sync, digest is omitted so an ABA delete
    cannot resurrect it on the next fresh=True read."""
    service, cloud, public_key = _catalog_service(tmp_path)
    _seed(cloud, public_key, ["2026-07-20"])
    orig_catalog = cloud.sync_catalog

    async def catalog_then_insert(server_token: str, *, metric_type: str | None = None) -> Any:
        rows = await orig_catalog(server_token, metric_type=metric_type)
        if "blob-2026-07-25" not in cloud.xmins:
            cloud.envelopes.append(
                _make_envelope(
                    public_key,
                    json.dumps(
                        {
                            "sessionID": "s-2026-07-25",
                            "sessionDate": "2026-07-25T00:00:00Z",
                            "bedtime": "2026-07-25T23:00:00Z",
                            "wakeTime": "2026-07-26T07:00:00Z",
                            "totalSleepMinutes": 450,
                            "stages": [],
                        }
                    ).encode(),
                    metric_type="sleep",
                    envelope_id="env-2026-07-25",
                    blob_id="blob-2026-07-25",
                )
            )
            cloud.xmins["blob-2026-07-25"] = "900"
        return rows

    cloud.sync_catalog = catalog_then_insert  # type: ignore[method-assign]

    recs1, _ = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert sorted(r.blob_id for r in recs1) == ["blob-2026-07-20", "blob-2026-07-25"]
    server_id = service.store.require_bound().server_id or ""
    persisted = service.cache.load_persisted(server_id=server_id, metric_type="sleep")
    assert persisted is not None
    assert persisted[2] is None  # digest omitted because sync() saw extra blob-2026-07-25

    # Now delete blob-2026-07-25 on server (returning server to the exact pre-sync digest!)
    cloud.sync_catalog = orig_catalog  # type: ignore[method-assign]
    cloud.envelopes = [e for e in cloud.envelopes if e.get("blob_id") != "blob-2026-07-25"]
    cloud.xmins.pop("blob-2026-07-25")

    recs2, _ = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert [r.blob_id for r in recs2] == ["blob-2026-07-20"]


# ── P1-11 & P2 Cache: atomic utime, lock serialization, .fresh & TTL=0 ───────


def test_write_secret_file_applies_mtime_before_os_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "records-sleep.json"
    observed_src_mtime: list[float] = []
    real_replace = os.replace

    def spy_replace(src: Any, dst: Any) -> None:
        observed_src_mtime.append(Path(src).stat().st_mtime)
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", spy_replace)
    write_secret_file(target, '{"ok":true}\n', harden_parent=True, mtime=1700000123.0)
    assert observed_src_mtime == [pytest.approx(1700000123.0, abs=1.0)]
    assert target.stat().st_mtime == pytest.approx(1700000123.0, abs=1.0)


def test_cache_save_never_unlinks_newer_expire_and_sweep_respects_fresh_and_ttl0_expires(
    tmp_path: Path,
) -> None:
    cache = LocalRecordCache(tmp_path, ttl_seconds=600)
    t0 = time.time() - 10.0
    cache.save([{"v": "old"}], server_id="srv", metric_type="sleep", started_at=t0)
    cache.expire("sleep")
    fresh_path = tmp_path / "records-sleep.fresh"
    assert fresh_path.is_file()

    # Stale save started before expire must not replace JSON or unlink .fresh.
    cache.save([{"v": "stale"}], server_id="srv", metric_type="sleep", started_at=t0 + 1.0)
    assert fresh_path.is_file()
    assert cache.load(server_id="srv", metric_type="sleep") is None

    # Concurrent threads racing expire() and older save() never lose the expire tombstone.
    t_base = time.time()
    cache.save([{"v": "initial"}], server_id="srv", metric_type="water", started_at=t_base - 20.0)
    errors: list[Exception] = []

    def writer_stale() -> None:
        try:
            for i in range(15):
                cache.save(
                    [{"v": f"stale-{i}"}],
                    server_id="srv",
                    metric_type="water",
                    started_at=t_base - 10.0,
                )
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    def expirer() -> None:
        try:
            for _ in range(15):
                cache.expire("water")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=writer_stale)
    t2 = threading.Thread(target=expirer)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert errors == []
    assert cache.load(server_id="srv", metric_type="water") is None

    # P2: `_sweep_stale_unfiltered` respects `.fresh` when `records-all.json` has old mtime.
    unfiltered_dir = tmp_path / "unfiltered"
    c1 = LocalRecordCache(unfiltered_dir, ttl_seconds=600)
    c1.save([{"v": 1}], server_id="srv", metric_type=None, started_at=time.time() - 3600.0)
    assert c1.touch_fresh(server_id="srv", metric_type=None, started_at=time.time()) is True
    # Re-initializing cache must KEEP records-all.json because `.fresh` is within TTL!
    LocalRecordCache(unfiltered_dir, ttl_seconds=600)
    assert (unfiltered_dir / "records-all.json").is_file()
    # Expiring it makes the next init sweep it cleanly.
    c1.expire(None)
    LocalRecordCache(unfiltered_dir, ttl_seconds=600)
    assert not (unfiltered_dir / "records-all.json").exists()

    # P2: TTL=0 writer still invalidates an existing TTL=600 cache on disk,
    # while creating NOTHING when no cache file exists.
    shared_dir = tmp_path / "shared"
    reader_cache = LocalRecordCache(shared_dir, ttl_seconds=600)
    reader_cache.save([{"v": "before"}], server_id="srv", metric_type="food", started_at=time.time())
    assert reader_cache.load(server_id="srv", metric_type="food") is not None

    ttl0_cache = LocalRecordCache(shared_dir, ttl_seconds=0)
    ttl0_cache.expire("food")
    assert reader_cache.load(server_id="srv", metric_type="food") is None

    empty_dir = tmp_path / "ttl0_empty"
    LocalRecordCache(empty_dir, ttl_seconds=0).expire("food")
    assert not empty_dir.exists()


# ── P1-12: aclose() cross-loop safety & CLI/MCP lifecycle cleanup ────────────


def test_cloud_client_aclose_is_safe_across_closed_event_loops_with_real_keepalive_server() -> None:
    class _KeepAliveHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            body = b'{"envelopes":[]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    class _DaemonThreadingHTTPServer(ThreadingHTTPServer):
        daemon_threads = True

    server = _DaemonThreadingHTTPServer(("127.0.0.1", 0), _KeepAliveHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = VaultbeatCloudClient(f"http://127.0.0.1:{port}")
        # Opens a real pooled HTTP/1.1 keep-alive socket on loop 1, then loop 1 closes.
        assert asyncio.run(client.sync("tok")) == []
        assert client._http_client is not None
        # Calling aclose() on loop 2 must NOT raise RuntimeError: Event loop is closed!
        asyncio.run(client.aclose())
        assert client._http_client is None

        # Calling sync + aclose inside the SAME loop closes the underlying AsyncClient cleanly.
        async def same_loop() -> Any:
            await client.sync("tok")
            underlying = client._http_client
            assert underlying is not None and not underlying.is_closed
            await client.aclose()
            return underlying

        closed_client = asyncio.run(same_loop())
        assert closed_client.is_closed
    finally:
        server.shutdown()
        server.server_close()


def test_cli_handlers_and_mcp_lifespan_close_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed: list[str] = []

    class _SpyService:
        async def doctor(self) -> dict[str, Any]:
            return {"ok": True, "checks": []}

        async def poll_once(self) -> Any:
            return type("R", (), {"status": "bound", "server_id": "s1", "request_id": "r1"})()

        async def aclose(self) -> None:
            closed.append("closed")

    monkeypatch.setattr(cli, "_service", lambda _args: _SpyService())
    ns_doc = cli.build_parser().parse_args(["doctor", "--json"])
    assert cli.handle_doctor(ns_doc) == 0
    ns_poll = cli.build_parser().parse_args(["poll"])
    assert cli.handle_poll(ns_poll) == 0
    assert len(closed) == 2

    # Real MCPServer lifespan closes service on shutdown.
    from mcp import Client
    from mcp.server.mcpserver import MCPServer as RealMCPServer

    lifespan_closed: list[bool] = []
    orig_aclose = VaultbeatLocalService.aclose

    async def spy_aclose(self: VaultbeatLocalService) -> None:
        lifespan_closed.append(True)
        await orig_aclose(self)

    monkeypatch.setattr(VaultbeatLocalService, "aclose", spy_aclose)
    captured_server: list[Any] = []
    orig_run = RealMCPServer.run

    def capture_run(self: Any, *args: Any, **kwargs: Any) -> None:
        captured_server.append(self)

    monkeypatch.setattr(RealMCPServer, "run", capture_run)
    try:
        run_mcp_server(ConfigStore(tmp_path / "mcp-config.json"), transport="stdio")
    finally:
        monkeypatch.setattr(RealMCPServer, "run", orig_run)

    assert len(captured_server) == 1

    async def open_and_close() -> None:
        async with Client(captured_server[0]) as client:
            tools_list = await client.list_tools()
            assert len(tools_list.tools) == 35

    asyncio.run(open_and_close())
    assert lifespan_closed == [True]


# ── P1-13: Same-second delete/update symptom & state_of_mind non-resurrection ─


def test_same_second_delete_and_update_symptom_and_state_of_mind_never_resurrect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vaultbeat_mcp_local import service as service_mod

    frozen = datetime(2026, 12, 8, 10, 0, 0, 500_000, tzinfo=UTC)

    class _FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return frozen if tz is UTC else frozen.astimezone(tz)

    monkeypatch.setattr(service_mod, "datetime", _FrozenDateTime)

    service, cloud, _pub = _bound_service_with_owner_identity(tmp_path)

    # 1. Same-second log_symptom -> update_symptom -> delete_symptom (with newest-first order!).
    logged = asyncio.run(service.log_symptom(symptom_type="headache", severity="mild"))
    entry_id = logged["entry_id"]
    updated = asyncio.run(service.update_symptom(entry_id=entry_id, severity="severe"))
    assert updated["entry"]["severity"] == "severe"

    # Reverse cloud envelope order to mimic SQL `created_at DESC` ([newest, ..., oldest]).
    cloud.envelopes.reverse()
    sym_before_del = asyncio.run(service.symptom_summary(owner=cloud.owner_user_id, fresh=True))
    assert sym_before_del["owners"][0]["reported"][0]["severity"] == "severe"

    asyncio.run(service.delete_symptom(entry_id=entry_id))
    # Ensure tombstone comes BEFORE live rows (worst case for tie-breaking).
    cloud.envelopes = list(reversed(cloud.envelopes))
    sym_after_del = asyncio.run(service.symptom_summary(owner=cloud.owner_user_id, fresh=True))
    assert sym_after_del["total_reported_count"] == 0
    with pytest.raises(VaultbeatArgumentRefusedError, match="already deleted"):
        asyncio.run(service.delete_symptom(entry_id=entry_id))

    # 2. Same-second log_state_of_mind -> delete_state_of_mind.
    mood = asyncio.run(service.log_state_of_mind(valence=-0.4, labels=["stressed"]))
    mood_id = mood["entry_id"]
    asyncio.run(service.delete_state_of_mind(entry_id=mood_id))
    cloud.envelopes = list(reversed(cloud.envelopes))
    som_after = asyncio.run(service.state_of_mind_summary(owner=cloud.owner_user_id, fresh=True))
    assert som_after["total_record_count"] == 0
    with pytest.raises(VaultbeatArgumentRefusedError, match="already deleted"):
        asyncio.run(service.delete_state_of_mind(entry_id=mood_id))

    # 3. Direct equal-timestamp tie-break: tombstone MUST beat live even with identical updatedAt.
    tie_id = "symptom-" + "a" * 32
    pub = service.store.require_bound().public_key_base64
    live_env = _make_envelope(
        pub,
        json.dumps(
            {
                "entryID": tie_id,
                "symptomType": "fatigue",
                "severity": "moderate",
                "localDate": "2026-12-08",
                "createdAt": "2026-12-08T10:00:00Z",
                "updatedAt": "2026-12-08T10:00:00Z",
            }
        ).encode(),
        metric_type="symptom",
        envelope_id="env-tie-live",
        blob_id=tie_id,
        owner_user_id=cloud.owner_user_id,
    )
    tomb_env = _make_envelope(
        pub,
        json.dumps(
            {"entryID": tie_id, "deleted": True, "updatedAt": "2026-12-08T10:00:00Z"}
        ).encode(),
        metric_type="symptom",
        envelope_id="env-tie-tomb",
        blob_id="symptom-" + "b" * 32,
        owner_user_id=cloud.owner_user_id,
    )
    for order in ([tomb_env, live_env], [live_env, tomb_env]):
        cloud.envelopes = list(order)
        res = asyncio.run(service.symptom_summary(owner=cloud.owner_user_id, fresh=True))
        assert res["total_reported_count"] == 0


# ── P1-17(a): Retention / purge copy aligned with /privacy ───────────────────


def test_trial_expired_copy_is_honest_about_iphone_vs_cloud_retention(tmp_path: Path) -> None:
    card = format_trial_expired_markdown("2026-10-01T00:00:00Z")
    payload = trial_expired_structured_payload("2026-10-01T00:00:00Z")
    instr = server_instructions(demo=False, trial_ends_at="2020-01-01T00:00:00Z", is_bound=True)
    err_msg = str(VaultbeatTrialExpiredError("2026-10-01T00:00:00Z"))

    service, _cloud, _pub = _bound_service_with_owner_identity(tmp_path)
    now = datetime(2026, 10, 1, 12, 0, 0, tzinfo=UTC)
    service.store.update(trial_ends_at="2026-10-02T06:00:00Z")
    active_status_note = service.status()["access"]["note"]
    service._last_bound_trial_ends_at = "2026-10-02T06:00:00Z"
    expiring_note = service.access_note_if_expiring(now=now) or ""
    service.store.update(trial_ends_at="2020-01-01T00:00:00Z")
    past_status_note = service.status()["access"]["note"]

    for text in (
        card,
        payload["message"],
        instr,
        err_msg,
        active_status_note,
        past_status_note,
        expiring_note,
    ):
        assert "https://vaultbeat.app/privacy" in text, text
        assert "iPhone" in text, text
        assert "in your Vaultbeat account" not in text, text
        assert "expiry deletes nothing" not in text.lower(), text
        assert "nothing gets deleted" not in text.lower(), text
        assert "stays readable" not in text.lower(), text
        assert "3-day" not in text.lower() and "30-day" not in text.lower(), text


def test_vaultbeat_urls_have_no_trailing_punctuation_glued() -> None:
    """GitHub #178: Bing indexed https://vaultbeat.app/privacy. (404) because
    English punctuation sat flush against the URL in MCP prose strings."""
    import ast
    import re

    glued_re = re.compile(
        r"(?:https?://)?vaultbeat\.app(?:/[A-Za-z0-9/._-]*)?[.,;:)\]!?'\"](?=$|[\s.,;:)\]!'\"?])"
    )

    def _scan_source(source: str, label: str) -> list[str]:
        tree = ast.parse(source, filename=label)
        found: list[str] = []
        joined_children: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                parts: list[str] = []
                for val in node.values:
                    joined_children.add(id(val))
                    if isinstance(val, ast.Constant) and isinstance(val.value, str):
                        parts.append(val.value)
                    else:
                        parts.append("X")
                text = "".join(parts)
                for match in glued_re.finditer(text):
                    found.append(f"{label}:{node.lineno}: {match.group(0)!r}")
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if id(node) in joined_children:
                    continue
                for match in glued_re.finditer(node.value):
                    found.append(f"{label}:{node.lineno}: {match.group(0)!r}")
        return found

    # Self-test: allow clean asset paths (.txt/.png/.json), catch glued prose
    # punctuation across plain URLs, bare hostnames, and f-strings.
    assert _scan_source('a = "https://vaultbeat.app/llms.txt"', "ok") == []
    assert _scan_source('a = "https://vaultbeat.app/icon.png next"', "ok") == []
    assert _scan_source('a = "see https://vaultbeat.app/privacy for details"', "ok") == []
    assert len(_scan_source('a = "at vaultbeat.app/privacy."', "bad")) == 1
    assert len(_scan_source('a = f"at https://vaultbeat.app/{slug}."', "bad")) == 1
    assert len(_scan_source('a = "see https://vaultbeat.app)"', "bad")) == 1

    src_root = Path(__file__).resolve().parents[1] / "src" / "vaultbeat_mcp_local"
    hits: list[str] = []
    for path in sorted(src_root.rglob("*.py")):
        hits.extend(_scan_source(path.read_text(encoding="utf-8"), path.name))
    assert not hits, "Trailing punctuation glued to vaultbeat.app URL:\n" + "\n".join(hits)


# ── P2 MCP fixes: _owner_unknown_note, "..", limits, rounding, sexual_activity ─


def test_all_eight_partner_tools_attach_owner_unknown_note_on_legacy_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, cloud, pub = _bound_service(tmp_path)
    # Legacy binding: owner_user_id is None!
    assert service.person_owner() is None
    owner = "11111111-0000-0000-0000-000000000001"
    cloud.envelopes = [
        _make_envelope(
            pub,
            _sleep_payload(
                "2026-09-11T00:00:00Z",
                "2026-09-10T15:00:00Z",
                "2026-09-10T23:00:00Z",
                [
                    {
                        "stage": "asleepCore",
                        "startDate": "2026-09-10T15:00:00Z",
                        "endDate": "2026-09-10T23:00:00Z",
                        "sourceIdentifier": "com.apple.health.watch",
                    }
                ],
            ),
            metric_type="sleep",
            envelope_id="env-slp-1",
            blob_id="sleep-1",
            owner_user_id=owner,
        ),
        _make_envelope(
            pub,
            json.dumps(
                {
                    "dayID": "men-1",
                    "dayStartDate": "2026-09-10T12:00:00Z",
                    "samples": [
                        {
                            "startDate": "2026-09-10T12:00:00Z",
                            "endDate": "2026-09-10T12:00:00Z",
                            "flow": "medium",
                        }
                    ],
                }
            ).encode(),
            metric_type="menstrual",
            envelope_id="env-men-1",
            blob_id="men-1",
            owner_user_id=owner,
        ),
        *[
            _make_envelope(
                pub,
                json.dumps(
                    {
                        "dayID": f"act-{d}",
                        "dayStartDate": f"2026-09-{d:02d}T12:00:00Z",
                        "stepCount": 7000 + d * 100,
                        "activeEnergyKcal": 400.0 + d,
                    }
                ).encode(),
                metric_type="activity",
                envelope_id=f"env-act-{d}",
                blob_id=f"act-{d}",
                owner_user_id=owner,
            )
            for d in range(1, 10)
        ],
    ]

    tools = _capture_tools(monkeypatch)
    monkeypatch.setattr(
        "vaultbeat_mcp_local.mcp_server.VaultbeatLocalService",
        lambda *_args, **_kwargs: service,
    )
    run_mcp_server(service.store, transport="stdio")

    calls: list[tuple[str, dict[str, Any]]] = [
        ("get_menstrual_cycle", {"partner": True}),
        ("get_sleep_detail", {"partner": True}),
        ("get_sleep_nights", {"partner": True}),
        ("get_metric", {"series": "steps", "days": 7, "partner": True}),
        ("list_metric_series", {"partner": True}),
        ("get_metric_trend", {"series": "steps", "days": 7, "partner": True}),
        ("compare_metric_periods", {"series": "steps", "days": 3, "partner": True}),
        ("correlate_metric_series", {"series_a": "steps", "series_b": "active_energy", "days": 7, "partner": True}),
    ]
    for name, kwargs in calls:
        res = asyncio.run(tools[name](**kwargs))
        assert res.get("owner_unknown") is True, (name, res)
        assert "warning" in res and "re-pair" in res["warning"], (name, res)


def test_compare_periods_rejects_empty_bounds_and_readers_reject_non_positive_limits_and_days(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, cloud, pub = _bound_service_with_owner_identity(tmp_path)
    owner = cloud.owner_user_id

    # `period=".."` / `baseline=".."` rejected cleanly.
    bad_p = asyncio.run(
        service.metric_compare_periods(
            series="steps", period="..", baseline="2026-11-01..2026-11-15", owner=owner
        )
    )
    assert bad_p["error"] == "invalid_period"
    bad_b = asyncio.run(
        service.metric_compare_periods(
            series="steps", period="2026-11-01..2026-11-15", baseline=" .. ", owner=owner
        )
    )
    assert bad_b["error"] == "invalid_baseline"

    # Invalid limits (0, -1, True) rejected across readers.
    for bad_limit in (0, -1, True):
        assert asyncio.run(service.sleep_nights(limit=bad_limit))["error"] == "invalid_limit"  # type: ignore[arg-type]
        assert asyncio.run(service.sleep_detail_records(limit=bad_limit))["error"] == "invalid_limit"  # type: ignore[arg-type]
        assert asyncio.run(service.food_summary(limit=bad_limit))["error"] == "invalid_limit"  # type: ignore[arg-type]
        assert asyncio.run(service.strength_summary(limit=bad_limit))["error"] == "invalid_limit"  # type: ignore[arg-type]
        assert asyncio.run(service.symptom_summary(limit=bad_limit))["error"] == "invalid_limit"  # type: ignore[arg-type]
        assert asyncio.run(service.state_of_mind_summary(limit=bad_limit))["error"] == "invalid_limit"  # type: ignore[arg-type]
        assert asyncio.run(service.notes_summary(limit=bad_limit))["error"] == "invalid_limit"  # type: ignore[arg-type]
        assert asyncio.run(service.workout_records(limit=bad_limit))["error"] == "invalid_limit"  # type: ignore[arg-type]
        assert asyncio.run(service.menstrual_cycle_summary(limit=bad_limit))["error"] == "invalid_limit"  # type: ignore[arg-type]
        assert asyncio.run(service.intraday_values(limit=bad_limit))["error"] == "invalid_limit"  # type: ignore[arg-type]

    for bad_days in (0, -5, True):
        assert asyncio.run(service.metric_values(series="steps", days=bad_days))["error"] == "invalid_days"  # type: ignore[arg-type]
        assert asyncio.run(service.metric_trend(series="steps", days=bad_days))["error"] == "invalid_days"  # type: ignore[arg-type]
        assert asyncio.run(service.metric_compare_periods(series="steps", days=bad_days))["error"] == "invalid_days"  # type: ignore[arg-type]
        assert asyncio.run(service.metric_correlate(series_a="steps", series_b="active_energy", days=bad_days))["error"] == "invalid_days"  # type: ignore[arg-type]
        assert asyncio.run(service.total_energy_burned(days=bad_days))["error"] == "invalid_days"  # type: ignore[arg-type]

    # `series_overview` rounds IEEE-754 float noise to 3 decimals.
    cloud.envelopes = [
        _make_envelope(
            pub,
            json.dumps(
                {
                    "dayID": "act-float",
                    "dayStartDate": "2026-12-01T12:00:00Z",
                    "stepCount": 1000,
                    "oxygenSaturationPct": 0.9800000000000001 * 100,
                    "walkingSpeedMps": 1.3333333333333333,
                }
            ).encode(),
            metric_type="activity",
            envelope_id="env-act-float",
            blob_id="act-float",
            owner_user_id=owner,
        )
    ]
    overview = {row["series"]: row for row in asyncio.run(service.series_overview(owner=owner, fresh=True))}
    assert overview["walking_speed_mps"]["latest"] == 1.333
    assert overview["spo2_pct"]["latest"] == 98.0

    # `get_sexual_activity` defaults `limit=None` when `since`/`until` is passed, `90` when omitted.
    tools = _capture_tools(monkeypatch)
    seen_kwargs: list[dict[str, Any]] = []

    async def spy_sa(self: Any, **kwargs: Any) -> dict[str, Any]:
        seen_kwargs.append(kwargs)
        return {"entries": [], "coverage": {"days_covered": 0, "total_available": 0}}

    monkeypatch.setattr(VaultbeatLocalService, "sexual_activity_summary", spy_sa)
    run_mcp_server(ConfigStore(tmp_path / "sa-config.json"), transport="stdio")

    asyncio.run(tools["get_sexual_activity"]())
    assert seen_kwargs[-1]["limit"] == 90
    asyncio.run(tools["get_sexual_activity"](since="2026-10-01", until="2026-10-31"))
    assert seen_kwargs[-1]["limit"] is None
    asyncio.run(tools["get_sexual_activity"](since="2026-10-01", limit=15))
    assert seen_kwargs[-1]["limit"] == 15
    assert PARTNER_EMPTY_HINT  # keep import checked
