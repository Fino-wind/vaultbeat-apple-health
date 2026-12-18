"""Regression tests for cached undecryptable blob skipping and cloud probe headers.

Guards against infinite re-fetch / re-report storms when an undecryptable blob
remains unchanged at the same Postgres xmin, while ensuring automatic recovery
the moment its xmin advances (repaired) or the local private key changes.
"""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

import pytest
from test_catalog_sync import (  # type: ignore[import-not-found]
    _catalog_service,
    _seed,
    _sleep_payload,
)
from test_service import _make_envelope  # type: ignore[import-not-found]

from vaultbeat_mcp_local.cache import UNDECRYPTABLE_RETRY_TTL_SECONDS
from vaultbeat_mcp_local.client import VaultbeatCloudError, _user_agent
from vaultbeat_mcp_local.crypto import generate_x25519_keypair


def _tamper_ciphertext(envelope: dict[str, Any]) -> dict[str, Any]:
    raw_ct = bytearray(base64.b64decode(envelope["encrypted_sleep_blobs"]["ciphertext"]))
    raw_ct[-1] ^= 0xFF
    envelope["encrypted_sleep_blobs"]["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    return envelope


def test_unchanged_undecryptable_skips_refetch_and_recovers_when_xmin_advances(
    tmp_path: Path,
) -> None:
    service, cloud, public_key = _catalog_service(tmp_path)
    _seed(cloud, public_key, ["2026-07-20"])

    bad_env = _tamper_ciphertext(
        _make_envelope(
            public_key,
            _sleep_payload("2026-07-19"),
            metric_type="sleep",
            envelope_id="env-broken-1",
            blob_id="blob-broken-1",
        )
    )
    cloud.envelopes.append(bad_env)
    cloud.xmins["blob-broken-1"] = "150"

    reported: list[list[dict[str, str]]] = []

    async def record_report(_token: str, *, items: list[dict[str, str]]) -> dict[str, Any]:
        reported.append(list(items))
        return {"ok": True}

    cloud.report_decrypt_failures = record_report  # type: ignore[attr-defined]

    # Sync 1: broken blob is fetched, fails decrypt, reported once, and cached at xmin 150.
    recs1, errs1 = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert [r.blob_id for r in recs1] == ["blob-2026-07-20"]
    assert len(errs1) == 1 and "env-broken-1" in errs1[0]
    assert reported == [[{"blob_id": "blob-broken-1", "metric_type": "sleep"}]]

    cache_raw = json.loads((tmp_path / "cache" / "records-sleep.json").read_text(encoding="utf-8"))
    assert cache_raw["undecryptable_xmins"] == {"blob-broken-1": "150"}
    assert "identity_fingerprint" in cache_raw

    # Sync 2: new good blob arrives while blob-broken-1 stays at xmin 150.
    # Only the new blob is fetched; broken blob is NOT re-fetched or re-reported,
    # while its error stays visible.
    cloud.blob_fetches.clear()
    cloud.envelopes.append(
        _make_envelope(
            public_key,
            _sleep_payload("2026-07-21"),
            metric_type="sleep",
            envelope_id="env-2026-07-21",
            blob_id="blob-2026-07-21",
        )
    )
    cloud.xmins["blob-2026-07-21"] = "200"

    recs2, errs2 = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert sorted(r.blob_id for r in recs2) == ["blob-2026-07-20", "blob-2026-07-21"]
    assert cloud.blob_fetches == [["blob-2026-07-21"]]
    assert len(reported) == 1
    assert errs2 == errs1

    # Sync 3: owner/partner repairs blob-broken-1 -> xmin advances to 250.
    # It is evicted from undecryptable_xmins, re-fetched, and decrypted cleanly.
    cloud.blob_fetches.clear()
    cloud.envelopes = [e for e in cloud.envelopes if e.get("blob_id") != "blob-broken-1"]
    cloud.envelopes.append(
        _make_envelope(
            public_key,
            _sleep_payload("2026-07-19"),
            metric_type="sleep",
            envelope_id="env-broken-1",
            blob_id="blob-broken-1",
        )
    )
    cloud.xmins["blob-broken-1"] = "250"

    recs3, errs3 = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert sorted(r.blob_id for r in recs3) == [
        "blob-2026-07-20",
        "blob-2026-07-21",
        "blob-broken-1",
    ]
    assert cloud.blob_fetches == [["blob-broken-1"]]
    assert errs3 == []
    assert len(reported) == 1

    cache_after = json.loads((tmp_path / "cache" / "records-sleep.json").read_text(encoding="utf-8"))
    assert cache_after["undecryptable_xmins"] == {}


def test_undecryptable_blob_rereported_once_when_xmin_advances_still_broken(
    tmp_path: Path,
) -> None:
    service, cloud, public_key = _catalog_service(tmp_path)
    _seed(cloud, public_key, ["2026-07-20"])
    bad_env = _tamper_ciphertext(
        _make_envelope(
            public_key,
            _sleep_payload("2026-07-19"),
            metric_type="sleep",
            envelope_id="env-broken-2",
            blob_id="blob-broken-2",
        )
    )
    cloud.envelopes.append(bad_env)
    cloud.xmins["blob-broken-2"] = "150"

    reported: list[list[dict[str, str]]] = []

    async def record_report(_token: str, *, items: list[dict[str, str]]) -> dict[str, Any]:
        reported.append(list(items))
        return {"ok": True}

    cloud.report_decrypt_failures = record_report  # type: ignore[attr-defined]

    asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert len(reported) == 1

    # Bump xmin while ciphertext remains corrupt -> re-fetched & re-reported once.
    cloud.blob_fetches.clear()
    cloud.xmins["blob-broken-2"] = "260"
    asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert cloud.blob_fetches == [["blob-broken-2"]]
    assert len(reported) == 2

    # Next change on another blob does not re-fetch or re-report xmin 260.
    cloud.blob_fetches.clear()
    cloud.xmins["blob-2026-07-20"] = "300"
    asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert cloud.blob_fetches == [["blob-2026-07-20"]]
    assert len(reported) == 2


def test_local_private_key_change_evicts_undecryptable_even_when_digest_is_unchanged(
    tmp_path: Path,
) -> None:
    service, cloud, _initial_pub = _catalog_service(tmp_path)
    other_priv, other_pub = generate_x25519_keypair()

    # Blob sealed to `other_pub` cannot be decrypted by the initial keypair.
    cloud.envelopes = [
        _make_envelope(
            other_pub,
            _sleep_payload("2026-07-20"),
            metric_type="sleep",
            envelope_id="env-key-swap-1",
            blob_id="blob-key-swap-1",
        )
    ]
    cloud.xmins = {"blob-key-swap-1": "400"}

    recs1, errs1 = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert recs1 == []
    assert len(errs1) == 1

    cache_raw = json.loads((tmp_path / "cache" / "records-sleep.json").read_text(encoding="utf-8"))
    assert cache_raw["undecryptable_xmins"] == {"blob-key-swap-1": "400"}

    # Swap local config's keypair to `other_priv`/`other_pub` (same server_id, same digest).
    bound = service.store.require_bound()
    swapped = bound.__class__(
        **{
            **bound.__dict__,
            "private_key_base64": other_priv,
            "public_key_base64": other_pub,
        }
    )
    service.store.save(swapped)

    # Even a non-fresh read (within TTL) must detect the changed identity_fingerprint,
    # miss the cache, evict undecryptable_xmins, re-fetch, and decrypt cleanly.
    cloud.blob_fetches.clear()
    recs2, errs2 = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=False))
    assert [r.blob_id for r in recs2] == ["blob-key-swap-1"]
    assert errs2 == []
    assert cloud.blob_fetches == [["blob-key-swap-1"]]


def test_all_undecryptable_kind_preserves_errors_without_reusable_records(
    tmp_path: Path,
) -> None:
    service, cloud, public_key = _catalog_service(tmp_path)
    cloud.envelopes = [
        _tamper_ciphertext(
            _make_envelope(
                public_key,
                _sleep_payload("2026-07-20"),
                metric_type="sleep",
                envelope_id="env-bad-a",
                blob_id="blob-bad-a",
            )
        ),
        _tamper_ciphertext(
            _make_envelope(
                public_key,
                _sleep_payload("2026-07-21"),
                metric_type="sleep",
                envelope_id="env-bad-b",
                blob_id="blob-bad-b",
            )
        ),
    ]
    cloud.xmins = {"blob-bad-a": "10", "blob-bad-b": "11"}

    recs1, errs1 = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert recs1 == []
    assert len(errs1) == 2

    # Add a third broken blob -> only the new one is fetched, all 3 errors survive.
    cloud.blob_fetches.clear()
    cloud.envelopes.append(
        _tamper_ciphertext(
            _make_envelope(
                public_key,
                _sleep_payload("2026-07-22"),
                metric_type="sleep",
                envelope_id="env-bad-c",
                blob_id="blob-bad-c",
            )
        )
    )
    cloud.xmins["blob-bad-c"] = "12"

    recs2, errs2 = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert recs2 == []
    assert cloud.blob_fetches == [["blob-bad-c"]]
    assert len(errs2) == 3


def test_failed_decrypt_failure_report_retries_on_next_sync_then_freezes(
    tmp_path: Path,
) -> None:
    service, cloud, public_key = _catalog_service(tmp_path)
    _seed(cloud, public_key, ["2026-07-20"])
    cloud.envelopes.append(
        _tamper_ciphertext(
            _make_envelope(
                public_key,
                _sleep_payload("2026-07-19"),
                metric_type="sleep",
                envelope_id="env-flaky-report",
                blob_id="blob-flaky-report",
            )
        )
    )
    cloud.xmins["blob-flaky-report"] = "150"

    attempts = 0

    async def flaky_report(_token: str, *, items: list[dict[str, str]]) -> dict[str, Any]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise VaultbeatCloudError("Cloud request failed: HTTP 503", status_code=503)
        return {"ok": True}

    cloud.report_decrypt_failures = flaky_report  # type: ignore[attr-defined]

    # Sync 1: report fails -> blob must NOT be frozen into undecryptable_xmins yet.
    asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert attempts == 1
    cache_after_fail = json.loads(
        (tmp_path / "cache" / "records-sleep.json").read_text(encoding="utf-8")
    )
    assert cache_after_fail["undecryptable_xmins"] == {}

    # Sync 2: retries and succeeds -> now frozen at xmin 150.
    asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert attempts == 2
    cache_after_ok = json.loads(
        (tmp_path / "cache" / "records-sleep.json").read_text(encoding="utf-8")
    )
    assert cache_after_ok["undecryptable_xmins"] == {"blob-flaky-report": "150"}

    # Sync 3: another blob changes -> broken blob is skipped and NOT re-reported.
    cloud.blob_fetches.clear()
    cloud.xmins["blob-2026-07-20"] = "999"
    asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert cloud.blob_fetches == [["blob-2026-07-20"]]
    assert attempts == 2


def test_legacy_cache_json_missing_undecryptable_fields_is_backward_compatible(
    tmp_path: Path,
) -> None:
    service, cloud, public_key = _catalog_service(tmp_path)
    _seed(cloud, public_key, ["2026-07-20"])
    asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))

    cache_path = tmp_path / "cache" / "records-sleep.json"
    raw = json.loads(cache_path.read_text(encoding="utf-8"))
    raw.pop("undecryptable_xmins", None)
    raw.pop("undecryptable_errors", None)
    raw.pop("undecryptable_reported_at", None)
    raw.pop("identity_fingerprint", None)
    cache_path.write_text(json.dumps(raw), encoding="utf-8")

    server_id = service.store.require_bound().server_id or ""
    persisted = service.cache.load_persisted(server_id=server_id, metric_type="sleep")
    assert persisted is not None
    assert persisted.undecryptable_xmins == {}
    assert persisted.undecryptable_errors == {}
    assert persisted.undecryptable_reported_at == {}
    assert persisted.identity_fingerprint is None

    # TTL load also stays compatible with pre-upgrade files.
    recs, errs = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=False))
    assert [r.blob_id for r in recs] == ["blob-2026-07-20"]
    assert errs == []


def test_probe_cloud_sends_package_user_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import httpx

    service, _cloud, _pub = _catalog_service(tmp_path)
    seen: list[dict[str, Any]] = []

    class _Resp:
        status_code = 401

    def fake_get(url: str, **kwargs: Any) -> _Resp:
        seen.append({"url": url, "kwargs": kwargs})
        return _Resp()

    monkeypatch.setattr(httpx, "get", fake_get)

    ok, detail = service._probe_cloud("https://api.vaultbeat.app/functions/v1")
    assert ok is True
    assert "HTTP 401" in detail
    assert len(seen) == 1
    assert seen[0]["url"] == "https://api.vaultbeat.app/functions/v1/mcp-sync"
    headers = seen[0]["kwargs"].get("headers") or {}
    assert headers.get("user-agent") == _user_agent()
    assert not headers.get("user-agent", "").startswith("python-httpx")


def test_undecryptable_entry_expires_after_48h_ttl_even_with_unchanged_digest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Frozen undecryptable entries skip refetches within 48h, then expire and
    re-report before Postgres's 7-day ticket GC deletes them — even if no other
    blob in that kind changed (digest unchanged)."""
    import vaultbeat_mcp_local.cache as cache_mod
    import vaultbeat_mcp_local.service as service_mod

    now = [1_800_000_000.0]
    monkeypatch.setattr(service_mod.time, "time", lambda: now[0])
    monkeypatch.setattr(cache_mod.time, "time", lambda: now[0])

    service, cloud, public_key = _catalog_service(tmp_path)
    _seed(cloud, public_key, ["2026-07-20"])
    cloud.envelopes.append(
        _tamper_ciphertext(
            _make_envelope(
                public_key,
                _sleep_payload("2026-07-19"),
                metric_type="sleep",
                envelope_id="env-ttl-1",
                blob_id="blob-ttl-1",
            )
        )
    )
    cloud.xmins["blob-ttl-1"] = "150"

    reported: list[list[dict[str, str]]] = []

    async def record_report(_token: str, *, items: list[dict[str, str]]) -> dict[str, Any]:
        reported.append(list(items))
        return {"ok": True}

    cloud.report_decrypt_failures = record_report  # type: ignore[attr-defined]

    # Sync 1 at t=0: fetched, fails decrypt, reported once, stamped with reported_at.
    asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert len(reported) == 1
    cache_path = tmp_path / "cache" / "records-sleep.json"
    raw1 = json.loads(cache_path.read_text(encoding="utf-8"))
    assert raw1["undecryptable_xmins"] == {"blob-ttl-1": "150"}
    assert raw1["undecryptable_reported_at"] == {"blob-ttl-1": now[0]}

    # Sync 2 at t=+24h with an unrelated change: broken blob skipped AND its
    # original `reported_at` timestamp is preserved (never slid forward).
    now[0] += 24 * 3600.0
    cloud.blob_fetches.clear()
    cloud.xmins["blob-2026-07-20"] = "200"
    asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert cloud.blob_fetches == [["blob-2026-07-20"]]
    assert len(reported) == 1
    raw2 = json.loads(cache_path.read_text(encoding="utf-8"))
    assert raw2["undecryptable_reported_at"] == {"blob-ttl-1": 1_800_000_000.0}

    # Sync 3 at t=+48h+1s with ZERO digest changes: TTL expired, so ONLY the
    # expired undecryptable blob is re-fetched and re-reported (healthy blob stays cached).
    now[0] = 1_800_000_000.0 + UNDECRYPTABLE_RETRY_TTL_SECONDS + 1.0
    cloud.blob_fetches.clear()
    recs3, errs3 = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=False))
    assert [r.blob_id for r in recs3] == ["blob-2026-07-20"]
    assert len(errs3) == 1 and "env-ttl-1" in errs3[0]
    assert cloud.blob_fetches == [["blob-ttl-1"]]
    assert len(reported) == 2
    raw3 = json.loads(cache_path.read_text(encoding="utf-8"))
    assert raw3["undecryptable_reported_at"] == {"blob-ttl-1": now[0]}


def test_null_xmin_is_never_frozen_as_string_none(tmp_path: Path) -> None:
    """Explicit JSON `{"xmin": null}` must NEVER stringify to `'None'` and freeze
    into `undecryptable_xmins`."""
    service, cloud, public_key = _catalog_service(tmp_path)
    cloud.envelopes = [
        _tamper_ciphertext(
            _make_envelope(
                public_key,
                _sleep_payload("2026-07-19"),
                metric_type="sleep",
                envelope_id="env-null-xmin",
                blob_id="blob-null-xmin",
            )
        )
    ]

    async def null_xmin_catalog(_token: str, *, metric_type: str | None = None) -> list[dict[str, Any]]:
        return [{"blob_id": "blob-null-xmin", "xmin": None}]

    cloud.sync_catalog = null_xmin_catalog  # type: ignore[method-assign]

    recs, errs = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert recs == []
    assert len(errs) == 1

    cache_raw = json.loads((tmp_path / "cache" / "records-sleep.json").read_text(encoding="utf-8"))
    assert cache_raw["undecryptable_xmins"] == {}
    assert "None" not in json.dumps(cache_raw["undecryptable_xmins"])


def test_corrupt_cache_missing_error_line_refetches_instead_of_dropping_error(
    tmp_path: Path,
) -> None:
    """If a cache file contains `undecryptable_xmins[bid]` without a matching
    `undecryptable_errors[bid]`, `_plan_incremental_sync` must re-fetch the blob
    rather than silently dropping its error line."""
    service, cloud, public_key = _catalog_service(tmp_path)
    _seed(cloud, public_key, ["2026-07-20"])
    cloud.envelopes.append(
        _tamper_ciphertext(
            _make_envelope(
                public_key,
                _sleep_payload("2026-07-19"),
                metric_type="sleep",
                envelope_id="env-corrupt-1",
                blob_id="blob-corrupt-err",
            )
        )
    )
    cloud.xmins["blob-corrupt-err"] = "150"

    asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))

    # Corrupt cache on disk by stripping the error line while keeping xmin & reported_at.
    cache_path = tmp_path / "cache" / "records-sleep.json"
    raw = json.loads(cache_path.read_text(encoding="utf-8"))
    raw["undecryptable_errors"] = {}
    cache_path.write_text(json.dumps(raw), encoding="utf-8")

    cloud.blob_fetches.clear()
    recs, errs = asyncio.run(service.sync_decrypted_records(metric_type="sleep", fresh=True))
    assert [r.blob_id for r in recs] == ["blob-2026-07-20"]
    assert cloud.blob_fetches == [["blob-corrupt-err"]]
    assert len(errs) == 1 and "env-corrupt-1" in errs[0]
