"""Comprehensive tests for sexual activity MCP tools (#38, #150)."""

from __future__ import annotations

import asyncio
import json
import math
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp import Client
from mcp.server.mcpserver import MCPServer
from test_service import FakeCloudClient, _make_envelope

from vaultbeat_mcp_local.client import VaultbeatCloudClient
from vaultbeat_mcp_local.crypto import VaultbeatCryptoError, generate_x25519_keypair
from vaultbeat_mcp_local.demo import DEMO_OWNER_ID, DEMO_PARTNER_ID, demo_records
from vaultbeat_mcp_local.mcp_server import run_mcp_server
from vaultbeat_mcp_local.service import (
    KNOWN_METRIC_TYPES,
    METRIC_SEXUAL_ACTIVITY,
    PARTNER_EMPTY_HINT,
    VaultbeatArgumentRefusedError,
    VaultbeatLocalService,
    parse_sexual_activity_entry,
)
from vaultbeat_mcp_local.store import ConfigStore

OWNER_UUID = "11111111-2222-4333-8444-555555555555"
PARTNER_UUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


def _bound_service(tmp_path: Path) -> tuple[VaultbeatLocalService, FakeCloudClient, str]:
    config_path = tmp_path / "config.json"
    cloud = FakeCloudClient()
    cloud.owner_user_id = OWNER_UUID
    _owner_priv, owner_pub = generate_x25519_keypair()
    cloud.owner_public_key_base64 = owner_pub
    cloud.owner_device_id = "device-owner-1"
    service = VaultbeatLocalService(ConfigStore(config_path), cloud)
    service.start_binding(server_name="Test MCP", api_base_url="https://api.test")
    asyncio.run(service.poll_once())
    config = ConfigStore(config_path).require_bound()
    return service, cloud, config.public_key_base64


def _sexual_payloads(service: VaultbeatLocalService) -> dict[str, dict[str, Any]]:
    records, _errors = asyncio.run(
        service._records_for_metric(METRIC_SEXUAL_ACTIVITY, limit=None, fresh=True)
    )
    return {rec.blob_id: rec.payload for rec in records}


def _add_sexual_blob(
    cloud: FakeCloudClient,
    public_key: str,
    payload: dict[str, Any],
    *,
    owner_user_id: str,
    blob_id: str | None = None,
    envelope_id: str | None = None,
) -> None:
    bid = blob_id or payload["entryID"]
    cloud.envelopes.append(
        _make_envelope(
            public_key,
            json.dumps(payload).encode("utf-8"),
            metric_type=METRIC_SEXUAL_ACTIVITY,
            envelope_id=envelope_id or f"env-{bid}",
            blob_id=bid,
            owner_user_id=owner_user_id,
        )
    )


def _add_menstrual_sexual_blob(
    cloud: FakeCloudClient,
    public_key: str,
    *,
    day_id: str,
    day_start: str,
    samples: list[dict[str, Any]],
    owner_user_id: str,
    envelope_id: str | None = None,
) -> None:
    payload = {
        "dayID": day_id,
        "dayStartDate": day_start,
        "samples": [],
        "sexualActivity": samples,
    }
    cloud.envelopes.append(
        _make_envelope(
            public_key,
            json.dumps(payload).encode("utf-8"),
            metric_type="menstrual",
            envelope_id=envelope_id or f"env-{day_id}",
            blob_id=day_id,
            owner_user_id=owner_user_id,
        )
    )


def _build_real_server(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(MCPServer, "run", lambda self, **kwargs: captured.__setitem__("mcp", self))
    run_mcp_server(ConfigStore(tmp_path / "config.json"), transport="stdio")
    return captured["mcp"]


def _call_mcp_tool(server: Any, name: str, args: dict[str, Any] | None = None) -> tuple[bool, str]:
    async def _go() -> Any:
        async with Client(server) as client:
            return await client.call_tool(name, args or {})

    result = asyncio.run(_go())
    text = result.content[0].text if result.content else ""
    return bool(result.is_error), text


# ── 1. Metric registry & HTTP client contract ────────────────────────────────


def test_sexual_activity_is_the_20th_known_metric_type() -> None:
    assert METRIC_SEXUAL_ACTIVITY == "sexual_activity"
    assert METRIC_SEXUAL_ACTIVITY in KNOWN_METRIC_TYPES
    assert len(KNOWN_METRIC_TYPES) == 20


def test_client_write_sexual_activity_blob_posts_pinned_endpoint() -> None:
    seen: list[tuple[str, str, str | None, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            (
                request.method,
                request.url.path,
                request.headers.get("authorization"),
                json.loads(request.content.decode("utf-8")),
            )
        )
        return httpx.Response(
            200,
            json={
                "upserted_blobs": 1,
                "upserted_envelopes": 2,
                "blob_id": "sexual_activity-" + "a" * 32,
            },
        )

    client = VaultbeatCloudClient(
        "https://api.vaultbeat.app/functions/v1",
        transport=httpx.MockTransport(handler),
    )
    body = asyncio.run(
        client.write_sexual_activity_blob(
            "srv-secret-tok",
            blob={"id": "sexual_activity-" + "a" * 32, "metric_type": "sexual_activity"},
            envelopes=[{"recipient_kind": "owner_user", "recipient_id": OWNER_UUID}],
        )
    )
    assert body["upserted_blobs"] == 1
    assert len(seen) == 1
    method, path, auth, payload = seen[0]
    assert method == "POST"
    assert path == "/functions/v1/mcp-write-sexual-activity"
    assert auth == "Bearer srv-secret-tok"
    assert payload["blob"]["metric_type"] == "sexual_activity"


# ── 2. log_sexual_activity: wire contract, recipients, validation ────────────


def test_log_sexual_activity_intercourse_seals_pinned_wire_contract(tmp_path: Path) -> None:
    service, cloud, _pub = _bound_service(tmp_path)

    result = asyncio.run(
        service.log_sexual_activity(
            activity_type="intercourse",
            timestamp="2026-12-06T22:30:00+08:00",
            protection_used=True,
            protection_type="condom",
            duration_minutes=25,
            notes="  relaxed evening  ",
        )
    )

    entry_id = result["entry_id"]
    assert re.fullmatch(r"sexual_activity-[0-9a-f]{32}", entry_id)
    write = cloud.write_calls[-1]
    assert write["blob"]["id"] == entry_id
    assert write["blob"]["metric_type"] == "sexual_activity"
    assert write["blob"]["owner_user_id"] == OWNER_UUID
    assert {env["recipient_kind"] for env in write["envelopes"]} == {"owner_user", "mcp_server"}
    assert "partner_user" not in {env["recipient_kind"] for env in write["envelopes"]}

    wire = _sexual_payloads(service)[entry_id]
    assert set(wire) == {
        "entryID",
        "activityType",
        "occurredAt",
        "endDate",
        "protectionUsed",
        "protectionType",
        "durationMinutes",
        "notes",
        "source",
        "updatedAt",
        "deleted",
    }
    assert wire["entryID"] == entry_id
    assert wire["activityType"] == "intercourse"
    assert wire["occurredAt"] == "2026-12-06T14:30:00Z"
    assert wire["endDate"] == "2026-12-06T14:55:00Z"
    assert wire["protectionUsed"] is True
    assert wire["protectionType"] == "condom"
    assert wire["durationMinutes"] == 25
    assert wire["notes"] == "relaxed evening"
    assert wire["source"] == "ai_agent"
    assert wire["deleted"] is False
    assert wire["updatedAt"].endswith("Z") and "." not in wire["updatedAt"]

    assert result["server_response"]["blob_id"] == entry_id
    assert result["activity_type"] == "intercourse"
    assert result["occurred_at"] == "2026-12-06T14:30:00Z"
    assert result["protection_used"] is True
    assert result["protection_type"] == "condom"
    assert result["entry"] is not None
    assert result["entry"]["entry_id"] == entry_id
    assert "Allow AI to update Apple Health" in result["apple_health_writeback_note"]
    assert "MCP tab" in result["apple_health_writeback_note"]


def test_log_sexual_activity_masturbation_stays_e2ee_only(tmp_path: Path) -> None:
    service, cloud, _pub = _bound_service(tmp_path)

    result = asyncio.run(
        service.log_sexual_activity(
            activity_type="masturbation",
            timestamp="2026-12-06T15:00:00Z",
            duration_minutes=15,
        )
    )

    entry_id = result["entry_id"]
    wire = _sexual_payloads(service)[entry_id]
    assert wire["activityType"] == "masturbation"
    assert wire["protectionUsed"] is None
    assert wire["protectionType"] is None
    assert wire["durationMinutes"] == 15
    assert wire["endDate"] == "2026-12-06T15:15:00Z"
    assert wire["deleted"] is False
    assert "never written to Apple Health" in result["apple_health_writeback_note"]
    assert "never shared with a partner" in result["apple_health_writeback_note"]
    write = cloud.write_calls[-1]
    assert {env["recipient_kind"] for env in write["envelopes"]} == {"owner_user", "mcp_server"}


def test_log_sexual_activity_infers_protection_used_from_protection_type(tmp_path: Path) -> None:
    service, _cloud, _pub = _bound_service(tmp_path)

    r_condom = asyncio.run(
        service.log_sexual_activity(
            activity_type="intercourse",
            timestamp="2026-12-05T20:00:00Z",
            protection_type="pill",
        )
    )
    r_none = asyncio.run(
        service.log_sexual_activity(
            activity_type="intercourse",
            timestamp="2026-12-06T20:00:00Z",
            protection_type="none",
        )
    )
    assert r_condom["protection_used"] is True
    assert r_condom["protection_type"] == "pill"
    assert r_none["protection_used"] is False
    assert r_none["protection_type"] == "none"


@pytest.mark.parametrize(
    ("kwargs", "pattern"),
    [
        ({"activity_type": "solo"}, "activity_type"),
        ({"activity_type": "all"}, "activity_type"),
        ({"activity_type": ""}, "activity_type"),
        ({"activity_type": 123}, "activity_type"),
        ({"protection_type": "sponge"}, "protection_type"),
        ({"protection_type": ""}, "protection_type"),
        ({"protection_type": 42}, "protection_type"),
        ({"protection_used": "yes"}, "protection_used"),
        ({"protection_used": 1}, "protection_used"),
        ({"protection_used": False, "protection_type": "condom"}, "conflicts"),
        ({"protection_used": True, "protection_type": "none"}, "conflicts"),
        ({"duration_minutes": True}, "duration_minutes"),
        ({"duration_minutes": False}, "duration_minutes"),
        ({"duration_minutes": 0}, "duration_minutes"),
        ({"duration_minutes": -10}, "duration_minutes"),
        ({"duration_minutes": 721}, "duration_minutes"),
        ({"duration_minutes": math.nan}, "duration_minutes"),
        ({"duration_minutes": math.inf}, "duration_minutes"),
        ({"duration_minutes": -math.inf}, "duration_minutes"),
        ({"duration_minutes": 12.5}, "duration_minutes"),
        ({"duration_minutes": "15"}, "duration_minutes"),
        ({"timestamp": "not-a-timestamp"}, "timestamp"),
        ({"timestamp": "20261206"}, "timestamp"),
        ({"timestamp": "2026-02-30"}, "timestamp"),
        ({"timestamp": "2099-01-01T10:00:00Z"}, "future"),
        ({"timestamp": 1733500000}, "timestamp"),
        ({"notes": "x" * 2001}, "notes"),
        ({"notes": 999}, "notes"),
    ],
)
def test_log_sexual_activity_validation_rejects_bad_inputs(
    tmp_path: Path, kwargs: dict[str, Any], pattern: str
) -> None:
    service, cloud, _pub = _bound_service(tmp_path)
    writes_before = len(cloud.write_calls)

    with pytest.raises(VaultbeatArgumentRefusedError, match=pattern):
        asyncio.run(service.log_sexual_activity(**kwargs))

    assert len(cloud.write_calls) == writes_before


# ── 3. delete_sexual_activity: tombstone, case-insensitive UUID, cache ───────


def test_delete_sexual_activity_writes_tombstone_and_invalidates_cache(tmp_path: Path) -> None:
    service, cloud, _pub = _bound_service(tmp_path)
    logged = asyncio.run(
        service.log_sexual_activity(
            activity_type="intercourse",
            timestamp="2026-12-06T20:00:00Z",
            protection_used=True,
            protection_type="condom",
            duration_minutes=20,
            notes="to be erased",
        )
    )
    entry_id = logged["entry_id"]

    # Populate cache via plain read first.
    before = asyncio.run(service.sexual_activity_summary(owner=OWNER_UUID, fresh=False))
    assert len(before["entries"]) == 1

    deleted = asyncio.run(service.delete_sexual_activity(entry_id=entry_id))
    assert deleted["deleted"] is True
    assert deleted["entry_id"] == entry_id
    assert deleted["activity_type"] == "intercourse"
    assert deleted["occurred_at"] == "2026-12-06T20:00:00Z"
    assert deleted["deleted_entry"]["notes"] == "to be erased"
    assert "Apple Health" in deleted["apple_health_writeback_note"]

    tomb_write = cloud.write_calls[-1]
    tomb_blob_id = tomb_write["blob"]["id"]
    assert tomb_blob_id != entry_id
    assert re.fullmatch(r"sexual_activity-[0-9a-f]{32}", tomb_blob_id)
    assert {env["recipient_kind"] for env in tomb_write["envelopes"]} == {
        "owner_user",
        "mcp_server",
    }

    payloads = _sexual_payloads(service)
    tomb = payloads[tomb_blob_id]
    orig = payloads[entry_id]
    assert tomb["entryID"] == entry_id
    assert tomb["deleted"] is True
    assert tomb["activityType"] == "intercourse"
    assert tomb["occurredAt"] == "2026-12-06T20:00:00Z"
    assert tomb["notes"] is None
    assert tomb["updatedAt"] > orig["updatedAt"]

    # Plain read (fresh=False!) must immediately reflect the deletion via cache invalidation.
    after = asyncio.run(service.sexual_activity_summary(owner=OWNER_UUID, fresh=False))
    assert after["entries"] == []

    # Second delete is refused cleanly.
    with pytest.raises(VaultbeatArgumentRefusedError, match="already deleted"):
        asyncio.run(service.delete_sexual_activity(entry_id=entry_id))


def test_delete_sexual_activity_case_insensitive_owner_and_cross_owner_refusal(
    tmp_path: Path,
) -> None:
    service, cloud, pub = _bound_service(tmp_path)
    own_id = "sexual_activity-" + "1" * 32
    partner_id = "sexual_activity-" + "2" * 32

    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": own_id,
            "activityType": "masturbation",
            "occurredAt": "2026-12-05T21:00:00Z",
            "endDate": None,
            "protectionUsed": None,
            "protectionType": None,
            "durationMinutes": None,
            "notes": None,
            "source": "ai_agent",
            "updatedAt": "2026-12-05T21:01:00Z",
            "deleted": False,
        },
        owner_user_id=OWNER_UUID.upper(),  # uppercase UUID must match lowercase config owner!
    )
    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": partner_id,
            "activityType": "intercourse",
            "occurredAt": "2026-12-05T22:00:00Z",
            "endDate": None,
            "protectionUsed": True,
            "protectionType": "condom",
            "durationMinutes": 20,
            "notes": None,
            "source": "ai_agent",
            "updatedAt": "2026-12-05T22:01:00Z",
            "deleted": False,
        },
        owner_user_id=PARTNER_UUID.upper(),
    )

    writes_before = len(cloud.write_calls)
    with pytest.raises(VaultbeatArgumentRefusedError, match="belongs to another account"):
        asyncio.run(service.delete_sexual_activity(entry_id=partner_id))
    assert len(cloud.write_calls) == writes_before

    with pytest.raises(VaultbeatArgumentRefusedError, match="no sexual activity entry"):
        asyncio.run(service.delete_sexual_activity(entry_id="sexual_activity-" + "f" * 32))

    with pytest.raises(VaultbeatArgumentRefusedError, match="non-empty string"):
        asyncio.run(service.delete_sexual_activity(entry_id="   "))

    deleted = asyncio.run(service.delete_sexual_activity(entry_id=own_id))
    assert deleted["deleted"] is True
    assert "never written to Apple Health" in deleted["apple_health_writeback_note"]


# ── 4. get_sexual_activity: merge, ±2h dedup, partner privacy, filters ───────


def test_summary_merges_ai_and_healthkit_with_2h_dedup_and_aggregates(tmp_path: Path) -> None:
    service, cloud, pub = _bound_service(tmp_path)
    ai_intercourse_id = "sexual_activity-" + "a" * 32
    ai_mast_id = "sexual_activity-" + "b" * 32
    ai_unprot_id = "sexual_activity-" + "c" * 32
    deleted_id = "sexual_activity-" + "d" * 32

    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": ai_intercourse_id,
            "activityType": "intercourse",
            "occurredAt": "2026-12-06T20:00:00Z",
            "endDate": "2026-12-06T20:25:00Z",
            "protectionUsed": True,
            "protectionType": "condom",
            "durationMinutes": 25,
            "notes": "AI logged",
            "source": "ai_agent",
            "updatedAt": "2026-12-06T20:26:00Z",
            "deleted": False,
        },
        owner_user_id=OWNER_UUID,
    )
    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": ai_mast_id,
            "activityType": "masturbation",
            "occurredAt": "2026-12-04T22:00:00Z",
            "endDate": None,
            "protectionUsed": None,
            "protectionType": None,
            "durationMinutes": 10,
            "notes": None,
            "source": "ai_agent",
            "updatedAt": "2026-12-04T22:15:00Z",
            "deleted": False,
        },
        owner_user_id=OWNER_UUID,
    )
    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": ai_unprot_id,
            "activityType": "intercourse",
            "occurredAt": "2026-12-03T18:00:00Z",
            "endDate": None,
            "protectionUsed": False,
            "protectionType": "none",
            "durationMinutes": None,
            "notes": None,
            "source": "ai_agent",
            "updatedAt": "2026-12-03T18:05:00Z",
            "deleted": False,
        },
        owner_user_id=OWNER_UUID,
    )
    # Tombstoned AI entry at 2026-12-02T20:00:00Z: must be excluded AND must NOT suppress HK sample.
    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": deleted_id,
            "activityType": "intercourse",
            "occurredAt": "2026-12-02T20:00:00Z",
            "endDate": None,
            "protectionUsed": True,
            "protectionType": "condom",
            "durationMinutes": None,
            "notes": None,
            "source": "ai_agent",
            "updatedAt": "2026-12-02T20:01:00Z",
            "deleted": False,
        },
        owner_user_id=OWNER_UUID,
        blob_id=deleted_id,
    )
    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": deleted_id,
            "activityType": "intercourse",
            "occurredAt": "2026-12-02T20:00:00Z",
            "endDate": None,
            "protectionUsed": None,
            "protectionType": None,
            "durationMinutes": None,
            "notes": None,
            "source": "ai_agent",
            "updatedAt": "2026-12-02T20:02:00Z",
            "deleted": True,
        },
        owner_user_id=OWNER_UUID,
        blob_id="sexual_activity-" + "e" * 32,
    )

    _add_menstrual_sexual_blob(
        cloud,
        pub,
        day_id="menstrual-2026-12-06",
        day_start="2026-12-06T12:00:00Z",
        owner_user_id=OWNER_UUID,
        samples=[
            # Exact +2h boundary (7200s) from AI intercourse -> DEDUPED!
            {
                "startDate": "2026-12-06T22:00:00Z",
                "endDate": "2026-12-06T22:20:00Z",
                "protectionUsed": True,
            },
            # +2h00m01s (7201s) from AI intercourse -> KEPT!
            {
                "startDate": "2026-12-06T22:00:01Z",
                "endDate": "2026-12-06T22:20:01Z",
                "protectionUsed": True,
            },
        ],
    )
    _add_menstrual_sexual_blob(
        cloud,
        pub,
        day_id="menstrual-2026-12-04",
        day_start="2026-12-04T12:00:00Z",
        owner_user_id=OWNER_UUID,
        samples=[
            # 30m after AI masturbation -> MUST NOT be deduped by masturbation!
            {
                "startDate": "2026-12-04T22:30:00Z",
                "endDate": "2026-12-04T22:50:00Z",
                "protectionUsed": None,
            },
        ],
    )
    _add_menstrual_sexual_blob(
        cloud,
        pub,
        day_id="menstrual-2026-12-02",
        day_start="2026-12-02T12:00:00Z",
        owner_user_id=OWNER_UUID,
        samples=[
            # Same time as TOMBSTONED AI entry -> MUST survive!
            {
                "startDate": "2026-12-02T20:10:00Z",
                "endDate": "2026-12-02T20:30:00Z",
                "protectionUsed": True,
            },
        ],
    )

    summary = asyncio.run(service.sexual_activity_summary(owner=OWNER_UUID, fresh=True))
    assert summary["sensitive"] is True
    # Surviving: 3 live AI (2 intercourse + 1 masturbation) + 3 non-dup HK intercourse = 6
    assert summary["entry_count"] == 6
    assert summary["intercourse_count"] == 5
    assert summary["masturbation_count"] == 1
    assert summary["from_ai"] == 3
    assert summary["from_apple_health"] == 3
    # Protection stats over intercourse only: 3 True, 1 False, 1 None -> 3/4 = 75.0%
    assert summary["protection_used_count"] == 3
    assert summary["protection_not_used_count"] == 1
    assert summary["protection_unknown_count"] == 1
    assert summary["protection_rate_pct"] == 75.0
    assert summary["coverage"]["days_covered"] >= 4
    assert summary["coverage"]["more_available"] is False
    # Newest first
    times = [row["occurred_at"] for row in summary["entries"]]
    assert times == sorted(times, reverse=True)
    # The exact +2h duplicate was dropped while +2h00m01s survived
    assert "2026-12-06T22:00:00Z" not in times
    assert "2026-12-06T22:00:01Z" in times

    # Activity type filters
    only_intercourse = asyncio.run(
        service.sexual_activity_summary(
            owner=OWNER_UUID, activity_type="intercourse", fresh=False
        )
    )
    assert only_intercourse["entry_count"] == 5
    assert only_intercourse["masturbation_count"] == 0
    assert all(r["activity_type"] == "intercourse" for r in only_intercourse["entries"])

    only_mast = asyncio.run(
        service.sexual_activity_summary(
            owner=OWNER_UUID, activity_type="masturbation", fresh=False
        )
    )
    assert only_mast["entry_count"] == 1
    assert only_mast["intercourse_count"] == 0
    assert only_mast["protection_rate_pct"] is None

    # Date window & limit
    windowed = asyncio.run(
        service.sexual_activity_summary(
            owner=OWNER_UUID, since="2026-12-04", until="2026-12-06", limit=2, fresh=False
        )
    )
    assert windowed["entry_count"] == 2
    assert windowed["coverage"]["total_available"] == 6
    assert windowed["range"] == {"since": "2026-12-04", "until": "2026-12-06"}

    # Invalid filter / range / limit return structured error dicts
    assert asyncio.run(service.sexual_activity_summary(activity_type="bad"))["error"] == (
        "invalid_activity_type"
    )
    assert asyncio.run(service.sexual_activity_summary(since="bad"))["error"] == "invalid_since"
    assert asyncio.run(service.sexual_activity_summary(limit=0))["error"] == "invalid_limit"
    assert asyncio.run(service.sexual_activity_summary(limit=True))["error"] == "invalid_limit"  # type: ignore[arg-type]


def test_partner_read_strictly_excludes_masturbation_defense_in_depth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, cloud, pub = _bound_service(tmp_path)
    # Inject BOTH an intercourse AND an illicit partner masturbation blob into cloud.
    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": "sexual_activity-" + "7" * 32,
            "activityType": "intercourse",
            "occurredAt": "2026-12-06T20:00:00Z",
            "endDate": None,
            "protectionUsed": True,
            "protectionType": "condom",
            "durationMinutes": 20,
            "notes": None,
            "source": "ai_agent",
            "updatedAt": "2026-12-06T20:25:00Z",
            "deleted": False,
        },
        owner_user_id=PARTNER_UUID,
    )
    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": "sexual_activity-" + "8" * 32,
            "activityType": "masturbation",
            "occurredAt": "2026-12-06T23:00:00Z",
            "endDate": None,
            "protectionUsed": None,
            "protectionType": None,
            "durationMinutes": 10,
            "notes": "private",
            "source": "ai_agent",
            "updatedAt": "2026-12-06T23:15:00Z",
            "deleted": False,
        },
        owner_user_id=PARTNER_UUID,
    )
    # Also add an owner masturbation entry to prove legacy-binding partner=True hides it too.
    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": "sexual_activity-" + "9" * 32,
            "activityType": "masturbation",
            "occurredAt": "2026-12-05T23:00:00Z",
            "endDate": None,
            "protectionUsed": None,
            "protectionType": None,
            "durationMinutes": 12,
            "notes": None,
            "source": "ai_agent",
            "updatedAt": "2026-12-05T23:15:00Z",
            "deleted": False,
        },
        owner_user_id=OWNER_UUID,
    )

    partner_owner = service.person_owner(partner=True)
    res = asyncio.run(
        service.sexual_activity_summary(owner=partner_owner, partner=True, fresh=True)
    )
    assert res["entry_count"] == 1
    assert res["intercourse_count"] == 1
    assert res["masturbation_count"] == 0
    assert all(r["activity_type"] == "intercourse" for r in res["entries"])

    # Even unfiltered owner=None must strip partner's masturbation while keeping owner's.
    unfiltered = asyncio.run(service.sexual_activity_summary(owner=None, fresh=False))
    assert all(
        not (r["activity_type"] == "masturbation" and r["owner_user_id"] == PARTNER_UUID)
        for r in unfiltered["entries"]
    )

    # Legacy binding (person_owner() -> None) with partner=True STILL strips ALL masturbation!
    monkeypatch.setattr(service, "person_owner", lambda *, partner=False: None)
    legacy_partner = asyncio.run(
        service.sexual_activity_summary(owner=None, partner=True, fresh=False)
    )
    assert legacy_partner["masturbation_count"] == 0
    assert all(r["activity_type"] != "masturbation" for r in legacy_partner["entries"])


def test_partner_empty_attaches_partner_empty_hint_via_mcp_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _service, cloud, pub = _bound_service(tmp_path)
    # Partner ONLY has an illicit masturbation blob (which must be stripped -> empty -> hint!).
    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": "sexual_activity-" + "6" * 32,
            "activityType": "masturbation",
            "occurredAt": "2026-12-06T23:00:00Z",
            "endDate": None,
            "protectionUsed": None,
            "protectionType": None,
            "durationMinutes": 10,
            "notes": None,
            "source": "ai_agent",
            "updatedAt": "2026-12-06T23:15:00Z",
            "deleted": False,
        },
        owner_user_id=PARTNER_UUID,
    )

    monkeypatch.setattr(
        "vaultbeat_mcp_local.service.VaultbeatLocalService._client",
        lambda self, cfg: cloud,
    )
    server = _build_real_server(monkeypatch, tmp_path)
    is_error, text = _call_mcp_tool(server, "get_sexual_activity", {"partner": True, "fresh": True})
    assert not is_error, text
    payload = json.loads(text)
    assert payload["entries"] == []
    assert payload["masturbation_count"] == 0
    assert payload["partner_note"] == PARTNER_EMPTY_HINT


def test_older_edge_unsupported_metric_still_reads_healthkit_samples(tmp_path: Path) -> None:
    service, cloud, pub = _bound_service(tmp_path)
    cloud.unsupported_metric_types.add(METRIC_SEXUAL_ACTIVITY)
    _add_menstrual_sexual_blob(
        cloud,
        pub,
        day_id="menstrual-2026-12-06",
        day_start="2026-12-06T12:00:00Z",
        owner_user_id=OWNER_UUID,
        samples=[
            {
                "startDate": "2026-12-06T21:00:00Z",
                "endDate": "2026-12-06T21:30:00Z",
                "protectionUsed": True,
            }
        ],
    )

    res = asyncio.run(service.sexual_activity_summary(owner=OWNER_UUID, fresh=True))
    assert res["entry_count"] == 1
    assert res["entries"][0]["source"] == "apple_health"
    assert res["entries"][0]["protection_used"] is True
    assert res["errors"]


def test_parse_sexual_activity_entry_rejects_malformed_wire_payloads() -> None:
    base = {
        "entryID": "sexual_activity-" + "a" * 32,
        "activityType": "intercourse",
        "occurredAt": "2026-12-06T20:00:00Z",
        "endDate": None,
        "protectionUsed": True,
        "protectionType": "condom",
        "durationMinutes": 20,
        "notes": None,
        "source": "ai_agent",
        "updatedAt": "2026-12-06T20:05:00Z",
        "deleted": False,
    }
    parsed = parse_sexual_activity_entry(base, owner_user_id=OWNER_UUID)
    assert parsed.activity_type == "intercourse" and parsed.duration_minutes == 20

    for bad_patch in (
        {"entryID": ""},
        {"activityType": "invalid"},
        {"occurredAt": "bad-date"},
        {"endDate": "bad-end"},
        {"deleted": "true"},
        {"protectionUsed": "yes"},
        {"durationMinutes": True},
        {"durationMinutes": 0},
        {"durationMinutes": math.nan},
        {"notes": 123},
    ):
        with pytest.raises(VaultbeatCryptoError):
            parse_sexual_activity_entry({**base, **bad_patch})


# ── 5. Demo mode & Real MCP SDK schema validation ────────────────────────────


def test_demo_sexual_activity_has_owner_both_and_partner_intercourse_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    raw = demo_records(METRIC_SEXUAL_ACTIVITY)
    owner_types = {r.payload["activityType"] for r in raw if r.owner_user_id == DEMO_OWNER_ID}
    partner_types = {r.payload["activityType"] for r in raw if r.owner_user_id == DEMO_PARTNER_ID}
    assert owner_types == {"intercourse", "masturbation"}
    assert partner_types == {"intercourse"}

    server = _build_real_server(monkeypatch, tmp_path)
    is_err_o, txt_o = _call_mcp_tool(server, "get_sexual_activity", {})
    assert not is_err_o, txt_o
    owner_res = json.loads(txt_o)
    assert owner_res["intercourse_count"] > 0
    assert owner_res["masturbation_count"] > 0
    assert owner_res["protection_rate_pct"] is not None

    is_err_p, txt_p = _call_mcp_tool(server, "get_sexual_activity", {"partner": True})
    assert not is_err_p, txt_p
    partner_res = json.loads(txt_p)
    assert partner_res["intercourse_count"] > 0
    assert partner_res["masturbation_count"] == 0
    assert all(row["activity_type"] == "intercourse" for row in partner_res["entries"])

    is_err_pm, txt_pm = _call_mcp_tool(
        server, "get_sexual_activity", {"partner": True, "activity_type": "masturbation"}
    )
    assert not is_err_pm, txt_pm
    pm_res = json.loads(txt_pm)
    assert pm_res["entries"] == []
    assert pm_res["partner_note"] != PARTNER_EMPTY_HINT
    assert "never shared with a partner" in pm_res["partner_note"]


def test_real_mcp_sdk_schemas_for_all_three_sexual_activity_tools(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("VAULTBEAT_DEMO", "1")
    server = _build_real_server(monkeypatch, tmp_path)
    tools = {t.name: t for t in asyncio.run(server.list_tools())}
    assert len(tools) == 35
    for name in ("get_sexual_activity", "log_sexual_activity", "delete_sexual_activity"):
        assert name in tools

    get_schema = tools["get_sexual_activity"].input_schema
    assert set(get_schema["properties"]) == {
        "since",
        "until",
        "limit",
        "activity_type",
        "partner",
        "fresh",
    }
    assert get_schema.get("additionalProperties") is False
    assert tools["get_sexual_activity"].annotations.read_only_hint is True
    assert tools["get_sexual_activity"].annotations.destructive_hint is False

    log_schema = tools["log_sexual_activity"].input_schema
    assert set(log_schema["properties"]) == {
        "activity_type",
        "timestamp",
        "protection_used",
        "protection_type",
        "duration_minutes",
        "notes",
    }
    assert log_schema.get("additionalProperties") is False
    assert tools["log_sexual_activity"].annotations.read_only_hint is False
    assert tools["log_sexual_activity"].annotations.destructive_hint is False

    del_schema = tools["delete_sexual_activity"].input_schema
    assert set(del_schema["properties"]) == {"entry_id"}
    assert del_schema.get("required") == ["entry_id"]
    assert del_schema.get("additionalProperties") is False
    assert tools["delete_sexual_activity"].annotations.destructive_hint is True

    # Unknown args (including partner=True on write tools) are rejected by SDK schema.
    for tool_name, bad_args in (
        ("get_sexual_activity", {"owner": "demo0001"}),
        ("log_sexual_activity", {"partner": True}),
        ("delete_sexual_activity", {"entry_id": "x", "partner": True}),
    ):
        is_error, text = _call_mcp_tool(server, tool_name, bad_args)
        assert is_error, (tool_name, text)
        assert "Extra inputs are not permitted" in text

    # Validation error surfaces cleanly through MCP ToolError with full reason.
    is_error, text = _call_mcp_tool(
        server, "log_sexual_activity", {"activity_type": "invalid_kind"}
    )
    assert is_error
    assert "activity_type" in text


def test_bare_date_today_does_not_trip_future_check(tmp_path: Path) -> None:
    service, _cloud, _pub = _bound_service(tmp_path)
    today_local = datetime.now(UTC).astimezone().date().isoformat()
    yesterday_local = (datetime.now(UTC).astimezone().date() - timedelta(days=1)).isoformat()

    r_today = asyncio.run(
        service.log_sexual_activity(activity_type="intercourse", timestamp=today_local)
    )
    r_yest = asyncio.run(
        service.log_sexual_activity(activity_type="intercourse", timestamp=yesterday_local)
    )
    assert r_today["entry"]["local_date"] == today_local
    assert r_yest["entry"]["local_date"] == yesterday_local


def test_2h_dedup_is_strictly_same_owner_and_case_insensitive(tmp_path: Path) -> None:
    service, cloud, pub = _bound_service(tmp_path)
    _add_sexual_blob(
        cloud,
        pub,
        {
            "entryID": "sexual_activity-" + "a" * 32,
            "activityType": "intercourse",
            "occurredAt": "2026-12-06T20:00:00Z",
            "endDate": None,
            "protectionUsed": True,
            "protectionType": "condom",
            "durationMinutes": 20,
            "notes": None,
            "source": "ai_agent",
            "updatedAt": "2026-12-06T20:05:00Z",
            "deleted": False,
        },
        owner_user_id=OWNER_UUID.lower(),
    )
    # Same owner with UPPERCASE UUID within 30m -> deduped!
    _add_menstrual_sexual_blob(
        cloud,
        pub,
        day_id="menstrual-owner-dup",
        day_start="2026-12-06T12:00:00Z",
        owner_user_id=OWNER_UUID.upper(),
        samples=[
            {
                "startDate": "2026-12-06T20:30:00Z",
                "endDate": "2026-12-06T20:50:00Z",
                "protectionUsed": True,
            }
        ],
    )
    # Partner HealthKit sample within 15m of owner's AI entry -> MUST NOT be deduped!
    _add_menstrual_sexual_blob(
        cloud,
        pub,
        day_id="menstrual-partner-distinct",
        day_start="2026-12-06T12:00:00Z",
        owner_user_id=PARTNER_UUID,
        samples=[
            {
                "startDate": "2026-12-06T20:15:00Z",
                "endDate": "2026-12-06T20:35:00Z",
                "protectionUsed": False,
            }
        ],
    )

    owner_res = asyncio.run(service.sexual_activity_summary(owner=OWNER_UUID, fresh=True))
    assert owner_res["entry_count"] == 1
    assert owner_res["entries"][0]["source"] == "ai_agent"

    partner_res = asyncio.run(
        service.sexual_activity_summary(
            owner=service.person_owner(partner=True), partner=True, fresh=False
        )
    )
    assert partner_res["entry_count"] == 1
    assert partner_res["entries"][0]["source"] == "apple_health"
    assert partner_res["entries"][0]["protection_used"] is False


def test_log_read_back_does_not_fetch_menstrual_blobs(tmp_path: Path) -> None:
    service, cloud, _pub = _bound_service(tmp_path)
    cloud.sync_calls.clear()

    asyncio.run(
        service.log_sexual_activity(
            activity_type="intercourse",
            timestamp="2026-12-06T20:00:00Z",
            protection_used=True,
        )
    )
    assert "menstrual" not in cloud.sync_calls
    assert METRIC_SEXUAL_ACTIVITY in cloud.sync_calls

