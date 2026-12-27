from __future__ import annotations

import contextlib
import json
import logging
import math
import os
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, NamedTuple, NoReturn

from vaultbeat_mcp_local.store import write_secret_file

_fcntl: Any
try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows fallback
    _fcntl = None

_LOG = logging.getLogger("vaultbeat_mcp_local.cache")

# Cache freshness window. Health data lands in the cloud at the phone's
# background-sync cadence (minutes-to-hours), so an agent asking twice within a
# few minutes should not pay a second cloud round trip. Override with
# VAULTBEAT_MCP_CACHE_TTL (seconds); 0 disables the cache entirely.
DEFAULT_TTL_SECONDS = 600.0
TTL_ENV = "VAULTBEAT_MCP_CACHE_TTL"
# Pre-rename env var, honored as a fallback so existing setups keep working.
_LEGACY_TTL_ENV = "TETHER_MCP_CACHE_TTL"

# Maximum age of a frozen undecryptable blob entry before re-fetching and
# re-reporting it. Strictly shorter than Postgres `gc-mcp-undecryptable-blobs`
# (7 days) so self-healing repair tickets survive ticket GC and iOS upgrades
# while still eliminating per-sync refetch storms.
UNDECRYPTABLE_RETRY_TTL_SECONDS = 48 * 3600.0
_CLOCK_SKEW_TOLERANCE_SECONDS = 300.0


def parse_valid_xmin(raw: Any) -> str | None:
    """Return a canonical decimal xmin string, or None for null/non-digit values."""
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, int):
        return str(raw) if raw >= 0 else None
    if isinstance(raw, str):
        text = raw.strip()
        return text if text.isdigit() else None
    return None


def is_undecryptable_entry_fresh(
    blob_id: str,
    reported_at: dict[str, float],
    *,
    now: float,
    ttl_seconds: float = UNDECRYPTABLE_RETRY_TTL_SECONDS,
) -> bool:
    """True while a frozen undecryptable entry is still inside its retry TTL."""
    ts = reported_at.get(blob_id)
    if ts is None or not math.isfinite(ts):
        return False
    age = now - ts
    return -_CLOCK_SKEW_TOLERANCE_SECONDS <= age < ttl_seconds


def _ttl_from_env(default: float) -> float:
    raw = os.getenv(TTL_ENV, "").strip() or os.getenv(_LEGACY_TTL_ENV, "").strip()
    if not raw:
        return default
    try:
        return max(float(raw), 0.0)
    except ValueError:
        _LOG.warning("Ignoring non-numeric %s=%r", TTL_ENV, raw)
        return default


def _readonly_cache_error(*_args: Any, **_kwargs: Any) -> NoReturn:
    raise TypeError("Cached record container is read-only; copy before mutating")


class _FrozenDict(dict[str, Any]):
    """Read-only dict subclass preventing caller mutation aliasing of `_mem_cache`."""

    __setitem__ = _readonly_cache_error
    __delitem__ = _readonly_cache_error
    clear = _readonly_cache_error
    pop = _readonly_cache_error
    popitem = _readonly_cache_error
    setdefault = _readonly_cache_error
    update = _readonly_cache_error
    __ior__ = _readonly_cache_error


class _FrozenList(list[Any]):
    """Read-only list subclass preventing caller mutation aliasing of `_mem_cache`."""

    __setitem__ = _readonly_cache_error
    __delitem__ = _readonly_cache_error
    append = _readonly_cache_error
    clear = _readonly_cache_error
    extend = _readonly_cache_error
    insert = _readonly_cache_error
    pop = _readonly_cache_error
    remove = _readonly_cache_error
    reverse = _readonly_cache_error
    sort = _readonly_cache_error
    __iadd__ = _readonly_cache_error
    __imul__ = _readonly_cache_error


def _freeze_json(value: Any) -> Any:
    """Recursively freeze decoded JSON dicts/lists once on cache populate."""
    val_type = type(value)
    if val_type is dict:
        return _FrozenDict((k, _freeze_json(v)) for k, v in value.items())
    if val_type is list:
        return _FrozenList(_freeze_json(v) for v in value)
    return value


class PersistedCacheState(NamedTuple):
    """Full on-disk snapshot for catalog/incremental sync.

    Tuple layout preserves backward-compatible positional indexing
    (`records`, `errors`, `digest`, `blob_xmins`) while carrying known
    undecryptable versions and the local identity fingerprint.
    """

    records: list[dict[str, Any]]
    errors: list[str]
    digest: dict[str, Any] | None
    blob_xmins: dict[str, str]
    undecryptable_xmins: dict[str, str]
    undecryptable_errors: dict[str, str]
    identity_fingerprint: str | None
    undecryptable_reported_at: dict[str, float]


class LocalRecordCache:
    """Decrypted-record cache on the user's own machine.

    Stores DECRYPTED plaintext JSON — acceptable by design: the whole point of
    the local MCP server is that decryption happens in the user's trusted
    environment, and the files are owner-only (0600 via `write_secret_file`,
    0700 directory). E2EE protects the wire and the cloud, not the user's own
    disk from the user.

    One file per metric_type (plus one for the unfiltered "all" set), each
    stamped with the server_id it was fetched for, a fetch timestamp, and the
    fetch's decrypt-error list (a cache hit must report the same errors the
    fetch did): a bind to a different server or an expired TTL reads as a miss.
    """

    def __init__(self, directory: Path, *, ttl_seconds: float | None = None):
        self.directory = directory
        # An explicit ttl_seconds always wins; the env var only replaces the
        # built-in default — so `LocalRecordCache(dir, ttl_seconds=0)` really
        # disables the cache regardless of the caller's shell environment.
        self.ttl_seconds = (
            _ttl_from_env(DEFAULT_TTL_SECONDS) if ttl_seconds is None else max(ttl_seconds, 0.0)
        )
        # Stat-validated in-process snapshot cache keyed by metric_type ->
        # ((st_dev, st_ino, st_mtime_ns, st_ctime_ns, st_size), frozen_json_dict).
        # Avoids repeatedly reading and json.loads()-ing multi-MB `records-*.json`
        # files across series and sequential tool calls while preventing caller
        # mutation aliasing and immediately observing cross-process replacements.
        self._mem_cache: dict[
            str | None, tuple[tuple[int, int, int, int, int], dict[str, Any]]
        ] = {}
        self._sweep_abandoned_temps()
        self._sweep_stale_unfiltered()

    #: A temp older than this outlived its writer. `write_secret_file` publishes
    #: with `os.replace` inside the same call, so a live write holds its temp for
    #: milliseconds; ten minutes only guards against a concurrent writer on a
    #: very slow disk, never against a real one.
    _ABANDONED_TEMP_AGE_SECONDS = 600.0

    def _sweep_abandoned_temps(self) -> None:
        """Delete `records-*.tmp-*` files a killed writer left behind.

        They hold decrypted health plaintext. `write_secret_file` unlinks its
        temp only on a Python exception, so a SIGKILL, a client restarting the
        server mid-write or a crash orphans it, and nothing else ever looked at
        them (`orphaned-plaintext-cache-tmp-files`).
        """

        try:
            temps = list(self.directory.glob("records-*.tmp-*"))
        except OSError:
            return
        now = time.time()
        for path in temps:
            try:
                if now - path.stat().st_mtime > self._ABANDONED_TEMP_AGE_SECONDS:
                    path.unlink()
            except OSError:
                continue

    def _sweep_stale_unfiltered(self) -> None:
        """Delete `records-all.json` once its TTL has run out.

        It is every kind's decrypted plaintext in one file. Up to 0.8.x the
        doctor fetched the unfiltered set on every run, so older installs hold
        one; from 0.9.0 nothing but a digest-less
        fallback writes it, and a per-kind read never opens it — so the copy an
        upgrade leaves behind would sit there for good (review R8 on #9). Past
        its TTL it is only ever a miss, so deleting it loses nothing that a
        fallback run would not fetch again. Per-kind files stay: their digests
        make an incremental sync possible (`load_persisted`).
        """

        path = self._path(None)
        try:
            st = path.stat()
        except OSError:
            return
        if not self.enabled or self._is_snapshot_stale(None, path, st):
            try:
                with self._kind_lock(None):
                    try:
                        st = path.stat()
                    except OSError:
                        return
                    if not self.enabled or self._is_snapshot_stale(None, path, st):
                        try:
                            path.unlink()
                        except FileNotFoundError:
                            pass
                        except OSError as error:
                            _LOG.warning(
                                "Could not remove stale %s (%s)", path.name, type(error).__name__
                            )
                        self._mem_cache.pop(None, None)
                        try:
                            self._fresh_path(None).unlink()
                        except FileNotFoundError:
                            pass
                        except OSError:
                            pass
            except OSError as error:
                _LOG.warning("Could not lock stale sweep for %s (%s)", path.name, type(error).__name__)

    def _is_snapshot_stale(self, metric_type: str | None, path: Path, st: os.stat_result) -> bool:
        """True when `path` is past TTL, accounting for a matching `.fresh` sidecar."""
        now = time.time()
        stamp = self._read_fresh_stamp(metric_type)
        if stamp is not None and self._stamp_matches_file(stamp, path):
            stamp_fetched = stamp.get("fetched_at")
            if stamp.get("expired_at") is not None or stamp_fetched == 0:
                return True
            if isinstance(stamp_fetched, (int, float)) and not isinstance(stamp_fetched, bool):
                effective_ts = max(st.st_mtime, float(stamp_fetched))
                return (now - effective_ts) > self.ttl_seconds
        return (now - st.st_mtime) > self.ttl_seconds

    @contextlib.contextmanager
    def _kind_lock(self, metric_type: str | None) -> Iterator[None]:
        """Serialize `save`, `touch_fresh`, and `expire` per kind across processes."""
        if _fcntl is None:
            yield
            return
        self.directory.mkdir(parents=True, exist_ok=True)
        os.chmod(self.directory, 0o700)
        lock_path = self.directory / f".records-{metric_type or 'all'}.lock"
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            _fcntl.flock(fd, _fcntl.LOCK_EX)
            try:
                yield
            finally:
                _fcntl.flock(fd, _fcntl.LOCK_UN)
        finally:
            os.close(fd)

    @property
    def enabled(self) -> bool:
        return self.ttl_seconds > 0

    def _path(self, metric_type: str | None) -> Path:
        return self.directory / f"records-{metric_type or 'all'}.json"

    def _fresh_path(self, metric_type: str | None) -> Path:
        return self.directory / f"records-{metric_type or 'all'}.fresh"

    def _read_fresh_stamp(self, metric_type: str | None) -> dict[str, Any] | None:
        fresh_path = self._fresh_path(metric_type)
        try:
            raw = json.loads(fresh_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, json.JSONDecodeError):
            return None
        return raw if isinstance(raw, dict) else None

    def _newest_start_barrier(self, metric_type: str | None) -> float | None:
        """Newest `started_at` (or `expired_at`) across the JSON file and sidecar."""
        barrier: float | None = None
        path = self._path(metric_type)
        try:
            barrier = path.stat().st_mtime
        except FileNotFoundError:
            pass
        except OSError as error:
            _LOG.warning("Cache stat failed (%s); continuing", type(error).__name__)

        stamp = self._read_fresh_stamp(metric_type)
        if stamp is not None:
            for key in ("started_at", "expired_at"):
                val = stamp.get(key)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    candidate = float(val)
                    if barrier is None or candidate > barrier:
                        barrier = candidate
        return barrier

    def _stamp_matches_file(self, stamp: dict[str, Any], path: Path) -> bool:
        """Confirm the sidecar still describes this exact `records-*.json` snapshot."""
        expected_mtime_ns = stamp.get("json_mtime_ns")
        expected_size = stamp.get("json_size")
        if expected_mtime_ns is None and expected_size is None:
            return True
        try:
            st = path.stat()
        except OSError:
            return False
        if expected_mtime_ns is not None and st.st_mtime_ns != expected_mtime_ns:
            return False
        return expected_size is None or st.st_size == expected_size

    def _read_snapshot_json(self, metric_type: str | None, path: Path) -> dict[str, Any] | None:
        """Read and parse `records-<kind>.json`, reusing a frozen in-process copy
        when `(st_dev, st_ino, st_mtime_ns, st_ctime_ns, st_size)` is unchanged.

        On a cache miss, opens the file once and calls `os.fstat(handle.fileno())`
        on the exact descriptor read, closing the stat-before-read TOCTOU window
        against concurrent atomic replacements.
        """
        try:
            st = path.stat()
        except FileNotFoundError:
            self._mem_cache.pop(metric_type, None)
            return None
        except OSError as error:
            self._mem_cache.pop(metric_type, None)
            _LOG.warning("Discarding unreadable cache %s: %s", path.name, type(error).__name__)
            return None

        sig = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
        cached = self._mem_cache.get(metric_type)
        if cached is not None and cached[0] == sig:
            return cached[1]

        try:
            with path.open("r", encoding="utf-8") as handle:
                fst = os.fstat(handle.fileno())
                actual_sig = (
                    fst.st_dev,
                    fst.st_ino,
                    fst.st_mtime_ns,
                    fst.st_ctime_ns,
                    fst.st_size,
                )
                if cached is not None and cached[0] == actual_sig:
                    return cached[1]
                raw = json.loads(handle.read())
        except FileNotFoundError:
            self._mem_cache.pop(metric_type, None)
            return None
        except (OSError, json.JSONDecodeError) as error:
            self._mem_cache.pop(metric_type, None)
            _LOG.warning("Discarding unreadable cache %s: %s", path.name, type(error).__name__)
            return None

        if not isinstance(raw, dict):
            self._mem_cache.pop(metric_type, None)
            return None
        frozen = _freeze_json(raw)
        if not isinstance(frozen, dict):  # pragma: no cover
            self._mem_cache.pop(metric_type, None)
            return None
        self._mem_cache[metric_type] = (actual_sig, frozen)
        return frozen

    def load(
        self,
        *,
        server_id: str,
        metric_type: str | None,
        identity_fingerprint: str | None = None,
    ) -> tuple[list[dict[str, Any]], list[str]] | None:
        """Cached (records, errors), or None on miss/stale/mismatch/disabled.

        The early `return None`s below are ordinary cache-miss control flow,
        not swallowed failures — the caller answers a miss with a cloud fetch.
        """

        if not self.enabled:
            return None
        path = self._path(metric_type)
        fresh_override: float | None = None
        stamp = self._read_fresh_stamp(metric_type)
        if stamp is not None:
            stamp_fetched = stamp.get("fetched_at")
            if stamp.get("expired_at") is not None or stamp_fetched == 0:
                if self._stamp_matches_file(stamp, path):
                    return None
            elif (
                stamp.get("server_id") == server_id
                and isinstance(stamp_fetched, (int, float))
                and not isinstance(stamp_fetched, bool)
                and self._stamp_matches_file(stamp, path)
            ):
                if (time.time() - float(stamp_fetched)) > self.ttl_seconds:
                    return None
                fresh_override = float(stamp_fetched)

        raw = self._read_snapshot_json(metric_type, path)
        if raw is None or raw.get("server_id") != server_id:
            return None
        stored_fp = raw.get("identity_fingerprint")
        if (
            identity_fingerprint is not None
            and isinstance(stored_fp, str)
            and stored_fp
            and stored_fp != identity_fingerprint
        ):
            return None
        fetched_at = fresh_override if fresh_override is not None else raw.get("fetched_at")
        if not isinstance(fetched_at, (int, float)) or isinstance(fetched_at, bool):
            return None
        now = time.time()
        if (now - float(fetched_at)) > self.ttl_seconds:
            return None
        # Even under an unusually long cache TTL, force a catalog check once any
        # frozen undecryptable entry outlives its 48h re-report window (strictly
        # shorter than Postgres 7-day ticket GC) or lacks a matching error line.
        raw_undec_xmins = raw.get("undecryptable_xmins")
        if isinstance(raw_undec_xmins, dict) and raw_undec_xmins:
            raw_undec_errors = raw.get("undecryptable_errors")
            undec_errors_map = raw_undec_errors if isinstance(raw_undec_errors, dict) else {}
            raw_rep = raw.get("undecryptable_reported_at")
            reported_at_map: dict[str, float] = (
                {
                    str(k): float(v)
                    for k, v in raw_rep.items()
                    if k and isinstance(v, (int, float)) and not isinstance(v, bool)
                }
                if isinstance(raw_rep, dict)
                else {}
            )
            for bid in raw_undec_xmins:
                bid_str = str(bid)
                if bid_str not in undec_errors_map or not is_undecryptable_entry_fresh(
                    bid_str, reported_at_map, now=now
                ):
                    return None
        records = raw.get("records")
        if not isinstance(records, list):
            return None
        errors = raw.get("errors")
        if not isinstance(errors, list):
            errors = []
        return (
            [row for row in records if isinstance(row, dict)],
            [str(item) for item in errors],
        )

    def load_persisted(
        self, *, server_id: str, metric_type: str | None
    ) -> PersistedCacheState | None:
        """Same file as `load`, but WITHOUT the TTL check.

        The two exist because they answer different questions:

        * `load`  — "may I skip the network entirely?" (TTL says the data is
                    recent enough that a round trip is not worth it)
        * `load_persisted` — "what do I already hold?" Freshness here is decided
                    by comparing the server's digest against the stored one, so
                    age is irrelevant: a year-old cache whose digest still
                    matches is exactly as correct as a one-second-old one.

        Returns a `PersistedCacheState` (`records`, `errors`, `digest`,
        `blob_xmins`, `undecryptable_xmins`, `undecryptable_errors`,
        `identity_fingerprint`). Older files written before these fields exist
        safely default to `None` / `{}` so upgrades remain backward-compatible.

        Disabled (TTL=0) reads as a miss like everything else: that setting means
        "keep nothing on disk", so there is by definition nothing to reuse.
        """

        if not self.enabled:
            return None
        path = self._path(metric_type)
        raw = self._read_snapshot_json(metric_type, path)
        if raw is None or raw.get("server_id") != server_id:
            return None
        records = raw.get("records")
        if not isinstance(records, list):
            return None
        errors = raw.get("errors")
        if not isinstance(errors, list):
            errors = []
        raw_digest = raw.get("digest")
        digest = dict(raw_digest) if isinstance(raw_digest, dict) else None
        xmins_raw = raw.get("blob_xmins")
        blob_xmins: dict[str, str] = {}
        if isinstance(xmins_raw, dict):
            blob_xmins = {str(k): str(v) for k, v in xmins_raw.items()}
        undec_raw = raw.get("undecryptable_xmins")
        undecryptable_xmins: dict[str, str] = {}
        if isinstance(undec_raw, dict):
            for k, v in undec_raw.items():
                valid = parse_valid_xmin(v)
                if k and valid is not None:
                    undecryptable_xmins[str(k)] = valid
        undec_err_raw = raw.get("undecryptable_errors")
        undecryptable_errors: dict[str, str] = {}
        if isinstance(undec_err_raw, dict):
            undecryptable_errors = {
                str(k): str(v) for k, v in undec_err_raw.items() if k and isinstance(v, str)
            }
        undec_rep_raw = raw.get("undecryptable_reported_at")
        undecryptable_reported_at: dict[str, float] = {}
        if isinstance(undec_rep_raw, dict):
            for k, v in undec_rep_raw.items():
                if k and isinstance(v, (int, float)) and not isinstance(v, bool):
                    ts = float(v)
                    if math.isfinite(ts):
                        undecryptable_reported_at[str(k)] = ts
        fp_raw = raw.get("identity_fingerprint")
        identity_fingerprint = fp_raw if isinstance(fp_raw, str) and fp_raw else None
        return PersistedCacheState(
            records=[row for row in records if isinstance(row, dict)],
            errors=[str(item) for item in errors],
            digest=digest,
            blob_xmins=blob_xmins,
            undecryptable_xmins=undecryptable_xmins,
            undecryptable_errors=undecryptable_errors,
            identity_fingerprint=identity_fingerprint,
            undecryptable_reported_at=undecryptable_reported_at,
        )

    def save(
        self,
        records: list[dict[str, Any]],
        *,
        server_id: str,
        metric_type: str | None,
        errors: list[str] | None = None,
        digest: dict[str, Any] | None = None,
        blob_xmins: dict[str, str] | None = None,
        undecryptable_xmins: dict[str, str] | None = None,
        undecryptable_errors: dict[str, str] | None = None,
        undecryptable_reported_at: dict[str, float] | None = None,
        identity_fingerprint: str | None = None,
        started_at: float | None = None,
    ) -> None:
        """Persist a FULL (never limit-truncated) result set; best-effort.

        `started_at` is when the fetch that produced these rows BEGAN. The
        newest-starting fetch of a kind wins, across processes: the file's
        mtime is set to its fetch's start, and a save whose fetch began before
        that is dropped (review V5, 2026-10-03). The in-process generation
        check (R6) could not see a second MCP process sharing this pairing —
        two Claude Code sessions do exactly that — whose plain read, begun
        before the other's write, landed after it and hid the write for the
        whole TTL. Comparing starts, not save times, is what lets the writer's
        own re-read win over an older fetch that merely finished later.

        `errors` carries the fetch's per-envelope decrypt failures so a cache
        hit reports the same problem set the underlying fetch did — without it,
        a poisoned envelope's error (and the CLI's exit code 3) would flap
        with cache warmth.
        """

        # Still gated on `self.enabled`, deliberately. The catalog/digest path
        # would work better with rows kept on disk even at TTL=0, and that was
        # briefly implemented — but TTL=0 is how a user says "do not write my
        # decrypted health data to disk", and that is a PRIVACY choice, not a
        # bandwidth-tuning knob. Honour it; such a user pays for full fetches,
        # which is the trade they asked for.
        if not self.enabled:
            return
        path = self._path(metric_type)
        payload: dict[str, Any] = {
            "server_id": server_id,
            "metric_type": metric_type,
            "fetched_at": time.time(),
            "records": records,
            "errors": errors or [],
            "digest": digest,
            "blob_xmins": blob_xmins or {},
            "undecryptable_xmins": undecryptable_xmins or {},
            "undecryptable_errors": undecryptable_errors or {},
            "undecryptable_reported_at": undecryptable_reported_at or {},
        }
        if identity_fingerprint is not None:
            payload["identity_fingerprint"] = identity_fingerprint
        serialized = json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n"
        try:
            with self._kind_lock(metric_type):
                if started_at is not None:
                    barrier = self._newest_start_barrier(metric_type)
                    if barrier is not None and barrier > started_at:
                        _LOG.debug(
                            "Cache save skipped for %s: a newer fetch already wrote it", path.name
                        )
                        return
                write_secret_file(
                    path,
                    serialized,
                    harden_parent=True,
                    mtime=started_at,
                )
                # Drop any stale in-memory copy rather than caching the caller's
                # live mutable `payload` containers; the next read parses once
                # from the freshly written JSON and caches the unaliased snapshot.
                self._mem_cache.pop(metric_type, None)
                stamp = self._read_fresh_stamp(metric_type)
                stamp_newer = False
                if started_at is not None and stamp is not None:
                    for key in ("started_at", "expired_at"):
                        val = stamp.get(key)
                        if (
                            isinstance(val, (int, float))
                            and not isinstance(val, bool)
                            and float(val) > started_at
                        ):
                            stamp_newer = True
                            break
                if not stamp_newer:
                    try:
                        self._fresh_path(metric_type).unlink()
                    except FileNotFoundError:
                        pass
        except OSError as error:
            _LOG.warning("Cache write failed (%s); continuing uncached", type(error).__name__)

    def touch_fresh(
        self,
        *,
        server_id: str,
        metric_type: str | None,
        started_at: float | None = None,
    ) -> bool:
        """Refresh TTL freshness via a tiny sidecar without rewriting the main JSON.

        Preserves `records-<kind>.json`'s `st_mtime` (used as `started_at` across
        processes) and enforces the same newest-start barrier against concurrent
        fetches and committed writes (`expire()`).
        """
        if not self.enabled:
            return False
        path = self._path(metric_type)
        try:
            with self._kind_lock(metric_type):
                try:
                    st = path.stat()
                except OSError:
                    return False
                if started_at is not None:
                    barrier = self._newest_start_barrier(metric_type)
                    if barrier is not None and barrier > started_at:
                        _LOG.debug(
                            "Cache touch_fresh skipped for %s: a newer fetch/expire won", path.name
                        )
                        return False
                stamp: dict[str, Any] = {
                    "server_id": server_id,
                    "fetched_at": time.time(),
                    "json_mtime_ns": st.st_mtime_ns,
                    "json_size": st.st_size,
                }
                if started_at is not None:
                    stamp["started_at"] = started_at
                write_secret_file(
                    self._fresh_path(metric_type),
                    json.dumps(stamp, separators=(",", ":"), sort_keys=True) + "\n",
                    harden_parent=True,
                )
                return True
        except OSError as error:
            _LOG.warning("Cache freshness stamp write failed (%s)", type(error).__name__)
            return False

    def expire(self, metric_type: str | None) -> None:
        """Make a kind's cache stale without discarding or rewriting its main JSON (review V6).

        Called the moment a write is committed. Writes a tiny sidecar tombstone
        with `fetched_at: 0` and `expired_at: now` so `load()` misses immediately
        and any pre-write fetch (`started_at < expired_at`) cannot resurrect the
        stale snapshot, while `load_persisted()` keeps its rows and versions intact.

        When TTL=0 (`not self.enabled`), writes nothing if no snapshot exists on
        disk, but STILL invalidates an existing `records-<kind>.json` created by
        another process with TTL>0 so writes never stay invisible across processes.
        """
        path = self._path(metric_type)
        if not self.enabled and not path.exists():
            return
        try:
            with self._kind_lock(metric_type):
                if not self.enabled and not path.exists():
                    return
                tombstone: dict[str, Any] = {
                    "fetched_at": 0,
                    "expired_at": time.time(),
                }
                try:
                    st = path.stat()
                except FileNotFoundError:
                    pass
                except OSError as error:
                    _LOG.warning(
                        "Cache expire could not stat %s (%s)", path.name, type(error).__name__
                    )
                else:
                    tombstone["json_mtime_ns"] = st.st_mtime_ns
                    tombstone["json_size"] = st.st_size
                write_secret_file(
                    self._fresh_path(metric_type),
                    json.dumps(tombstone, separators=(",", ":"), sort_keys=True) + "\n",
                    harden_parent=True,
                )
        except OSError as error:
            _LOG.warning("Cache expire failed (%s)", type(error).__name__)

    def clear(self) -> None:
        """Drop every cached record file (used when (re)binding).

        `records-*`, not `records-*.json`: the narrower glob could not see the
        `.tmp-<pid>-<hex>` files an interrupted write leaves, so re-binding to a
        NEW account left the previous account's decrypted health data on disk —
        precisely what the rebind call site clears the cache to prevent. The
        directory holds nothing else.
        """

        self._mem_cache.clear()
        try:
            entries = list(self.directory.glob("records-*"))
        except OSError as error:
            _LOG.warning(
                "Cache clear could not list %s (%s); stale plaintext may remain",
                self.directory,
                type(error).__name__,
            )
            return
        for path in entries:
            try:
                path.unlink()
            except OSError as error:
                _LOG.warning(
                    "Cache clear could not remove %s (%s); stale plaintext may remain",
                    path.name,
                    type(error).__name__,
                )
                continue
