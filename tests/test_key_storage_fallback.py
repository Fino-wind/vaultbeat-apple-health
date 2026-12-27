"""Three places the private key can live, and the rules that keep that safe.

The product's own positioning names a VPS as a primary environment, and on a
headless VPS there is no system keyring — no D-Bus session, no login password to
root an encrypted store in. The constraint is not fixable by adding a dependency:
unattended means the process must be able to decrypt by itself, which means the
key must be reachable by the process, which means it is on disk or injected.

So: keyring where one exists, an env var for operators who will not accept a key
on disk, and a 0600 file otherwise. These tests pin the parts that are easy to
get subtly wrong and impossible to notice.
"""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from vaultbeat_mcp_local import store as store_mod
from vaultbeat_mcp_local.store import (
    PRIVATE_KEY_ENV,
    ConfigError,
    ConfigStore,
    _keyring_unavailable,
    identity_file_path,
)


class _NoKeyringError(Exception):
    """Stands in for keyring.errors.NoKeyringError.

    Named rather than imported, exactly as the production check does — that
    exception has moved modules between keyring versions, and an import that
    silently resolves to the wrong class would make EVERY failure look
    downgradeable, which is the dangerous direction.
    """

    __name__ = "NoKeyringError"


_NoKeyringError.__name__ = "NoKeyringError"


def test_only_a_missing_backend_counts_as_unavailable() -> None:
    """🔴 The safety of the whole fallback rests on this one predicate.

    "No backend exists" is a fact about the machine. A locked keychain, a denied
    prompt, a D-Bus hiccup are transient or permission failures — downgrading
    those to a plaintext file on a Mac would be a security incident wearing the
    costume of fault tolerance.
    """
    assert _keyring_unavailable(_NoKeyringError("none available")) is True
    for other in (
        RuntimeError("keychain is locked"),
        PermissionError("user denied access"),
        ValueError("dbus timeout"),
    ):
        assert _keyring_unavailable(other) is False, other


def test_identity_key_is_a_separate_file_from_config(tmp_path: Path) -> None:
    """The two secrets must not share a file.

    server_token alone downloads ciphertext it cannot read; the private key alone
    decrypts nothing it does not have. Together they are plaintext health data —
    and config.json is the file people cat, paste into bug reports and copy when
    migrating a machine.
    """
    config = tmp_path / "mcp-local" / "config.json"
    assert identity_file_path(config) != config
    assert identity_file_path(config).name == "identity.key"
    assert identity_file_path(config).parent == config.parent


def test_falls_back_to_a_0600_file_when_no_backend_exists(tmp_path: Path) -> None:
    config = tmp_path / "config.json"
    with mock.patch.object(store_mod.keyring, "set_password", side_effect=_NoKeyringError()):
        store_mod._keychain_store(config, "SECRET-KEY-MATERIAL")

    key_file = identity_file_path(config)
    assert key_file.read_text().strip() == "SECRET-KEY-MATERIAL"
    # 0600: owner-only. The file IS the decryption capability.
    assert oct(key_file.stat().st_mode)[-3:] == "600"


def test_a_real_keyring_failure_raises_instead_of_writing_a_file(tmp_path: Path) -> None:
    """The counterpart to the test above, and the more important direction:
    a Mac with a locked keychain must NOT quietly end up with a plaintext key,
    and the surfaced ConfigError must not echo raw keyring exception text."""
    config = tmp_path / "config.json"
    with mock.patch.object(
        store_mod.keyring,
        "set_password",
        side_effect=RuntimeError("locked-raw-secret-detail"),
    ), pytest.raises(store_mod.ConfigError) as caught:
        store_mod._keychain_store(config, "SECRET")
    assert "RuntimeError" in str(caught.value)
    assert "locked-raw-secret-detail" not in str(caught.value)
    assert not identity_file_path(config).exists()


def test_env_var_wins_over_everything(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The escape hatch for operators who will not accept a key on disk —
    systemd-creds, a vault, a KMS. We do not care where it came from."""
    config = tmp_path / "config.json"
    identity_file_path(config).write_text("FROM-FILE\n")
    monkeypatch.setenv(PRIVATE_KEY_ENV, "FROM-ENV")
    with mock.patch.object(store_mod.keyring, "get_password", return_value="FROM-KEYRING"):
        assert store_mod._keychain_load(config) == "FROM-ENV"


def test_an_injected_key_is_never_written_to_disk(tmp_path: Path) -> None:
    """Copying it to disk would defeat the only reason someone injects it."""
    config = tmp_path / "config.json"
    with mock.patch.object(store_mod.keyring, "set_password", side_effect=_NoKeyringError()):
        store_mod._keychain_store(config, "K")
    # _keychain_store never reads the env var — it persists what it was handed.
    # The guarantee is that callers holding an injected key simply do not call it;
    # what this pins is that the function has no hidden env-var write path.
    assert identity_file_path(config).read_text().strip() == "K"


def test_keyring_is_preferred_when_it_works(tmp_path: Path) -> None:
    """No downgrade on machines that have a keyring — macOS behaviour unchanged.

    get_password must be stubbed alongside set_password: "the write worked" is
    now decided by reading the value back, so a mock that accepts writes and
    returns nothing IS the null backend, and would land in the fallback below.
    """
    config = tmp_path / "config.json"
    with (
        mock.patch.object(store_mod.keyring, "set_password") as set_pw,
        mock.patch.object(store_mod.keyring, "get_password", return_value="K"),
    ):
        store_mod._keychain_store(config, "K")
    set_pw.assert_called_once()
    assert not identity_file_path(config).exists()


def test_a_silent_backend_still_lands_the_key_on_disk(tmp_path: Path) -> None:
    """The null backend: every operation is `pass`, so nothing ever raises.

    Every other case in this file constructs failure by RAISING. That was the
    entire imagination of the original suite — its header says "no D-Bus
    session" — and it is why the bug shipped: `keyring.backends.null.Keyring`
    implements set_password as a bare `pass`, so a "did the call raise" check
    reports success while the key goes nowhere. Not a hypothetical backend
    either: it is what PYTHON_KEYRING_BACKEND=...null... selects, i.e. what
    someone sets to silence a keyring error on exactly the kind of server that
    has no keyring.
    """
    config = tmp_path / "config.json"
    with (
        mock.patch.object(store_mod.keyring, "set_password", return_value=None),
        mock.patch.object(store_mod.keyring, "get_password", return_value=None),
    ):
        store_mod._keychain_store(config, "K")

    identity = identity_file_path(config)
    assert identity.is_file(), (
        "set_password returned without raising, so the write looked fine — but "
        "nothing was stored and the file fallback never engaged. That is silent "
        "key loss."
    )
    assert identity.read_text(encoding="utf-8").strip() == "K"


def test_a_silent_backend_does_not_lose_a_freshly_minted_identity(tmp_path: Path) -> None:
    """The real guardrail: assert the KEY SURVIVES, not what a function returned.

    ensure_initialized mints a keypair and calls save(), which strips the private
    key from config.json by design. If the keyring swallowed it and no file was
    written, the key that was just generated no longer exists anywhere — and the
    only symptom is a later "missing key material" on a config that looks fine.
    """
    config = tmp_path / "config.json"
    store = store_mod.ConfigStore(config)

    with (
        mock.patch.object(store_mod.keyring, "set_password", return_value=None),
        mock.patch.object(store_mod.keyring, "get_password", return_value=None),
    ):
        created = store.ensure_initialized()
        reloaded = store.load()

    assert reloaded is not None
    assert reloaded.private_key_base64 == created.private_key_base64
    assert identity_file_path(config).is_file()


def test_the_error_names_the_environment_cause_before_packages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """keyring's own message sends readers to install a package. The actual
    cause on a machine that HAS a keyring is two missing environment variables —
    which cost Hermes three separate failed attempts over a week because nothing
    ever told it to look there."""
    monkeypatch.setattr(store_mod.sys, "platform", "linux")
    hint = store_mod._keyring_env_hint()
    assert "DBUS_SESSION_BUS_ADDRESS" in hint
    assert "XDG_RUNTIME_DIR" in hint
    assert "AI AGENT" in hint
    assert "NOT a missing package" in hint
    # The env-var route must be named too, for the genuinely headless case.
    assert PRIVATE_KEY_ENV in hint


def test_windows_1312_falls_back_end_to_end_and_rejects_other_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FakePyWinError(Exception):
        pass

    err_1312 = FakePyWinError(1312, "CredRead", "no such logon session")
    err_denied = FakePyWinError(5, "CredRead", "access denied")
    config = tmp_path / "config.json"

    # win32 + 1312: first-time bind falls back to identity.key and reloads cleanly.
    monkeypatch.setattr(store_mod.sys, "platform", "win32")
    store = ConfigStore(config)
    with (
        mock.patch.object(store_mod.keyring, "set_password", side_effect=err_1312),
        mock.patch.object(store_mod.keyring, "get_password", side_effect=err_1312),
    ):
        created = store.ensure_initialized()
        reloaded = store.load()
    assert reloaded is not None
    assert reloaded.private_key_base64 == created.private_key_base64
    assert identity_file_path(config).is_file()

    # win32 + 1312 with config present and identity.key missing fails loudly with winerror=1312.
    identity_file_path(config).unlink()
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=err_1312),
        pytest.raises(ConfigError) as missing_err,
    ):
        store.load()
    assert "winerror=1312" in str(missing_err.value)
    assert "Windows Credential Manager" in str(missing_err.value)

    # win32 + non-1312 (access denied = 5) refuses to downgrade to identity.key.
    config2 = tmp_path / "config2.json"
    store2 = ConfigStore(config2)
    with (
        mock.patch.object(store_mod.keyring, "set_password", side_effect=err_denied),
        pytest.raises(ConfigError),
    ):
        store2.ensure_initialized()
    assert not identity_file_path(config2).exists()

    # darwin + args=(1312,) refuses to downgrade to identity.key.
    monkeypatch.setattr(store_mod.sys, "platform", "darwin")
    config3 = tmp_path / "config3.json"
    store3 = ConfigStore(config3)
    with (
        mock.patch.object(store_mod.keyring, "set_password", side_effect=err_1312),
        pytest.raises(ConfigError),
    ):
        store3.ensure_initialized()
    assert not identity_file_path(config3).exists()


def test_linux_keyring_locked_fails_closed_with_unlock_and_headless_guidance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class KeyringLocked(Exception):
        pass

    monkeypatch.setattr(store_mod.sys, "platform", "linux")
    config = tmp_path / "config.json"
    store = ConfigStore(config)
    with (
        mock.patch.object(store_mod.keyring, "set_password", side_effect=KeyringLocked("locked!")),
        pytest.raises(ConfigError) as caught,
    ):
        store.ensure_initialized()

    msg = str(caught.value)
    assert not identity_file_path(config).exists(), "locked keyring must never silently downgrade"
    assert "LOCKED" in msg
    assert "gnome-keyring-daemon --unlock" in msg
    assert "DBUS_SESSION_BUS_ADDRESS= uvx vaultbeat-apple-health@latest bind" in msg
    assert "add both to this MCP server" not in msg


def test_linux_keyring_locked_reads_and_updates_existing_identity_file_without_writing_keyring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After headless recovery writes a 0600 identity.key, normal processes
    running without DBUS_SESSION_BUS_ADDRESS= must load, save, update, status,
    and doctor cleanly even when the desktop keyring raises KeyringLocked."""
    import asyncio

    from vaultbeat_mcp_local.service import VaultbeatLocalService

    class KeyringLocked(Exception):
        pass

    monkeypatch.setattr(store_mod.sys, "platform", "linux")
    config_path = tmp_path / "config.json"
    store = ConfigStore(config_path)

    # Step 1: Headless bind writes identity.key (mode 0600) beside config.json.
    with (
        mock.patch.object(store_mod.keyring, "set_password", side_effect=_NoKeyringError()),
        mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()),
    ):
        created = store.ensure_initialized(server_name="Linux Box")
        bound = store.update(
            server_id="11111111-2222-4333-8444-555555555555",
            server_token="tok-secret",
            owner_user_id="22222222-3333-4444-8555-666666666666",
            owner_public_key_base64=created.public_key_base64,
            bound_at="2026-12-25T10:00:00+00:00",
        )
    assert identity_file_path(config_path).is_file()

    # Step 2: Subsequent normal session hits KeyringLocked on every keyring call.
    set_pw = mock.Mock(side_effect=KeyringLocked("locked!"))
    get_pw = mock.Mock(side_effect=KeyringLocked("locked!"))
    with (
        mock.patch.object(store_mod.keyring, "set_password", set_pw),
        mock.patch.object(store_mod.keyring, "get_password", get_pw),
    ):
        loaded = store.load()
        assert loaded is not None
        assert loaded.private_key_base64 == created.private_key_base64
        assert loaded.public_key_base64 == created.public_key_base64
        assert loaded.is_bound

        ensured = store.ensure_initialized()
        assert ensured.private_key_base64 == created.private_key_base64

        store.save(loaded)
        updated = store.update(last_sync_at="2026-12-25T12:00:00+00:00")
        assert updated.last_sync_at == "2026-12-25T12:00:00+00:00"
        assert set_pw.call_count == 0, "save/update must not touch locked keyring when key matches identity.key"

        class _StubCloud:
            async def sync_digest(self, _token: str, **_kw: object) -> tuple[dict[str, object], None]:
                return ({"count": 0, "max_xmin": None, "sum_xmin": 0}, None)

            async def sync(self, _token: str, **_kw: object) -> list[dict[str, object]]:
                return []

        service = VaultbeatLocalService(store, _StubCloud())  # type: ignore[arg-type]
        status = service.status()
        assert status["initialized"] is True
        assert status["bound"] is True
        assert "config_error" not in status

        monkeypatch.setattr(service, "_probe_cloud", lambda _url: (True, "reachable (test)"))
        monkeypatch.setattr(service, "_client_version_status", lambda: ("0.9.6", "0.9.6", "up to date"))
        async def _fake_ios_status(_cfg: object, **_kw: object) -> tuple[None, bool]:
            return (None, False)
        monkeypatch.setattr(service, "_check_ios_app_status", _fake_ios_status)

        report = asyncio.run(service.doctor())
        checks = {c["name"]: c for c in report["checks"]}
        assert checks["config"]["ok"] is True
        assert checks["identity_key"]["ok"] is True
        assert checks["bound"]["ok"] is True
        assert "PLAINTEXT FILE" in report["scope"]["private_key_location"]
        assert str(identity_file_path(config_path)) in report["scope"]["private_key_location"]
        assert bound.server_id == status["server_id"]


def test_linux_keyring_locked_recovers_deleted_config_from_existing_identity_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If config.json is gone while identity.key survives, ensure_initialized()
    must recover the existing key rather than crashing or minting a new one."""

    class KeyringLocked(Exception):
        pass

    monkeypatch.setattr(store_mod.sys, "platform", "linux")
    config_path = tmp_path / "config.json"
    store = ConfigStore(config_path)

    with (
        mock.patch.object(store_mod.keyring, "set_password", side_effect=_NoKeyringError()),
        mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()),
    ):
        original = store.ensure_initialized()

    config_path.unlink()
    set_pw = mock.Mock(side_effect=KeyringLocked("locked!"))
    with (
        mock.patch.object(store_mod.keyring, "set_password", set_pw),
        mock.patch.object(store_mod.keyring, "get_password", side_effect=KeyringLocked("locked!")),
    ):
        recovered = store.ensure_initialized()

    assert recovered.private_key_base64 == original.private_key_base64
    assert recovered.public_key_base64 == original.public_key_base64
    assert set_pw.call_count == 0


def test_linux_keyring_locked_still_fails_closed_for_missing_empty_mismatched_or_changed_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Security boundaries must remain fail-closed when keyring is locked:
    - no identity.key on disk -> raise KeyringLocked ConfigError
    - empty/whitespace identity.key -> raise KeyringLocked ConfigError
    - stale/mismatched identity.key -> raise crossed-identity ConfigError with KeyringLocked diagnosis
    - save() with a DIFFERENT private key -> fail closed, never overwrite identity.key
    - unlocked keyring still takes priority over identity.key."""
    from dataclasses import replace

    from vaultbeat_mcp_local.crypto import generate_x25519_keypair

    class KeyringLocked(Exception):
        pass

    monkeypatch.setattr(store_mod.sys, "platform", "linux")

    # (a) Brand new install with both get_password and set_password locked -> fail closed.
    fresh_path = tmp_path / "fresh" / "config.json"
    fresh_store = ConfigStore(fresh_path)
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=KeyringLocked("locked!")),
        mock.patch.object(store_mod.keyring, "set_password", side_effect=KeyringLocked("locked!")),
        pytest.raises(ConfigError) as fresh_err,
    ):
        fresh_store.ensure_initialized()
    assert "LOCKED" in str(fresh_err.value)
    assert not identity_file_path(fresh_path).exists()
    assert not fresh_path.exists()

    # Setup a bound headless install to test (b)-(f).
    config_path = tmp_path / "existing" / "config.json"
    store = ConfigStore(config_path)
    with (
        mock.patch.object(store_mod.keyring, "set_password", side_effect=_NoKeyringError()),
        mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()),
    ):
        created = store.ensure_initialized()

    # (b) save() with a DIFFERENT private key must still call _keychain_store and fail closed.
    other_priv, other_pub = generate_x25519_keypair()
    changed_cfg = replace(created, private_key_base64=other_priv, public_key_base64=other_pub)
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=KeyringLocked("locked!")),
        mock.patch.object(store_mod.keyring, "set_password", side_effect=KeyringLocked("locked!")),
        pytest.raises(ConfigError) as save_err,
    ):
        store.save(changed_cfg)
    assert "LOCKED" in str(save_err.value)
    assert identity_file_path(config_path).read_text(encoding="utf-8").strip() == created.private_key_base64

    # (c) Mismatched/stale identity.key while keyring is locked -> cryptographic guard refuses
    #     and diagnosis includes the KeyringLocked unlock guidance.
    identity_file_path(config_path).write_text(other_priv + "\n", encoding="utf-8")
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=KeyringLocked("locked!")),
        pytest.raises(ConfigError) as mismatch_err,
    ):
        store.load()
    mismatch_msg = str(mismatch_err.value)
    assert "does not match" in mismatch_msg
    assert "KeyringLocked" in mismatch_msg
    assert "gnome-keyring-daemon --unlock" in mismatch_msg

    # (d) Unlocked keyring still wins over an existing identity.key on disk.
    with mock.patch.object(store_mod.keyring, "get_password", return_value=created.private_key_base64):
        loaded_from_keyring = store.load()
    assert loaded_from_keyring is not None
    assert loaded_from_keyring.private_key_base64 == created.private_key_base64

    # (e) Empty/whitespace or non-UTF8 identity.key -> fail closed with KeyringLocked guidance.
    identity_file_path(config_path).write_text("   \n", encoding="utf-8")
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=KeyringLocked("locked!")),
        pytest.raises(ConfigError) as empty_err,
    ):
        store.load()
    assert "LOCKED" in str(empty_err.value)

    identity_file_path(config_path).write_bytes(b"\xff\xfe\xfd")
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=KeyringLocked("locked!")),
        pytest.raises(ConfigError) as binary_err,
    ):
        store.load()
    assert "LOCKED" in str(binary_err.value)

    # (f) Missing identity.key with existing config.json -> fail closed with KeyringLocked guidance.
    identity_file_path(config_path).unlink()
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=KeyringLocked("locked!")),
        pytest.raises(ConfigError) as missing_err,
    ):
        store.load()
    assert "LOCKED" in str(missing_err.value)
    assert "gnome-keyring-daemon --unlock" in str(missing_err.value)


def test_unreadable_or_corrupt_identity_file_raises_config_error_and_never_crashes_status_or_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Unreadable (0000 / PermissionError) or non-UTF-8 identity.key must raise
    ConfigError (never raw PermissionError/UnicodeDecodeError) so status(), demo
    status(), and doctor() degrade cleanly; under KeyringLocked the error must
    still fail closed AND surface unreadable or empty identity.key, and recovery
    logs must name the actual key source instead of falsely claiming Keychain."""
    import asyncio
    import logging
    import os

    from vaultbeat_mcp_local.service import VaultbeatLocalService

    class KeyringLocked(Exception):
        pass

    monkeypatch.setattr(store_mod.sys, "platform", "linux")
    config_path = tmp_path / "config.json"
    store = ConfigStore(config_path)

    with (
        mock.patch.object(store_mod.keyring, "set_password", side_effect=_NoKeyringError()),
        mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()),
    ):
        store.ensure_initialized()

    id_file = identity_file_path(config_path)
    service = VaultbeatLocalService(store)

    # 1. Non-UTF-8 bytes in identity.key under NoKeyringError -> ConfigError, status & doctor survive.
    id_file.write_bytes(b"\xff\xfe\xfd")
    with mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()):
        with pytest.raises(ConfigError) as bad_utf8_err:
            store.load()
        assert "UnicodeDecodeError" in str(bad_utf8_err.value)
        assert "present, unreadable (UnicodeDecodeError)" in str(bad_utf8_err.value)

        status = service.status()
        assert status["initialized"] is True
        assert status["bound"] is False
        assert "UnicodeDecodeError" in status["config_error"]

        monkeypatch.setenv("VAULTBEAT_DEMO", "1")
        demo_status = VaultbeatLocalService(store).status()
        assert "config_error" in demo_status
        monkeypatch.delenv("VAULTBEAT_DEMO")

        report = asyncio.run(service.doctor())
        assert report["ok"] is False
        assert report["checks"][0]["name"] == "config"
        assert report["checks"][0]["ok"] is False

    # 2. Non-UTF-8 bytes under KeyringLocked -> fail closed AND report unreadable identity.key.
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=KeyringLocked("locked!")),
        pytest.raises(ConfigError) as locked_utf8_err,
    ):
        store.load()
    assert "LOCKED" in str(locked_utf8_err.value)
    assert "UnicodeDecodeError" in str(locked_utf8_err.value)
    assert str(id_file) in str(locked_utf8_err.value)

    # 3. Unreadable permissions (0000 on non-root POSIX) -> ConfigError under both NoKeyringError & KeyringLocked.
    id_file.write_text("VALID-LOOKING\n", encoding="utf-8")
    can_chmod_test = hasattr(os, "geteuid") and os.geteuid() != 0
    if can_chmod_test:
        os.chmod(id_file, 0o000)
    try:
        if can_chmod_test:
            with mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()):
                with pytest.raises(ConfigError) as perm_err:
                    store.load()
                assert "PermissionError" in str(perm_err.value)
                assert "present, unreadable (PermissionError)" in str(perm_err.value)
                assert "config_error" in service.status()
                assert asyncio.run(service.doctor())["ok"] is False

            with (
                mock.patch.object(store_mod.keyring, "get_password", side_effect=KeyringLocked("locked!")),
                pytest.raises(ConfigError) as locked_perm_err,
            ):
                store.load()
            assert "LOCKED" in str(locked_perm_err.value)
            assert "PermissionError" in str(locked_perm_err.value)
            assert str(id_file) in str(locked_perm_err.value)
    finally:
        if can_chmod_test:
            os.chmod(id_file, 0o600)

    # 4. Empty identity.key diagnosis AND KeyringLocked error distinguish `present, empty`.
    id_file.write_text("   \n", encoding="utf-8")
    with mock.patch.object(store_mod.keyring, "get_password", return_value=None):
        diag = store_mod._key_lookup_diagnosis(config_path)
    assert "present, empty" in diag
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=KeyringLocked("locked!")),
        pytest.raises(ConfigError) as locked_empty_err,
    ):
        store.load()
    assert "LOCKED" in str(locked_empty_err.value)
    assert "present, empty" in str(locked_empty_err.value)
    assert str(id_file) in str(locked_empty_err.value)

    # 5. ensure_initialized() recovering from identity.key logs identity file (not "still in the Keychain"),
    #    while recovering from Keychain logs "the Keychain".
    from vaultbeat_mcp_local.crypto import generate_x25519_keypair

    valid_priv, valid_pub = generate_x25519_keypair()
    config_path.unlink()
    id_file.write_text(valid_priv + "\n", encoding="utf-8")
    caplog.clear()
    with (
        caplog.at_level(logging.WARNING, logger="vaultbeat_mcp_local.store"),
        mock.patch.object(store_mod.keyring, "get_password", side_effect=_NoKeyringError()),
        mock.patch.object(store_mod.keyring, "set_password", side_effect=_NoKeyringError()),
    ):
        recovered = store.ensure_initialized()
    assert recovered.public_key_base64 == valid_pub
    assert str(id_file) in caplog.text
    assert "still in the Keychain" not in caplog.text

    config_path.unlink()
    id_file.unlink()
    caplog.clear()
    with (
        caplog.at_level(logging.WARNING, logger="vaultbeat_mcp_local.store"),
        mock.patch.object(store_mod.keyring, "get_password", return_value=valid_priv),
        mock.patch.object(store_mod.keyring, "set_password", return_value=None),
    ):
        recovered_kc = store.ensure_initialized()
    assert recovered_kc.public_key_base64 == valid_pub
    assert "the Keychain" in caplog.text

    # 6. Truncated/corrupt identity.key with deleted config.json -> ensure_initialized raises ConfigError
    #    (not raw ValueError/binascii.Error) and does not overwrite identity.key.
    config_path.unlink()
    id_file.write_text("not-valid-base64!!!\n", encoding="utf-8")
    with (
        mock.patch.object(store_mod.keyring, "get_password", side_effect=KeyringLocked("locked!")),
        pytest.raises(ConfigError) as corrupt_err,
    ):
        store.ensure_initialized()
    assert "truncated or corrupted" in str(corrupt_err.value)
    assert id_file.read_text(encoding="utf-8").strip() == "not-valid-base64!!!"
