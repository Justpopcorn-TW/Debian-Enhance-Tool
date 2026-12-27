#!/usr/bin/env python3
"""Unit tests for fido2-passkey-manager-ctl."""

from __future__ import annotations

import contextlib
import importlib.machinery
import importlib.util
import os
import pwd
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256

REPO_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), ".."))
CTL_PATH = os.path.join(REPO_DIR, "libexec", "fido2-passkey-manager-ctl")


def _load_ctl_module():
    loader = importlib.machinery.SourceFileLoader("fido2_passkey_manager_ctl", CTL_PATH)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _make_es256_cose_key() -> ES256:
    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.public_key().public_numbers()
    x = nums.x.to_bytes(32, "big")
    y = nums.y.to_bytes(32, "big")
    return ES256({1: 2, 3: ES256.ALGORITHM, -1: 1, -2: x, -3: y})


class TestPasskeyManager(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ctl = _load_ctl_module()
        cls.klib = cls.ctl._klib
        assert cls.klib is not None, "fido2_keyring_lib must be importable for tests"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="pm-test-")
        self.u2f_path = os.path.join(self.tmp.name, "u2f_keys")
        self.state_dir = os.path.join(self.tmp.name, "fido2-keyring")
        self.backup_dir = os.path.join(self.tmp.name, "backups")
        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)

        self.key1_id = bytes.fromhex("11" * 32)
        self.key1_cose = _make_es256_cose_key()
        self.key2_id = bytes.fromhex("22" * 32)
        self.key2_cose = _make_es256_cose_key()
        self.other_id = bytes.fromhex("aa" * 32)
        self.other_cose = _make_es256_cose_key()

        self.fake_pw = pwd.struct_passwd(("alice", "x", 1001, 1001, "Alice", "/home/alice", "/bin/bash"))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _seed_u2f_file(self) -> None:
        seg1 = self.klib.format_u2f_key_segment(self.key1_id, self.key1_cose, "+presence+pin")
        seg2 = self.klib.format_u2f_key_segment(self.key2_id, self.key2_cose, "+presence+pin")
        seg_other = self.klib.format_u2f_key_segment(self.other_id, self.other_cose, "+presence+pin")
        with open(self.u2f_path, "w", encoding="utf-8") as f:
            f.write("# header comment\n")
            f.write(f"bob:{seg_other}\n")
            f.write(f"alice:{seg1}:{seg2}\n")

    def _seed_keyring_state(self, cred_id: bytes, cose_key: ES256, pw_text: str = "secret-pw") -> None:
        hmac_out = b"\x42" * 32
        hmac_salt = b"\x33" * 32
        self.ctl._save_keyring_wrapped_state(
            pw=self.fake_pw,
            passphrase_bytes=pw_text.encode("utf-8"),
            hmac_output=hmac_out,
            rp_id="pam://testhost",
            cred_id=cred_id,
            cose_key=cose_key,
            hmac_salt=hmac_salt,
            sign_count=7,
            cred_source="test_seed",
            state_dir=self.state_dir,
        )

    def test_multi_key_u2f_upsert_and_remove_preserves_other_keys_and_users(self) -> None:
        self._seed_u2f_file()

        key3_id = bytes.fromhex("33" * 32)
        key3_cose = _make_es256_cose_key()
        backup = self.ctl.upsert_u2f_key_segment(
            "alice", key3_id, key3_cose, path=self.u2f_path, backup_dir=self.backup_dir
        )
        self.assertIsNotNone(backup)
        self.assertTrue(os.path.isfile(backup))

        alice_keys = self.klib.load_user_u2f_keys("alice", path=self.u2f_path)
        self.assertEqual([e.cred_id for e in alice_keys], [self.key1_id, self.key2_id, key3_id])

        bob_keys = self.klib.load_user_u2f_keys("bob", path=self.u2f_path)
        self.assertEqual([e.cred_id for e in bob_keys], [self.other_id])

        # Remove middle key2, verify key1 & key3 & comment & bob stay intact
        removed = self.ctl.remove_u2f_key_segment(
            "alice", self.key2_id, path=self.u2f_path, backup_dir=self.backup_dir
        )
        self.assertTrue(removed)
        alice_after = self.klib.load_user_u2f_keys("alice", path=self.u2f_path)
        self.assertEqual([e.cred_id for e in alice_after], [self.key1_id, key3_id])

        with open(self.u2f_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("# header comment", content)
        self.assertIn("bob:", content)

    def test_list_user_passkeys_merges_root_and_screen(self) -> None:
        self._seed_u2f_file()
        self._seed_keyring_state(self.key2_id, self.key2_cose)

        keys = self.ctl.list_user_passkeys("alice", u2f_keys_path=self.u2f_path, state_dir=self.state_dir)
        self.assertEqual(len(keys), 2)
        # Active screen-unlock key (key2) should be ordered first
        self.assertEqual(keys[0]["cred_id_hex"], self.key2_id.hex())
        self.assertTrue(keys[0]["has_root"])
        self.assertTrue(keys[0]["has_screen"])
        self.assertEqual(keys[0]["sign_count"], 7)

        self.assertEqual(keys[1]["cred_id_hex"], self.key1_id.hex())
        self.assertTrue(keys[1]["has_root"])
        self.assertFalse(keys[1]["has_screen"])

    def test_toggle_root_on_from_screen_only_key(self) -> None:
        # Only keyring exists; u2f_keys has no entry for alice
        self._seed_keyring_state(self.key1_id, self.key1_cose)
        keys_before = self.ctl.list_user_passkeys("alice", u2f_keys_path=self.u2f_path, state_dir=self.state_dir)
        self.assertEqual(len(keys_before), 1)
        self.assertFalse(keys_before[0]["has_root"])
        self.assertTrue(keys_before[0]["has_screen"])

        # Turning Root ON reuses COSE key from keyring state without needing hardware
        res = self.ctl.toggle_root_permission_op(
            "alice",
            self.key1_id.hex(),
            enable=True,
            u2f_keys_path=self.u2f_path,
            state_dir=self.state_dir,
            backup_dir=self.backup_dir,
        )
        self.assertTrue(res["ok"])

        keys_after = self.ctl.list_user_passkeys("alice", u2f_keys_path=self.u2f_path, state_dir=self.state_dir)
        self.assertEqual(len(keys_after), 1)
        self.assertTrue(keys_after[0]["has_root"])
        self.assertTrue(keys_after[0]["has_screen"])

    def test_delete_passkey_removes_from_both_stores(self) -> None:
        self._seed_u2f_file()
        self._seed_keyring_state(self.key1_id, self.key1_cose)

        res = self.ctl.delete_passkey_op(
            "alice",
            self.key1_id.hex(),
            u2f_keys_path=self.u2f_path,
            state_dir=self.state_dir,
            backup_dir=self.backup_dir,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["removed_root"])
        self.assertTrue(res["removed_screen"])

        # key2 must remain in u2f_keys, keyring file must be gone
        keys = self.ctl.list_user_passkeys("alice", u2f_keys_path=self.u2f_path, state_dir=self.state_dir)
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0]["cred_id_hex"], self.key2_id.hex())
        self.assertFalse(os.path.exists(self.klib.state_file_path("alice", state_dir=self.state_dir)))

    def test_add_passkey_bad_linux_password_never_touches_card(self) -> None:
        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "verify_unix_password", return_value=False),
            mock.patch.object(self.klib, "open_fido2_pcsc_device") as mock_open,
        ):
            res = self.ctl.add_passkey_op(
                username="alice",
                allow_root=True,
                allow_screen=True,
                fido2_pin="123456",
                linux_password="wrong",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["error_code"], "bad_password")
            mock_open.assert_not_called()

    def test_add_passkey_unified_preserves_existing_u2f_keys(self) -> None:
        self._seed_u2f_file()
        new_cid = bytes.fromhex("99" * 32)
        new_cose = _make_es256_cose_key()

        fake_ctap = mock.MagicMock()
        fake_ctap.info.extensions = ["hmac-secret"]

        @contextlib.contextmanager
        def _fake_open():
            yield mock.MagicMock(), "Mock Reader"

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "verify_unix_password", return_value=True),
            mock.patch.object(self.ctl, "Ctap2", return_value=fake_ctap),
            mock.patch.object(self.klib, "open_fido2_pcsc_device", side_effect=_fake_open),
            mock.patch.object(self.klib, "create_unified_hmac_credential", return_value=(new_cid, new_cose)),
            mock.patch.object(self.klib, "assert_and_extract_hmac_secret", return_value=(b"\x55" * 32, 12)),
            mock.patch.object(self.ctl, "_run_pam_single_secret_auth", return_value=True),
        ):
            res = self.ctl.add_passkey_op(
                username="alice",
                allow_root=True,
                allow_screen=True,
                fido2_pin="123456",
                linux_password="correct-password",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
            )

        self.assertTrue(res["ok"])
        keys = self.ctl.list_user_passkeys("alice", u2f_keys_path=self.u2f_path, state_dir=self.state_dir)
        self.assertEqual(len(keys), 3)
        self.assertEqual(keys[0]["cred_id_hex"], new_cid.hex())
        self.assertTrue(keys[0]["has_root"])
        self.assertTrue(keys[0]["has_screen"])

    def test_bind_screen_unlock_upgrades_when_hmac_secret_missing(self) -> None:
        self._seed_u2f_file()
        upgraded_cid = bytes.fromhex("77" * 32)
        upgraded_cose = _make_es256_cose_key()

        fake_ctap = mock.MagicMock()
        fake_ctap.info.extensions = ["hmac-secret"]

        @contextlib.contextmanager
        def _fake_open():
            yield mock.MagicMock(), "Mock Reader"

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "verify_unix_password", return_value=True),
            mock.patch.object(self.ctl, "Ctap2", return_value=fake_ctap),
            mock.patch.object(self.klib, "open_fido2_pcsc_device", side_effect=_fake_open),
            mock.patch.object(
                self.klib,
                "assert_and_extract_hmac_secret",
                side_effect=[self.klib.HmacSecretMissingError("no hmac"), (b"\x66" * 32, 3)],
            ),
            mock.patch.object(
                self.klib,
                "create_unified_hmac_credential",
                return_value=(upgraded_cid, upgraded_cose),
            ),
        ):
            res = self.ctl.bind_screen_unlock_op(
                username="alice",
                cred_id_hex=self.key1_id.hex(),
                linux_password="pw",
                fido2_pin="1234",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
            )

        self.assertTrue(res["ok"])
        self.assertEqual(res["cred_id_hex"], upgraded_cid.hex())
        # key1 upgraded in-place, key2 preserved!
        alice_u2f = [e.cred_id for e in self.klib.load_user_u2f_keys("alice", path=self.u2f_path)]
        self.assertEqual(alice_u2f, [upgraded_cid, self.key2_id])

    def test_rpc_dispatcher_and_localization(self) -> None:
        self._seed_u2f_file()
        lock = threading.Lock()
        with mock.patch.object(self.ctl, "probe_card_status", return_value={"state": "no_reader", "reader": ""}):
            resp = self.ctl._handle_rpc_request(
                {"cmd": "get_state", "user": "alice"},
                card_lock=lock,
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
            )
        self.assertTrue(resp["ok"])
        self.assertEqual(len(resp["passkeys"]), 2)

        bad = self.ctl._handle_rpc_request(
            {"cmd": "not_a_real_cmd", "user": "alice"},
            card_lock=lock,
            u2f_keys_path=self.u2f_path,
            state_dir=self.state_dir,
        )
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error_code"], "unknown_cmd")

        for loc in ("en_US.UTF-8", "zh_TW.UTF-8", "zh_CN.UTF-8"):
            tr = self.ctl.ui_strings(loc)
            self.assertIn("app_title", tr)
            self.assertIn("add_passkey", tr)

    def test_add_passkey_root_only_skips_linux_password_and_keyring(self) -> None:
        new_cid = bytes.fromhex("88" * 32)
        new_cose = _make_es256_cose_key()
        fake_ctap = mock.MagicMock()
        fake_ctap.info.extensions = ["hmac-secret"]

        @contextlib.contextmanager
        def _fake_open():
            yield mock.MagicMock(), "Mock Reader"

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "verify_unix_password") as mock_unix,
            mock.patch.object(self.ctl, "Ctap2", return_value=fake_ctap),
            mock.patch.object(self.klib, "open_fido2_pcsc_device", side_effect=_fake_open),
            mock.patch.object(self.klib, "create_unified_hmac_credential", return_value=(new_cid, new_cose)),
            mock.patch.object(self.ctl, "_run_pam_single_secret_auth", return_value=True),
        ):
            res = self.ctl.add_passkey_op(
                username="alice",
                allow_root=True,
                allow_screen=False,
                fido2_pin="123456",
                linux_password="",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
            )

        self.assertTrue(res["ok"])
        mock_unix.assert_not_called()
        keys = self.ctl.list_user_passkeys("alice", u2f_keys_path=self.u2f_path, state_dir=self.state_dir)
        self.assertEqual(len(keys), 1)
        self.assertTrue(keys[0]["has_root"])
        self.assertFalse(keys[0]["has_screen"])

    def test_sync_password_rewraps_secret_with_existing_cred(self) -> None:
        self._seed_keyring_state(self.key1_id, self.key1_cose, pw_text="old-pw")
        hmac_out = b"\x42" * 32

        @contextlib.contextmanager
        def _fake_open():
            yield mock.MagicMock(), "Mock Reader"

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "verify_unix_password", return_value=True),
            mock.patch.object(self.ctl, "Ctap2", return_value=mock.MagicMock()),
            mock.patch.object(self.klib, "open_fido2_pcsc_device", side_effect=_fake_open),
            mock.patch.object(self.klib, "assert_and_extract_hmac_secret", return_value=(hmac_out, 8)),
        ):
            res = self.ctl.sync_password_op(
                username="alice",
                linux_password="new-password-2026",
                fido2_pin="123456",
                state_dir=self.state_dir,
            )

        self.assertTrue(res["ok"])
        st = self.klib.load_enrolled_state("alice", state_dir=self.state_dir)
        recovered = self.klib.unwrap_passphrase(
            ciphertext=bytes.fromhex(st["ciphertext_hex"]),
            hmac_output=hmac_out,
            hkdf_salt=bytes.fromhex(st["hkdf_salt_hex"]),
            nonce=bytes.fromhex(st["nonce_hex"]),
            uid=self.fake_pw.pw_uid,
            username="alice",
            rp_id=st["rp_id"],
            cred_id=self.key1_id,
        )
        self.assertEqual(recovered, b"new-password-2026")
        self.assertEqual(st["sign_count"], 8)

    def test_sync_password_gui_delegates_to_keyring_ctl_system_popup(self) -> None:
        lock = threading.Lock()
        ok_proc = mock.MagicMock(returncode=0, stdout='{"status": "enrolled"}\n', stderr="")
        cancel_proc = mock.MagicMock(returncode=1, stdout="", stderr="Enrollment cancelled by user.\n")

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "_find_keyring_ctl_bin", return_value="/usr/local/sbin/fido2-keyring-ctl"),
            mock.patch.object(self.ctl.subprocess, "run", return_value=ok_proc) as mock_run,
        ):
            res = self.ctl._handle_rpc_request(
                {"cmd": "sync_password_gui", "user": "alice"},
                card_lock=lock,
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
            )
        self.assertTrue(res["ok"])
        called_cmd = mock_run.call_args[0][0]
        self.assertEqual(
            called_cmd,
            [
                "/usr/local/sbin/fido2-keyring-ctl",
                "rewrap",
                "--user",
                "alice",
                "--state-dir",
                self.state_dir,
                "--u2f-keys",
                self.u2f_path,
                "--gui",
            ],
        )

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "_find_keyring_ctl_bin", return_value="/usr/local/sbin/fido2-keyring-ctl"),
            mock.patch.object(self.ctl.subprocess, "run", return_value=cancel_proc),
        ):
            res_cancel = self.ctl.sync_password_gui_op(
                username="alice",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
            )
        self.assertFalse(res_cancel["ok"])
        self.assertTrue(res_cancel.get("cancelled"))

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "_find_keyring_ctl_bin", return_value=None),
        ):
            res_unavail = self.ctl.sync_password_gui_op(
                username="alice",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
            )
        self.assertFalse(res_unavail["ok"])
        self.assertEqual(res_unavail.get("error_code"), "unavailable")

    def test_polkit_policy_and_desktop_files_valid(self) -> None:
        policy_path = os.path.join(REPO_DIR, "data", "org.debian-enhance.fido2-passkey-manager.policy")
        tree = ET.parse(policy_path)
        root = tree.getroot()
        self.assertEqual(root.tag, "policyconfig")
        action = root.find("action")
        self.assertIsNotNone(action)
        self.assertEqual(action.attrib.get("id"), "org.debian-enhance.fido2-passkey-manager")

        desktop_path = os.path.join(REPO_DIR, "data", "fido2-passkey-manager.desktop")
        with open(desktop_path, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("[Desktop Entry]", txt)
        self.assertIn("Exec=/usr/local/bin/fido2-passkey-manager", txt)

    def test_multi_passkey_screen_unlock_enroll_revoke_and_delete(self) -> None:
        fake_ctap = mock.MagicMock()
        fake_ctap.info.extensions = ["hmac-secret"]
        fake_ctap.info.options = {"rk": True, "clientPin": True, "pinUvAuthToken": True}

        @contextlib.contextmanager
        def _fake_open(**_kw):
            yield mock.MagicMock(), "Mock Reader", "usb"

        hmac1 = b"\xaa" * 32
        hmac2 = b"\xbb" * 32

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "verify_unix_password", return_value=True),
            mock.patch.object(self.ctl, "Ctap2", return_value=fake_ctap),
            mock.patch.object(self.klib, "open_fido2_device", side_effect=_fake_open),
            mock.patch.object(
                self.klib,
                "create_unified_hmac_credential",
                side_effect=[(self.key1_id, self.key1_cose), (self.key2_id, self.key2_cose)],
            ),
            mock.patch.object(
                self.klib,
                "assert_and_extract_hmac_secret",
                side_effect=[(hmac1, 1), (hmac2, 4)],
            ),
            mock.patch.object(self.ctl, "_run_pam_single_secret_auth", return_value=True),
        ):
            r1 = self.ctl.add_passkey_op(
                username="alice",
                allow_root=True,
                allow_screen=True,
                fido2_pin="111111",
                linux_password="alice-keyring-secret",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
            )
            r2 = self.ctl.add_passkey_op(
                username="alice",
                allow_root=True,
                allow_screen=True,
                fido2_pin="222222",
                linux_password="alice-keyring-secret",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
            )

        self.assertTrue(r1["ok"])
        self.assertTrue(r2["ok"])

        # Both passkeys must have has_screen=True and has_root=True simultaneously
        both = self.ctl.list_user_passkeys("alice", u2f_keys_path=self.u2f_path, state_dir=self.state_dir)
        self.assertEqual(len(both), 2)
        self.assertEqual([k["cred_id_hex"] for k in both], [self.key1_id.hex(), self.key2_id.hex()])
        self.assertTrue(all(k["has_screen"] and k["has_root"] for k in both))

        # Revoking screen unlock on key 1 leaves key 2's screen unlock active
        revoked = self.ctl.revoke_screen_unlock(
            "alice", state_dir=self.state_dir, cred_id_hex=self.key1_id.hex()
        )
        self.assertTrue(revoked)
        after_revoke = self.ctl.list_user_passkeys(
            "alice", u2f_keys_path=self.u2f_path, state_dir=self.state_dir
        )
        by_id = {k["cred_id_hex"]: k for k in after_revoke}
        self.assertTrue(by_id[self.key1_id.hex()]["has_root"])
        self.assertFalse(by_id[self.key1_id.hex()]["has_screen"])
        self.assertTrue(by_id[self.key2_id.hex()]["has_root"])
        self.assertTrue(by_id[self.key2_id.hex()]["has_screen"])

        # Re-seed key 1 screen unlock so both have screen unlock, then delete key 1 completely
        self._seed_keyring_state(self.key1_id, self.key1_cose, pw_text="alice-keyring-secret")
        both_again = self.ctl.list_user_passkeys(
            "alice", u2f_keys_path=self.u2f_path, state_dir=self.state_dir
        )
        self.assertTrue(all(k["has_screen"] and k["has_root"] for k in both_again))

        del_res = self.ctl.delete_passkey_op(
            "alice",
            self.key1_id.hex(),
            u2f_keys_path=self.u2f_path,
            state_dir=self.state_dir,
            backup_dir=self.backup_dir,
        )
        self.assertTrue(del_res["ok"])
        self.assertTrue(del_res["removed_root"])
        self.assertTrue(del_res["removed_screen"])

        remaining = self.ctl.list_user_passkeys(
            "alice", u2f_keys_path=self.u2f_path, state_dir=self.state_dir
        )
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0]["cred_id_hex"], self.key2_id.hex())
        self.assertTrue(remaining[0]["has_root"])
        self.assertTrue(remaining[0]["has_screen"])

        st = self.klib.load_enrolled_state("alice", state_dir=self.state_dir)
        self.assertEqual(st["cred_id_hex"], self.key2_id.hex())
        self.assertEqual(len(self.klib.get_state_credentials(st)), 1)

    def test_biometric_and_touch_only_enrollment_with_empty_pin(self) -> None:
        @contextlib.contextmanager
        def _fake_open(**_kw):
            yield mock.MagicMock(), "Mock Bio/Touch Key", "usb"

        # 1. Biometric passkey (uv=True, empty PIN, auth_mode="auto") -> +presence+verification
        bio_ctap = mock.MagicMock()
        bio_ctap.info.versions = ["FIDO_2_1"]
        bio_ctap.info.extensions = ["hmac-secret"]
        bio_ctap.info.options = {"rk": True, "clientPin": True, "uv": True, "pinUvAuthToken": True}
        bio_ctap.info.pin_uv_protocols = []

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "verify_unix_password", return_value=True),
            mock.patch.object(self.ctl, "Ctap2", return_value=bio_ctap),
            mock.patch.object(self.klib, "open_fido2_device", side_effect=_fake_open),
            mock.patch.object(
                self.klib, "create_unified_hmac_credential", return_value=(self.key1_id, self.key1_cose)
            ) as mock_create_bio,
            mock.patch.object(
                self.klib, "assert_and_extract_hmac_secret", return_value=(b"\x12" * 32, 2)
            ) as mock_assert_bio,
        ):
            res_bio = self.ctl.add_passkey_op(
                username="alice",
                allow_root=True,
                allow_screen=True,
                fido2_pin="",
                linux_password="pw-bio",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
                auth_mode="auto",
            )

        self.assertTrue(res_bio["ok"])
        self.assertEqual(res_bio["auth_mode"], "biometric")
        self.assertEqual(mock_create_bio.call_args.kwargs.get("auth_mode"), "biometric")
        self.assertEqual(mock_assert_bio.call_args.kwargs.get("auth_mode"), "biometric")

        # 2. Touch-only passkey (clientPin=False, uv=False, empty PIN, auth_mode="auto") -> +presence
        touch_ctap = mock.MagicMock()
        touch_ctap.info.versions = ["FIDO_2_0"]
        touch_ctap.info.extensions = ["hmac-secret"]
        touch_ctap.info.options = {"rk": True, "clientPin": False, "uv": False}
        touch_ctap.info.pin_uv_protocols = []

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "verify_unix_password", return_value=True),
            mock.patch.object(self.ctl, "Ctap2", return_value=touch_ctap),
            mock.patch.object(self.klib, "open_fido2_device", side_effect=_fake_open),
            mock.patch.object(
                self.klib, "create_unified_hmac_credential", return_value=(self.key2_id, self.key2_cose)
            ) as mock_create_touch,
            mock.patch.object(
                self.klib, "assert_and_extract_hmac_secret", return_value=(b"\x34" * 32, 1)
            ) as mock_assert_touch,
        ):
            res_touch = self.ctl.add_passkey_op(
                username="alice",
                allow_root=True,
                allow_screen=True,
                fido2_pin="",
                linux_password="pw-bio",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
                auth_mode="auto",
            )

        self.assertTrue(res_touch["ok"])
        self.assertEqual(res_touch["auth_mode"], "touch")
        self.assertEqual(mock_create_touch.call_args.kwargs.get("auth_mode"), "touch")
        self.assertEqual(mock_assert_touch.call_args.kwargs.get("auth_mode"), "touch")

        keys = self.ctl.list_user_passkeys("alice", u2f_keys_path=self.u2f_path, state_dir=self.state_dir)
        by_id = {k["cred_id_hex"]: k for k in keys}
        self.assertEqual(by_id[self.key1_id.hex()]["options"], "+presence+verification")
        self.assertEqual(by_id[self.key1_id.hex()]["auth_mode"], "biometric")
        self.assertEqual(by_id[self.key2_id.hex()]["options"], "+presence")
        self.assertEqual(by_id[self.key2_id.hex()]["auth_mode"], "touch")

        # 3. PIN-only passkey with empty PIN in auto mode returns pin_required error cleanly
        pin_only_ctap = mock.MagicMock()
        pin_only_ctap.info.versions = ["FIDO_2_0"]
        pin_only_ctap.info.extensions = ["hmac-secret"]
        pin_only_ctap.info.options = {"rk": True, "clientPin": True, "uv": False}
        pin_only_ctap.info.pin_uv_protocols = []

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "verify_unix_password", return_value=True),
            mock.patch.object(self.ctl, "Ctap2", return_value=pin_only_ctap),
            mock.patch.object(self.klib, "open_fido2_device", side_effect=_fake_open),
        ):
            res_pin_req = self.ctl.add_passkey_op(
                username="alice",
                allow_root=True,
                allow_screen=False,
                fido2_pin="",
                auth_mode="auto",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
            )
        self.assertFalse(res_pin_req["ok"])
        self.assertEqual(res_pin_req["error_code"], "pin_required")

    def test_usb_hid_probe_card_status_and_virtual_bridge_exclusion(self) -> None:
        fido_rdesc = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01, 0xC0])
        mouse_rdesc = bytes([0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xC0])
        sysfs_dir = os.path.join(self.tmp.name, "hidraw")
        os.makedirs(sysfs_dir, exist_ok=True)

        def add_node(name: str, vid: int, pid: int, hid_name: str, rdesc: bytes) -> None:
            dev_dir = os.path.join(sysfs_dir, name, "device")
            os.makedirs(dev_dir, exist_ok=True)
            with open(os.path.join(dev_dir, "uevent"), "w", encoding="utf-8") as uf:
                uf.write(f"HID_ID=0003:{vid:08X}:{pid:08X}\nHID_NAME={hid_name}\n")
            with open(os.path.join(dev_dir, "report_descriptor"), "wb") as rf:
                rf.write(rdesc)

        # Virtual bridge 0x9999:0x9999 + mouse must both be ignored
        add_node("hidraw0", 0x9999, 0x9999, "FIDO2 Virtual USB Device", fido_rdesc)
        add_node("hidraw1", 0x046D, 0xC077, "USB Optical Mouse", mouse_rdesc)

        self.assertEqual(self.ctl.list_physical_fido_hid_devices(hidraw_sysfs=sysfs_dir), [])
        with mock.patch.object(self.ctl, "HAS_PYSCARD", False):
            st_none = self.ctl.probe_card_status(include_ctap_details=False, hidraw_sysfs=sysfs_dir)
        self.assertEqual(st_none["state"], "no_reader")

        # Physical USB FIDO2 key -> card_ready with transport='usb'
        add_node("hidraw2", 0x1050, 0x0407, "Yubico YubiKey FIDO", fido_rdesc)
        devs = self.ctl.list_physical_fido_hid_devices(hidraw_sysfs=sysfs_dir)
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0]["hidraw"], "hidraw2")
        self.assertEqual((devs[0]["vid"], devs[0]["pid"]), (0x1050, 0x0407))

        with mock.patch.object(self.ctl, "HAS_PYSCARD", False):
            st_usb = self.ctl.probe_card_status(include_ctap_details=False, hidraw_sysfs=sysfs_dir)
        self.assertEqual(st_usb["state"], "card_ready")
        self.assertEqual(st_usb["transport"], "usb")
        self.assertEqual(st_usb["reader"], "Yubico YubiKey FIDO")

    def test_set_passkey_pin_op_and_rpc_dispatch(self) -> None:
        lock = threading.Lock()

        # 1. Minimum length < 4 rejected without opening hardware
        with mock.patch.object(self.klib, "open_fido2_device") as mock_open:
            short_res = self.ctl._handle_rpc_request(
                {"cmd": "set_pin", "user": "alice", "new_pin": "123", "current_pin": ""},
                card_lock=lock,
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
            )
            self.assertFalse(short_res["ok"])
            self.assertEqual(short_res["error_code"], "pin_too_short")
            self.assertEqual(short_res["min_length"], 4)
            mock_open.assert_not_called()

        @contextlib.contextmanager
        def _fake_open(**_kw):
            yield mock.MagicMock(), "Mock Key", "usb"

        # 2. Authenticator advertising min_pin_length=6 rejects 5-char PIN
        ctap_min6 = mock.MagicMock()
        ctap_min6.info.versions = ["FIDO_2_1"]
        ctap_min6.info.extensions = ["hmac-secret"]
        ctap_min6.info.options = {"clientPin": False}
        ctap_min6.info.min_pin_length = 6
        ctap_min6.info.pin_uv_protocols = []

        with (
            mock.patch.object(self.klib, "open_fido2_device", side_effect=_fake_open),
            mock.patch.object(self.ctl, "Ctap2", return_value=ctap_min6),
        ):
            min6_res = self.ctl._handle_rpc_request(
                {"cmd": "set_pin", "user": "alice", "new_pin": "12345", "current_pin": ""},
                card_lock=lock,
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
            )
        self.assertFalse(min6_res["ok"])
        self.assertEqual(min6_res["error_code"], "pin_too_short")
        self.assertEqual(min6_res["min_length"], 6)

        # 3. Initial set_pin (current_pin="") and change_pin (current_pin="123456") via RPC
        fake_cp = mock.MagicMock()
        ctap_pin = mock.MagicMock()
        ctap_pin.info.versions = ["FIDO_2_0"]
        ctap_pin.info.extensions = ["hmac-secret"]
        ctap_pin.info.options = {"clientPin": False}
        ctap_pin.info.min_pin_length = 4
        ctap_pin.info.pin_uv_protocols = []

        with (
            mock.patch.object(self.klib, "open_fido2_device", side_effect=_fake_open),
            mock.patch.object(self.ctl, "Ctap2", return_value=ctap_pin),
            mock.patch.object(self.klib, "ClientPin", return_value=fake_cp),
        ):
            ok_set = self.ctl._handle_rpc_request(
                {"cmd": "set_pin", "user": "alice", "new_pin": "123456", "current_pin": ""},
                card_lock=lock,
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
            )
            self.assertTrue(ok_set["ok"])
            fake_cp.set_pin.assert_called_once_with("123456")
            fake_cp.change_pin.assert_not_called()

            ok_change = self.ctl._handle_rpc_request(
                {"cmd": "set_pin", "user": "alice", "new_pin": "654321", "current_pin": "123456"},
                card_lock=lock,
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
            )
            self.assertTrue(ok_change["ok"])
            fake_cp.change_pin.assert_called_once_with("123456", "654321")

    def test_blue_team_rejects_root_and_system_uids_across_all_rpc_ops(self) -> None:
        lock = threading.Lock()
        sys_pw = pwd.struct_passwd(("daemon", "x", 1, 1, "daemon", "/usr/sbin", "/usr/sbin/nologin"))
        with mock.patch.object(pwd, "getpwnam", side_effect=lambda u: sys_pw if u == "daemon" else (_ for _ in ()).throw(KeyError(u))):
            for bad_user in ("root", "nobody", "daemon"):
                for cmd in (
                    "get_state",
                    "add_passkey",
                    "toggle_root",
                    "revoke_screen",
                    "bind_screen",
                    "sync_password",
                    "delete_passkey",
                ):
                    resp = self.ctl._handle_rpc_request(
                        {
                            "cmd": cmd,
                            "user": bad_user,
                            "cred_id_hex": self.key1_id.hex(),
                            "enable": True,
                        },
                        card_lock=lock,
                        u2f_keys_path=self.u2f_path,
                        state_dir=self.state_dir,
                    )
                    self.assertFalse(resp["ok"], msg=f"RPC {cmd} failed to reject {bad_user!r}")

    def test_blue_team_blocks_auth_mode_touch_downgrade_in_sync_and_bind(self) -> None:
        self._seed_u2f_file()
        self._seed_keyring_state(self.key1_id, self.key1_cose, pw_text="old-pw")

        with (
            mock.patch.object(pwd, "getpwnam", return_value=self.fake_pw),
            mock.patch.object(self.ctl, "verify_unix_password", return_value=True),
        ):
            # 1. Attempting to downgrade a PIN-enrolled screen-unlock key via auth_mode="touch" is blocked
            res_sync_downgrade = self.ctl.sync_password_op(
                username="alice",
                linux_password="new-pw",
                fido2_pin="",
                state_dir=self.state_dir,
                auth_mode="touch",
            )
            self.assertFalse(res_sync_downgrade["ok"])

            # 2. Attempting to bind a +presence+pin u2f_keys entry with empty PIN or auth_mode="touch" is blocked
            res_bind_no_pin = self.ctl.bind_screen_unlock_op(
                username="alice",
                cred_id_hex=self.key2_id.hex(),
                linux_password="new-pw",
                fido2_pin="",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
            )
            self.assertFalse(res_bind_no_pin["ok"])
            self.assertEqual(res_bind_no_pin["error_code"], "pin_required")

            res_bind_downgrade = self.ctl.bind_screen_unlock_op(
                username="alice",
                cred_id_hex=self.key2_id.hex(),
                linux_password="new-pw",
                fido2_pin="123456",
                u2f_keys_path=self.u2f_path,
                state_dir=self.state_dir,
                backup_dir=self.backup_dir,
                auth_mode="touch",
            )
            self.assertFalse(res_bind_downgrade["ok"])


if __name__ == "__main__":
    unittest.main()
