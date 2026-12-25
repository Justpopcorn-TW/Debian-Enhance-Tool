#!/usr/bin/python3
"""Unit and PAM stack integration tests for fido2-pam-keyring."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import os
import pwd
import stat
import subprocess
import sys
import tempfile
import time
import unittest

PROJECT_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), ".."))
LIBEXEC_DIR = os.path.join(PROJECT_DIR, "libexec")
if LIBEXEC_DIR not in sys.path:
    sys.path.insert(0, LIBEXEC_DIR)

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519  # noqa: E402

from fido2.cose import ES256, EdDSA  # noqa: E402
from fido2.ctap2.base import AuthenticatorData  # noqa: E402

import fido2_keyring_lib as klib  # noqa: E402


PAM_SUCCESS = 0
PAM_AUTH_ERR = 7
PAM_IGNORE = 25
PAM_BUF_ERR = 5
PAM_CONV_ERR = 19

PAM_PROMPT_ECHO_OFF = 1
PAM_PROMPT_ECHO_ON = 2
PAM_ERROR_MSG = 3
PAM_TEXT_INFO = 4
PAM_ESTABLISH_CRED = 0x0002


class _PamMessage(ctypes.Structure):
    _fields_ = [("msg_style", ctypes.c_int), ("msg", ctypes.c_char_p)]


class _PamResponse(ctypes.Structure):
    _fields_ = [("resp", ctypes.c_void_p), ("resp_retcode", ctypes.c_int)]


_CONV_CB = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(ctypes.POINTER(_PamMessage)),
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.c_void_p,
)


class _PamConv(ctypes.Structure):
    _fields_ = [("conv", _CONV_CB), ("appdata_ptr", ctypes.c_void_p)]


class TestCryptoAndWrapping(unittest.TestCase):
    def test_wrap_unwrap_roundtrip_unicode_and_whitespace(self) -> None:
        hmac_out = os.urandom(32)
        cred_id = os.urandom(64)
        secret = "  鑰匙圈密碼!@#$%^&*()_+-=[]{}|;':\",./<>?  trailing  ".encode("utf-8")

        hkdf_salt, nonce, ct = klib.wrap_passphrase(
            passphrase=secret,
            hmac_output=hmac_out,
            uid=1000,
            username="ilikepopcorn",
            rp_id="pam://ilikepopcorn-aspiream1652p",
            cred_id=cred_id,
        )
        recovered = klib.unwrap_passphrase(
            ciphertext=ct,
            hmac_output=hmac_out,
            hkdf_salt=hkdf_salt,
            nonce=nonce,
            uid=1000,
            username="ilikepopcorn",
            rp_id="pam://ilikepopcorn-aspiream1652p",
            cred_id=cred_id,
        )
        self.assertEqual(recovered, secret)

    def test_aad_and_ciphertext_tamper_rejection(self) -> None:
        hmac_out = os.urandom(32)
        cred_id = os.urandom(64)
        secret = b"my-gnome-keyring-secret"
        hkdf_salt, nonce, ct = klib.wrap_passphrase(
            passphrase=secret,
            hmac_output=hmac_out,
            uid=1000,
            username="ilikepopcorn",
            rp_id="pam://host1",
            cred_id=cred_id,
        )

        # UID mismatch
        with self.assertRaises(klib.VerificationError):
            klib.unwrap_passphrase(ct, hmac_out, hkdf_salt, nonce, 1001, "ilikepopcorn", "pam://host1", cred_id)

        # Username mismatch
        with self.assertRaises(klib.VerificationError):
            klib.unwrap_passphrase(ct, hmac_out, hkdf_salt, nonce, 1000, "otheruser", "pam://host1", cred_id)

        # RP ID mismatch
        with self.assertRaises(klib.VerificationError):
            klib.unwrap_passphrase(ct, hmac_out, hkdf_salt, nonce, 1000, "ilikepopcorn", "pam://host2", cred_id)

        # Credential ID mismatch
        with self.assertRaises(klib.VerificationError):
            klib.unwrap_passphrase(ct, hmac_out, hkdf_salt, nonce, 1000, "ilikepopcorn", "pam://host1", os.urandom(64))

        # Wrong hardware hmac-secret output
        with self.assertRaises(klib.VerificationError):
            klib.unwrap_passphrase(ct, os.urandom(32), hkdf_salt, nonce, 1000, "ilikepopcorn", "pam://host1", cred_id)

        # Ciphertext bit flip
        bad_ct = bytearray(ct)
        bad_ct[0] ^= 0x01
        with self.assertRaises(klib.VerificationError):
            klib.unwrap_passphrase(bytes(bad_ct), hmac_out, hkdf_salt, nonce, 1000, "ilikepopcorn", "pam://host1", cred_id)


class TestCoseVerificationAndCounters(unittest.TestCase):
    def setUp(self) -> None:
        self.priv_ec = ec.generate_private_key(ec.SECP256R1())
        self.cose_es256 = ES256.from_cryptography_key(self.priv_ec.public_key())
        self.rp_id = "pam://ilikepopcorn-aspiream1652p"
        self.rp_hash = hashlib.sha256(self.rp_id.encode("utf-8")).digest()
        self.cdh = os.urandom(32)

    def _sign_ec(self, auth_data: AuthenticatorData, cdh: bytes | None = None) -> bytes:
        msg = bytes(auth_data) + (cdh if cdh is not None else self.cdh)
        return self.priv_ec.sign(msg, ec.ECDSA(hashes.SHA256()))

    def test_valid_es256_and_eddsa_assertions_and_json_roundtrip(self) -> None:
        ad = AuthenticatorData.create(
            self.rp_hash,
            AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.UV,
            42,
        )
        sig = self._sign_ec(ad)
        json_key = klib.cose_key_to_json(self.cose_es256)
        reloaded_key = klib.cose_key_from_json(json_key)

        new_cnt = klib.verify_assertion_crypto(
            rp_id=self.rp_id,
            client_data_hash=self.cdh,
            auth_data=ad,
            signature=sig,
            cose_key=reloaded_key,
            prev_sign_count=41,
        )
        self.assertEqual(new_cnt, 42)

        # EdDSA check
        ed_priv = ed25519.Ed25519PrivateKey.generate()
        cose_ed = EdDSA.from_cryptography_key(ed_priv.public_key())
        ed_sig = ed_priv.sign(bytes(ad) + self.cdh)
        cnt2 = klib.verify_assertion_crypto(
            rp_id=self.rp_id,
            client_data_hash=self.cdh,
            auth_data=ad,
            signature=ed_sig,
            cose_key=klib.cose_key_from_json(klib.cose_key_to_json(cose_ed)),
            prev_sign_count=0,
        )
        self.assertEqual(cnt2, 42)

    def test_rejects_missing_up_or_uv_or_bad_rp_or_bad_sig_or_rollback(self) -> None:
        # Missing UV
        ad_no_uv = AuthenticatorData.create(self.rp_hash, AuthenticatorData.FLAG.UP, 10)
        with self.assertRaises(klib.VerificationError):
            klib.verify_assertion_crypto(
                self.rp_id, self.cdh, ad_no_uv, self._sign_ec(ad_no_uv), self.cose_es256, 0
            )

        # Missing UP
        ad_no_up = AuthenticatorData.create(self.rp_hash, AuthenticatorData.FLAG.UV, 10)
        with self.assertRaises(klib.VerificationError):
            klib.verify_assertion_crypto(
                self.rp_id, self.cdh, ad_no_up, self._sign_ec(ad_no_up), self.cose_es256, 0
            )

        # Wrong RP ID
        ad_ok = AuthenticatorData.create(
            self.rp_hash, AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.UV, 10
        )
        sig_ok = self._sign_ec(ad_ok)
        with self.assertRaises(klib.VerificationError):
            klib.verify_assertion_crypto(
                "pam://wrong-host", self.cdh, ad_ok, sig_ok, self.cose_es256, 0
            )

        # Signature corruption
        bad_sig = bytearray(sig_ok)
        bad_sig[-1] ^= 0xFF
        with self.assertRaises(klib.VerificationError):
            klib.verify_assertion_crypto(
                self.rp_id, self.cdh, ad_ok, bytes(bad_sig), self.cose_es256, 0
            )

        # Counter rollback (10 <= 10 and 10 <= 15)
        with self.assertRaises(klib.VerificationError):
            klib.verify_assertion_crypto(
                self.rp_id, self.cdh, ad_ok, sig_ok, self.cose_es256, prev_sign_count=10
            )
        with self.assertRaises(klib.VerificationError):
            klib.verify_assertion_crypto(
                self.rp_id, self.cdh, ad_ok, sig_ok, self.cose_es256, prev_sign_count=15
            )

        # Stateless authenticator with counter == 0 and prev == 0 is allowed
        ad_zero = AuthenticatorData.create(
            self.rp_hash, AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.UV, 0
        )
        self.assertEqual(
            klib.verify_assertion_crypto(
                self.rp_id, self.cdh, ad_zero, self._sign_ec(ad_zero), self.cose_es256, prev_sign_count=0
            ),
            0,
        )


class TestU2fKeysFormatAndPcscQuirk(unittest.TestCase):
    def test_pamu2fcfg_1_4_0_exact_roundtrip_and_atomic_update(self) -> None:
        priv = ec.generate_private_key(ec.SECP256R1())
        cose_key = ES256.from_cryptography_key(priv.public_key())
        cred_id = os.urandom(64)

        line = klib.format_u2f_keys_line("ilikepopcorn", cred_id, cose_key, options="+presence+pin")
        parsed = klib.parse_u2f_keys_line(line)
        self.assertEqual(len(parsed), 1)
        entry = parsed[0]
        self.assertEqual(entry.username, "ilikepopcorn")
        self.assertEqual(entry.cred_id, cred_id)
        self.assertEqual(entry.cose_type, "es256")
        self.assertEqual(entry.options, "+presence+pin")
        self.assertEqual(bytes(entry.cose_key[-2]), bytes(cose_key[-2]))
        self.assertEqual(bytes(entry.cose_key[-3]), bytes(cose_key[-3]))

        # Re-serialize and confirm byte-for-byte identical line
        self.assertEqual(
            klib.format_u2f_keys_line(entry.username, entry.cred_id, entry.cose_key, entry.options),
            line,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            u2f_file = os.path.join(tmpdir, "u2f_keys")
            bkp_dir = os.path.join(tmpdir, "backups")
            with open(u2f_file, "w", encoding="utf-8") as f:
                f.write("# comment\notheruser:AAAA,BBBB,es256,+presence\n" + line + "\n")

            priv2 = ec.generate_private_key(ec.SECP256R1())
            cose2 = ES256.from_cryptography_key(priv2.public_key())
            cred2 = os.urandom(64)
            bkp = klib.update_u2f_keys_file(
                "ilikepopcorn", cred2, cose2, "+presence+pin", path=u2f_file, backup_dir=bkp_dir
            )
            self.assertIsNotNone(bkp)
            assert bkp is not None
            self.assertTrue(os.path.isfile(bkp))
            self.assertEqual(stat.S_IMODE(os.stat(u2f_file).st_mode), 0o600)

            reloaded = klib.load_user_u2f_keys("ilikepopcorn", path=u2f_file)
            self.assertEqual(len(reloaded), 1)
            self.assertEqual(reloaded[0].cred_id, cred2)
            with open(u2f_file, "r", encoding="utf-8") as f:
                content = f.read()
            self.assertIn("# comment\n", content)
            self.assertIn("otheruser:AAAA,BBBB,es256,+presence\n", content)

    def test_patched_pcsc_device_sw_6a86_fallback_to_p1_00(self) -> None:
        apdus_sent: list[bytes] = []

        class FakeCardConn:
            def connect(self) -> None:
                pass

            def disconnect(self) -> None:
                pass

            def transmit(self, data: list[int], protocol=None):
                raw = bytes(data)
                apdus_sent.append(raw)
                # SELECT FIDO AID
                if raw[:4] == b"\x00\xa4\x04\x00":
                    return list(b"FIDO_2_0"), 0x90, 0x00
                # Reject P1=0x80 with SW=6A86
                if raw[:3] == b"\x80\x10\x80":
                    return [], 0x6A, 0x86
                # Succeed on P1=0x00
                if raw[:3] == b"\x80\x10\x00":
                    return [0x00], 0x90, 0x00
                return [], 0x6F, 0x00

        dev = klib.PatchedCtapPcscDevice(FakeCardConn(), "Mock Alcor Reader")
        self.assertEqual(dev._cbor_p1, 0x00)
        # Subsequent CBOR calls go straight to P1=0x00 without wasting an APDU
        apdus_sent.clear()
        resp = dev._call_cbor(b"\x04")
        self.assertEqual(resp, b"\x00")
        self.assertEqual(len(apdus_sent), 1)
        self.assertEqual(apdus_sent[0][:3], b"\x80\x10\x00")

    def test_patched_pcsc_device_empty_sw_update_9100_and_6cxx_le_retry(self) -> None:
        polls = 0

        class FakeSlowKeygenCardConn:
            def connect(self) -> None:
                pass

            def disconnect(self) -> None:
                pass

            def transmit(self, data: list[int], protocol=None):
                nonlocal polls
                raw = bytes(data)
                if raw[:4] == b"\x00\xa4\x04\x00":
                    return list(b"FIDO_2_0"), 0x90, 0x00
                if raw[:3] == b"\x80\x10\x80":
                    return [], 0x6A, 0x86
                if raw[:4] == b"\x80\x10\x00\x00" and raw[5:6] == b"\x04":
                    return [0x00], 0x90, 0x00
                if raw[:4] == b"\x80\x10\x00\x00":
                    # Simulate JavaCard makeCredential returning empty SW=9100 keepalive
                    return [], 0x91, 0x00
                if raw[:4] == b"\x80\x11\x00\x00":
                    polls += 1
                    if polls == 1:
                        return [], 0x91, 0x00
                    if raw[-1] == 0x00:
                        # Simulate SW=6C03 requiring exact Le=0x03
                        return [], 0x6C, 0x03
                    return [0x00, 0xA1, 0x01], 0x90, 0x00
                return [], 0x6F, 0x00

        dev = klib.PatchedCtapPcscDevice(FakeSlowKeygenCardConn(), "Mock Feitian Reader")
        resp = dev._call_cbor(b"\x01\xa0")
        self.assertEqual(resp, b"\x00\xa1\x01")
        self.assertEqual(polls, 3)


class TestNativeCPamModule(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        subprocess.run(["make", "-C", PROJECT_DIR, "all"], check=True)
        cls.pam_mod_so = os.path.join(PROJECT_DIR, "pam_fido2_keyring.so")
        assert os.path.isfile(cls.pam_mod_so)

        cls._tmp_build = tempfile.TemporaryDirectory(prefix="fido2-pam-test-so-")
        cls.probe_so = os.path.join(cls._tmp_build.name, "pam_test_probe.so")
        probe_c = os.path.join(cls._tmp_build.name, "pam_test_probe.c")
        with open(probe_c, "w", encoding="utf-8") as f:
            f.write(
                r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#define PAM_SM_AUTH
#include <security/pam_appl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)flags;
    if (argc >= 2 && strcmp(argv[0], "fallback_pw") == 0) {
        char *pw = NULL;
        if (pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &pw, "Password: ") != PAM_SUCCESS || !pw) {
            return PAM_AUTH_ERR;
        }
        int ok = (strcmp(pw, argv[1]) == 0);
        if (ok) {
            pam_set_item(pamh, PAM_AUTHTOK, pw);
        }
        return ok ? PAM_SUCCESS : PAM_AUTH_ERR;
    }
    if (argc >= 2 && strcmp(argv[0], "capture_authtok") == 0) {
        const void *tok = NULL;
        if (pam_get_item(pamh, PAM_AUTHTOK, &tok) == PAM_SUCCESS && tok != NULL) {
            FILE *fp = fopen(argv[1], "wb");
            if (fp) {
                fputs((const char *)tok, fp);
                fclose(fp);
            }
        }
        return PAM_SUCCESS;
    }
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
"""
            )
        subprocess.run(
            [
                "gcc",
                "-O2",
                "-fPIC",
                "-shared",
                "-Wall",
                "-Wextra",
                "-o",
                cls.probe_so,
                probe_c,
                "-lpam",
            ],
            check=True,
        )
        cls.current_user = pwd.getpwuid(os.getuid()).pw_name

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp_build.cleanup()

    def _run_pam_stack(
        self,
        confdir: str,
        service: str,
        username: str,
        answers: list[str],
        lang: str = "zh_TW.UTF-8",
    ) -> tuple[int, int, list[str], list[str]]:
        libc = ctypes.CDLL("libc.so.6")
        libpam = ctypes.CDLL("libpam.so.0")

        libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
        libc.calloc.restype = ctypes.c_void_p
        libc.strdup.argtypes = [ctypes.c_char_p]
        libc.strdup.restype = ctypes.c_void_p

        libpam.pam_start_confdir.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(_PamConv),
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        libpam.pam_start_confdir.restype = ctypes.c_int
        libpam.pam_putenv.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        libpam.pam_putenv.restype = ctypes.c_int
        libpam.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
        libpam.pam_authenticate.restype = ctypes.c_int
        libpam.pam_setcred.argtypes = [ctypes.c_void_p, ctypes.c_int]
        libpam.pam_setcred.restype = ctypes.c_int
        libpam.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
        libpam.pam_end.restype = ctypes.c_int

        prompts_seen: list[str] = []
        errors_seen: list[str] = []
        ans_iter = iter(answers)

        def conv_fn(num_msg, msg_ptr, resp_out, _appdata):
            arr = libc.calloc(num_msg, ctypes.sizeof(_PamResponse))
            if not arr:
                return PAM_BUF_ERR
            resp_arr = ctypes.cast(arr, ctypes.POINTER(_PamResponse))
            for i in range(num_msg):
                style = msg_ptr[i].contents.msg_style
                raw_msg = msg_ptr[i].contents.msg or b""
                text = raw_msg.decode("utf-8", errors="replace")
                if style in (PAM_PROMPT_ECHO_OFF, PAM_PROMPT_ECHO_ON):
                    prompts_seen.append(text)
                    try:
                        reply = next(ans_iter)
                    except StopIteration:
                        return PAM_CONV_ERR
                    resp_arr[i].resp = libc.strdup(reply.encode("utf-8"))
                elif style in (PAM_ERROR_MSG, PAM_TEXT_INFO):
                    errors_seen.append(text)
                    resp_arr[i].resp = None
                else:
                    resp_arr[i].resp = None
                resp_arr[i].resp_retcode = 0
            resp_out[0] = arr
            return PAM_SUCCESS

        cb = _CONV_CB(conv_fn)
        conv = _PamConv(cb, None)
        pamh = ctypes.c_void_p()

        rc = libpam.pam_start_confdir(
            service.encode("utf-8"),
            username.encode("utf-8"),
            ctypes.byref(conv),
            confdir.encode("utf-8"),
            ctypes.byref(pamh),
        )
        self.assertEqual(rc, PAM_SUCCESS)
        libpam.pam_putenv(pamh, f"LANG={lang}".encode("utf-8"))

        auth_rc = libpam.pam_authenticate(pamh, 0)
        cred_rc = PAM_IGNORE
        if auth_rc == PAM_SUCCESS:
            cred_rc = libpam.pam_setcred(pamh, PAM_ESTABLISH_CRED)
        libpam.pam_end(pamh, auth_rc)
        return auth_rc, cred_rc, prompts_seen, errors_seen

    def _run_pam_stack_dynamic(
        self,
        confdir: str,
        service: str,
        username: str,
        prompt_handler,
        lang: str = "zh_TW.UTF-8",
    ) -> tuple[int, int, list[str], list[tuple[int, str]]]:
        libc = ctypes.CDLL("libc.so.6")
        libpam = ctypes.CDLL("libpam.so.0")

        libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
        libc.calloc.restype = ctypes.c_void_p
        libc.strdup.argtypes = [ctypes.c_char_p]
        libc.strdup.restype = ctypes.c_void_p

        libpam.pam_start_confdir.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(_PamConv),
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        libpam.pam_start_confdir.restype = ctypes.c_int
        libpam.pam_putenv.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        libpam.pam_putenv.restype = ctypes.c_int
        libpam.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
        libpam.pam_authenticate.restype = ctypes.c_int
        libpam.pam_setcred.argtypes = [ctypes.c_void_p, ctypes.c_int]
        libpam.pam_setcred.restype = ctypes.c_int
        libpam.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
        libpam.pam_end.restype = ctypes.c_int

        prompts_seen: list[str] = []
        messages_seen: list[tuple[int, str]] = []

        def conv_fn(num_msg, msg_ptr, resp_out, _appdata):
            arr = libc.calloc(num_msg, ctypes.sizeof(_PamResponse))
            if not arr:
                return PAM_BUF_ERR
            resp_arr = ctypes.cast(arr, ctypes.POINTER(_PamResponse))
            for i in range(num_msg):
                style = msg_ptr[i].contents.msg_style
                raw_msg = msg_ptr[i].contents.msg or b""
                text = raw_msg.decode("utf-8", errors="replace")
                if style in (PAM_PROMPT_ECHO_OFF, PAM_PROMPT_ECHO_ON):
                    prompts_seen.append(text)
                    reply = prompt_handler(text, len(prompts_seen) - 1)
                    if reply is None:
                        return PAM_CONV_ERR
                    resp_arr[i].resp = libc.strdup(reply.encode("utf-8"))
                elif style in (PAM_ERROR_MSG, PAM_TEXT_INFO):
                    messages_seen.append((style, text))
                    resp_arr[i].resp = None
                else:
                    resp_arr[i].resp = None
                resp_arr[i].resp_retcode = 0
            resp_out[0] = arr
            return PAM_SUCCESS

        cb = _CONV_CB(conv_fn)
        conv = _PamConv(cb, None)
        pamh = ctypes.c_void_p()

        rc = libpam.pam_start_confdir(
            service.encode("utf-8"),
            username.encode("utf-8"),
            ctypes.byref(conv),
            confdir.encode("utf-8"),
            ctypes.byref(pamh),
        )
        self.assertEqual(rc, PAM_SUCCESS)
        libpam.pam_putenv(pamh, f"LANG={lang}".encode("utf-8"))

        auth_rc = libpam.pam_authenticate(pamh, 0)
        cred_rc = PAM_IGNORE
        if auth_rc == PAM_SUCCESS:
            cred_rc = libpam.pam_setcred(pamh, PAM_ESTABLISH_CRED)
        libpam.pam_end(pamh, auth_rc)
        return auth_rc, cred_rc, prompts_seen, messages_seen

    def _setup_mock_env(
        self,
        tmpdir: str,
        helper_body: str,
        enroll_user: bool = True,
        mock_pcsc_file: str | None = None,
    ) -> tuple[str, str]:
        state_dir = os.path.join(tmpdir, "state")
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        if enroll_user:
            with open(os.path.join(state_dir, f"{self.current_user}.json"), "w", encoding="utf-8") as f:
                f.write('{"version": 1}\n')

        helper_path = os.path.join(tmpdir, "mock-helper.py")
        with open(helper_path, "w", encoding="utf-8") as f:
            f.write("#!/usr/bin/python3\n" + helper_body)
        os.chmod(helper_path, 0o755)

        capture_file = os.path.join(tmpdir, "captured_authtok.txt")

        with open(os.path.join(tmpdir, "mock-common-auth"), "w", encoding="utf-8") as f:
            f.write(
                f"#%PAM-1.0\nauth required {self.probe_so} fallback_pw CorrectLinuxPassword123!\n"
            )

        pcsc_opt = f"mock_pcsc_file={mock_pcsc_file}" if mock_pcsc_file else "skip_pcsc"
        mock_common = os.path.join(tmpdir, "mock-common-auth")
        with open(os.path.join(tmpdir, "gdm-sim"), "w", encoding="utf-8") as f:
            f.write(
                f"#%PAM-1.0\n"
                f"auth [success=1 auth_err=die default=ignore] {self.pam_mod_so} "
                f"{pcsc_opt} helper={helper_path} state_dir={state_dir}\n"
                f"auth substack {mock_common}\n"
                f"auth optional {self.probe_so} capture_authtok {capture_file}\n"
                f"account required pam_permit.so\n"
            )
        with open(os.path.join(tmpdir, "tty-login-sim"), "w", encoding="utf-8") as f:
            f.write(
                f"#%PAM-1.0\n"
                f"auth [success=1 auth_err=die default=ignore] {self.pam_mod_so} "
                f"{pcsc_opt} helper={helper_path} state_dir={state_dir}\n"
                f"auth substack {mock_common}\n"
                f"auth optional {self.probe_so} capture_authtok {capture_file}\n"
                f"account required pam_permit.so\n"
            )
        return capture_file, state_dir

    def test_fido2_success_injects_exact_authtok_and_skips_password(self) -> None:
        expected_secret = "  MyKeyringSecret-鑰匙圈-2026!  "
        with tempfile.TemporaryDirectory() as tmpdir:
            capture_file, _ = self._setup_mock_env(
                tmpdir,
                f"""
import sys
pin = sys.stdin.read()
if pin == "246810":
    sys.stdout.buffer.write({expected_secret!r}.encode("utf-8"))
    sys.exit(0)
sys.exit(10)
""",
            )
            auth_rc, cred_rc, prompts, errors = self._run_pam_stack(
                tmpdir, "gdm-sim", self.current_user, ["246810"], lang="zh_TW.UTF-8"
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(cred_rc, PAM_SUCCESS)
            self.assertEqual(prompts, ["通行密鑰 PIN 碼："])
            self.assertEqual(errors, [])
            with open(capture_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), expected_secret)

    def test_empty_pin_falls_through_to_linux_password_and_unlocks_keyring(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            marker = os.path.join(tmpdir, "helper_called")
            capture_file, _ = self._setup_mock_env(
                tmpdir,
                f"""
open({marker!r}, "w").close()
raise SystemExit(0)
""",
            )
            auth_rc, cred_rc, prompts, _ = self._run_pam_stack(
                tmpdir,
                "gdm-sim",
                self.current_user,
                ["", "CorrectLinuxPassword123!"],
                lang="en_US.UTF-8",
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(cred_rc, PAM_SUCCESS)
            self.assertFalse(os.path.exists(marker), "Helper must NOT run when PIN is empty")
            self.assertEqual(
                prompts,
                ["Passkey PIN: ", "Password: "],
            )
            with open(capture_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "CorrectLinuxPassword123!")

            # Also verify TTY service keeps explicit keyboard hint
            auth_rc_tty, _, tty_prompts, _ = self._run_pam_stack(
                tmpdir,
                "tty-login-sim",
                self.current_user,
                ["", "CorrectLinuxPassword123!"],
                lang="en_US.UTF-8",
            )
            self.assertEqual(auth_rc_tty, PAM_SUCCESS)
            self.assertEqual(
                tty_prompts,
                ["Passkey PIN (press Enter for Linux password): ", "Password: "],
            )

    def test_wrong_pin_exit_10_returns_pam_auth_err_with_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            capture_file, _ = self._setup_mock_env(
                tmpdir,
                """
import sys
sys.stdout.write("FIDO2 卡 PIN 碼錯誤（剩餘重試次數：4）。")
sys.exit(10)
""",
            )
            auth_rc, _cred_rc, prompts, errors = self._run_pam_stack(
                tmpdir, "gdm-sim", self.current_user, ["999999"], lang="zh_CN.UTF-8"
            )
            self.assertEqual(auth_rc, PAM_AUTH_ERR)
            self.assertEqual(prompts, ["通行密钥 PIN 码："])
            self.assertEqual(errors, ["FIDO2 卡 PIN 碼錯誤（剩餘重試次數：4）。"])
            self.assertFalse(os.path.exists(capture_file))

    def test_pin_blocked_exit_11_warns_and_falls_back_to_password(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            capture_file, _ = self._setup_mock_env(
                tmpdir,
                """
import sys
sys.stdout.write("FIDO2 card PIN blocked; falling back to password.")
sys.exit(11)
""",
            )
            auth_rc, cred_rc, prompts, errors = self._run_pam_stack(
                tmpdir,
                "gdm-sim",
                self.current_user,
                ["123456", "CorrectLinuxPassword123!"],
                lang="en_US.UTF-8",
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(cred_rc, PAM_SUCCESS)
            self.assertEqual(len(prompts), 2)
            self.assertEqual(errors, ["FIDO2 card PIN blocked; falling back to password."])
            with open(capture_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "CorrectLinuxPassword123!")

    def test_unenrolled_and_root_and_fast_pcsc_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            capture_file, state_dir = self._setup_mock_env(
                tmpdir, "import sys; sys.exit(0)", enroll_user=False
            )
            # Unenrolled user immediately skips FIDO2 prompt -> goes straight to Password:
            t0 = time.monotonic()
            auth_rc, cred_rc, prompts, _ = self._run_pam_stack(
                tmpdir, "gdm-sim", self.current_user, ["CorrectLinuxPassword123!"]
            )
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(cred_rc, PAM_SUCCESS)
            self.assertEqual(prompts, ["Password: "])
            self.assertLess(elapsed_ms, 100.0)
            self.assertTrue(os.path.exists(capture_file))

            # Root user is always ignored even if root.json existed
            with open(os.path.join(state_dir, "root.json"), "w", encoding="utf-8") as f:
                f.write('{"version": 1}\n')
            auth_rc_root, _, prompts_root, _ = self._run_pam_stack(
                tmpdir, "gdm-sim", "root", ["CorrectLinuxPassword123!"]
            )
            self.assertEqual(auth_rc_root, PAM_SUCCESS)
            self.assertEqual(prompts_root, ["Password: "])

    def test_waiting_card_state_transitions_and_fallback(self) -> None:
        expected_secret = "KeyringUnlockedAfterInsert!"
        with tempfile.TemporaryDirectory() as tmpdir:
            pcsc_file = os.path.join(tmpdir, "pcsc_state.txt")
            capture_file, _ = self._setup_mock_env(
                tmpdir,
                f"""
import sys
pin = sys.stdin.read()
if pin == "135790":
    sys.stdout.buffer.write({expected_secret!r}.encode("utf-8"))
    sys.exit(0)
sys.exit(10)
""",
                mock_pcsc_file=pcsc_file,
            )

            # 1. No reader present -> straight to Linux password
            with open(pcsc_file, "w", encoding="utf-8") as f:
                f.write("no_reader\n")
            auth_rc, _, prompts, _ = self._run_pam_stack(
                tmpdir, "gdm-sim", self.current_user, ["CorrectLinuxPassword123!"], lang="zh_TW.UTF-8"
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(prompts, ["Password: "])

            # 2. Reader present, no card -> prompts wait state; user clicks "Use Linux password"
            with open(pcsc_file, "w", encoding="utf-8") as f:
                f.write("waiting_card\n")
            auth_rc, _, prompts, _ = self._run_pam_stack(
                tmpdir,
                "gdm-sim",
                self.current_user,
                ["__FIDO2_USE_PASSWORD__", "CorrectLinuxPassword123!"],
                lang="zh_TW.UTF-8",
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(prompts, ["請插入實體通行密鑰...", "Password: "])

            # 3. Reader present, no card -> card gets inserted mid-wait -> transitions to PIN -> unlocks keyring
            with open(pcsc_file, "w", encoding="utf-8") as f:
                f.write("waiting_card\n")

            def run_with_card_insert():
                libc = ctypes.CDLL("libc.so.6")
                libpam = ctypes.CDLL("libpam.so.0")
                libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
                libc.calloc.restype = ctypes.c_void_p
                libc.strdup.argtypes = [ctypes.c_char_p]
                libc.strdup.restype = ctypes.c_void_p
                libpam.pam_start_confdir.argtypes = [
                    ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(_PamConv),
                    ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p),
                ]
                libpam.pam_start_confdir.restype = ctypes.c_int
                libpam.pam_putenv.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
                libpam.pam_putenv.restype = ctypes.c_int
                libpam.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
                libpam.pam_authenticate.restype = ctypes.c_int
                libpam.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
                libpam.pam_end.restype = ctypes.c_int

                seen: list[str] = []

                def conv_fn(num_msg, msg_ptr, resp_out, _appdata):
                    arr = libc.calloc(num_msg, ctypes.sizeof(_PamResponse))
                    resp_arr = ctypes.cast(arr, ctypes.POINTER(_PamResponse))
                    for i in range(num_msg):
                        style = msg_ptr[i].contents.msg_style
                        text = (msg_ptr[i].contents.msg or b"").decode("utf-8", errors="replace")
                        if style in (PAM_PROMPT_ECHO_OFF, PAM_PROMPT_ECHO_ON):
                            seen.append(text)
                            if "Insert physical passkey" in text:
                                with open(pcsc_file, "w", encoding="utf-8") as pf:
                                    pf.write("card_ready\n")
                                resp_arr[i].resp = libc.strdup(b"__FIDO2_CARD_INSERTED__")
                            else:
                                resp_arr[i].resp = libc.strdup(b"135790")
                        else:
                            resp_arr[i].resp = None
                        resp_arr[i].resp_retcode = 0
                    resp_out[0] = arr
                    return PAM_SUCCESS

                cb = _CONV_CB(conv_fn)
                conv = _PamConv(cb, None)
                pamh = ctypes.c_void_p()
                self.assertEqual(
                    libpam.pam_start_confdir(
                        b"gdm-sim", self.current_user.encode("utf-8"),
                        ctypes.byref(conv), tmpdir.encode("utf-8"), ctypes.byref(pamh),
                    ),
                    PAM_SUCCESS,
                )
                libpam.pam_putenv(pamh, b"LANG=en_US.UTF-8")
                rc = libpam.pam_authenticate(pamh, 0)
                libpam.pam_end(pamh, rc)
                return rc, seen

            rc, seen_prompts = run_with_card_insert()
            self.assertEqual(rc, PAM_SUCCESS)
            self.assertEqual(seen_prompts, ["Insert physical passkey...", "Passkey PIN: "])
            with open(capture_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), expected_secret)

            # 4. TTY manual Enter without card -> falls back to Linux password
            with open(pcsc_file, "w", encoding="utf-8") as f:
                f.write("waiting_card\n")
            auth_rc_tty, _, tty_prompts, _ = self._run_pam_stack(
                tmpdir,
                "tty-login-sim",
                self.current_user,
                ["", "CorrectLinuxPassword123!"],
                lang="en_US.UTF-8",
            )
            self.assertEqual(auth_rc_tty, PAM_SUCCESS)
            self.assertEqual(
                tty_prompts,
                [
                    "Insert physical passkey and press Enter (or press Enter for Linux password): ",
                    "Password: ",
                ],
            )

    def test_pin_prompt_card_removal_reinsert_and_reader_unplug(self) -> None:
        expected_secret = "UnlockedAfterRemoveAndReinsert!"
        with tempfile.TemporaryDirectory() as tmpdir:
            pcsc_file = os.path.join(tmpdir, "pcsc_state.txt")
            capture_file, _ = self._setup_mock_env(
                tmpdir,
                f"""
import sys
pin = sys.stdin.read()
if pin == "246810":
    sys.stdout.buffer.write({expected_secret!r}.encode("utf-8"))
    sys.exit(0)
sys.exit(10)
""",
                mock_pcsc_file=pcsc_file,
            )

            # 1. PIN prompt -> __FIDO2_CARD_REMOVED__ while reader present (waiting_card)
            #    -> info message shown -> returns to wait prompt -> reinsert -> PIN succeeds
            with open(pcsc_file, "w", encoding="utf-8") as f:
                f.write("card_ready\n")

            def handle_remove_then_reinsert(prompt_text: str, idx: int) -> str:
                if idx == 0:
                    self.assertEqual(prompt_text, "通行密鑰 PIN 碼：")
                    with open(pcsc_file, "w", encoding="utf-8") as pf:
                        pf.write("waiting_card\n")
                    return "__FIDO2_CARD_REMOVED__"
                if idx == 1:
                    self.assertEqual(prompt_text, "請插入實體通行密鑰...")
                    with open(pcsc_file, "w", encoding="utf-8") as pf:
                        pf.write("card_ready\n")
                    return "__FIDO2_CARD_INSERTED__"
                self.assertEqual(prompt_text, "通行密鑰 PIN 碼：")
                return "246810"

            auth_rc, cred_rc, prompts, msgs = self._run_pam_stack_dynamic(
                tmpdir, "gdm-sim", self.current_user, handle_remove_then_reinsert, lang="zh_TW.UTF-8"
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(cred_rc, PAM_SUCCESS)
            self.assertEqual(
                prompts,
                ["通行密鑰 PIN 碼：", "請插入實體通行密鑰...", "通行密鑰 PIN 碼："],
            )
            self.assertEqual(
                msgs,
                [(PAM_TEXT_INFO, "已移除實體通行密鑰，請重新插入或改用 Linux 密碼。")],
            )
            with open(capture_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), expected_secret)

            # 2. PIN prompt -> __FIDO2_CARD_REMOVED__ while reader unplugged (no_reader)
            #    -> falls back straight to Linux password without showing wait prompt
            os.remove(capture_file)
            with open(pcsc_file, "w", encoding="utf-8") as f:
                f.write("card_ready\n")

            def handle_reader_unplug_on_pin(prompt_text: str, idx: int) -> str:
                if idx == 0:
                    self.assertEqual(prompt_text, "Passkey PIN: ")
                    with open(pcsc_file, "w", encoding="utf-8") as pf:
                        pf.write("no_reader\n")
                    return "__FIDO2_CARD_REMOVED__"
                self.assertEqual(prompt_text, "Password: ")
                return "CorrectLinuxPassword123!"

            auth_rc, cred_rc, prompts, msgs = self._run_pam_stack_dynamic(
                tmpdir, "gdm-sim", self.current_user, handle_reader_unplug_on_pin, lang="en_US.UTF-8"
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(cred_rc, PAM_SUCCESS)
            self.assertEqual(prompts, ["Passkey PIN: ", "Password: "])
            self.assertEqual(msgs, [])
            with open(capture_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "CorrectLinuxPassword123!")

            # 3. PIN prompt -> __FIDO2_USE_PASSWORD__ falls back straight to Linux password
            os.remove(capture_file)
            with open(pcsc_file, "w", encoding="utf-8") as f:
                f.write("card_ready\n")
            auth_rc, cred_rc, prompts, errors = self._run_pam_stack(
                tmpdir,
                "gdm-sim",
                self.current_user,
                ["__FIDO2_USE_PASSWORD__", "CorrectLinuxPassword123!"],
                lang="en_US.UTF-8",
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(cred_rc, PAM_SUCCESS)
            self.assertEqual(prompts, ["Passkey PIN: ", "Password: "])
            self.assertEqual(errors, [])

            # 4. Repeated remove -> insert -> remove -> insert -> PIN cycles all work
            os.remove(capture_file)
            with open(pcsc_file, "w", encoding="utf-8") as f:
                f.write("card_ready\n")

            def handle_repeated_cycles(prompt_text: str, idx: int) -> str:
                if idx in (0, 2, 4):
                    self.assertEqual(prompt_text, "通行密鑰 PIN 碼：")
                    with open(pcsc_file, "w", encoding="utf-8") as pf:
                        pf.write("waiting_card\n")
                    return "__FIDO2_CARD_REMOVED__"
                if idx in (1, 3, 5):
                    self.assertEqual(prompt_text, "請插入實體通行密鑰...")
                    with open(pcsc_file, "w", encoding="utf-8") as pf:
                        pf.write("card_ready\n")
                    return "__FIDO2_CARD_INSERTED__"
                self.assertEqual(prompt_text, "通行密鑰 PIN 碼：")
                return "246810"

            auth_rc, cred_rc, prompts, msgs = self._run_pam_stack_dynamic(
                tmpdir, "gdm-sim", self.current_user, handle_repeated_cycles, lang="zh_TW.UTF-8"
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(cred_rc, PAM_SUCCESS)
            self.assertEqual(
                prompts,
                [
                    "通行密鑰 PIN 碼：",
                    "請插入實體通行密鑰...",
                    "通行密鑰 PIN 碼：",
                    "請插入實體通行密鑰...",
                    "通行密鑰 PIN 碼：",
                    "請插入實體通行密鑰...",
                    "通行密鑰 PIN 碼：",
                ],
            )
            self.assertEqual(len(msgs), 3)
            with open(capture_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), expected_secret)

    def test_mid_verify_card_removal_and_reader_unplug(self) -> None:
        expected_secret = "UnlockedAfterMidVerifyRemove!"
        with tempfile.TemporaryDirectory() as tmpdir:
            pcsc_file = os.path.join(tmpdir, "pcsc_state.txt")
            attempt_file = os.path.join(tmpdir, "helper_attempts.txt")
            capture_file, _ = self._setup_mock_env(
                tmpdir,
                f"""
import os, sys
pin = sys.stdin.read()
n = 0
if os.path.exists({attempt_file!r}):
    with open({attempt_file!r}, "r", encoding="utf-8") as f:
        n = int(f.read().strip() or "0")
n += 1
with open({attempt_file!r}, "w", encoding="utf-8") as f:
    f.write(str(n))

if n == 1:
    with open({pcsc_file!r}, "w", encoding="utf-8") as pf:
        pf.write("waiting_card\\n")
    sys.exit(13)

if pin == "555666":
    sys.stdout.buffer.write({expected_secret!r}.encode("utf-8"))
    sys.exit(0)
sys.exit(10)
""",
                mock_pcsc_file=pcsc_file,
            )

            # 1. Mid-verify card removal (helper exits 13, pcsc state -> waiting_card)
            #    Does NOT return PAM_AUTH_ERR, shows card-removed info, returns to wait prompt -> reinsert & succeed
            with open(pcsc_file, "w", encoding="utf-8") as f:
                f.write("card_ready\n")

            def handle_mid_verify_remove(prompt_text: str, idx: int) -> str:
                if idx == 0:
                    self.assertEqual(prompt_text, "Passkey PIN: ")
                    return "555666"
                if idx == 1:
                    self.assertEqual(prompt_text, "Insert physical passkey...")
                    with open(pcsc_file, "w", encoding="utf-8") as pf:
                        pf.write("card_ready\n")
                    return "__FIDO2_CARD_INSERTED__"
                self.assertEqual(prompt_text, "Passkey PIN: ")
                return "555666"

            auth_rc, cred_rc, prompts, msgs = self._run_pam_stack_dynamic(
                tmpdir, "gdm-sim", self.current_user, handle_mid_verify_remove, lang="en_US.UTF-8"
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(cred_rc, PAM_SUCCESS)
            self.assertEqual(prompts, ["Passkey PIN: ", "Insert physical passkey...", "Passkey PIN: "])
            self.assertEqual(
                msgs,
                [(PAM_TEXT_INFO, "Physical passkey removed. Reinsert or use Linux password.")],
            )
            with open(capture_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), expected_secret)

        # 2. Mid-verify reader unplug (helper exits 13, pcsc state -> no_reader)
        #    -> falls back straight to Linux password (no wait prompt, no PAM_AUTH_ERR)
        with tempfile.TemporaryDirectory() as tmpdir:
            pcsc_file = os.path.join(tmpdir, "pcsc_state.txt")
            capture_file, _ = self._setup_mock_env(
                tmpdir,
                f"""
import sys
_ = sys.stdin.read()
with open({pcsc_file!r}, "w", encoding="utf-8") as pf:
    pf.write("no_reader\\n")
sys.exit(13)
""",
                mock_pcsc_file=pcsc_file,
            )
            with open(pcsc_file, "w", encoding="utf-8") as f:
                f.write("card_ready\n")

            auth_rc, cred_rc, prompts, msgs = self._run_pam_stack_dynamic(
                tmpdir,
                "gdm-sim",
                self.current_user,
                lambda _text, idx: "123456" if idx == 0 else "CorrectLinuxPassword123!",
                lang="zh_CN.UTF-8",
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(cred_rc, PAM_SUCCESS)
            self.assertEqual(prompts, ["通行密钥 PIN 码：", "Password: "])
            self.assertEqual(msgs, [])
            with open(capture_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "CorrectLinuxPassword123!")

    def test_helper_exits_13_on_card_removed_exceptions(self) -> None:
        helper_script = os.path.join(LIBEXEC_DIR, "fido2-keyring-helper")
        self.assertTrue(os.path.isfile(helper_script))

        import importlib.machinery
        import importlib.util
        import io
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("fido2_keyring_helper_mod", helper_script)
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        helper_mod = importlib.util.module_from_spec(spec)
        loader.exec_module(helper_mod)

        self.assertEqual(helper_mod.EXIT_CARD_REMOVED, 13)

        exceptions_to_test: list[BaseException] = [klib.NoSmartcardError("card gone")]
        try:
            from smartcard.Exceptions import (
                CardConnectionException,
                CardRequestTimeoutException,
                NoCardException,
            )

            exceptions_to_test.extend(
                [
                    CardConnectionException("card removed during APDU"),
                    NoCardException("no card", -1),
                    CardRequestTimeoutException(),
                ]
            )
        except Exception:
            pass

        for exc in exceptions_to_test:
            fake_stdin = mock.Mock()
            fake_stdin.buffer = io.BytesIO(b"123456\n")
            with (
                mock.patch.object(helper_mod, "verify_and_unwrap_for_user", side_effect=exc),
                mock.patch.object(helper_mod.sys, "stdin", fake_stdin),
            ):
                rc = helper_mod.main(["verify", "--user", self.current_user])
                self.assertEqual(rc, 13, msg=f"Expected exit 13 for {type(exc).__name__}")

    def test_login_extension_esm_syntax_and_card_wait_binary(self) -> None:
        wait_bin = os.path.join(PROJECT_DIR, "fido2-card-wait")
        self.assertTrue(os.path.isfile(wait_bin))
        res = subprocess.run([wait_bin, "--invalid-arg"], capture_output=True, check=False)
        self.assertEqual(res.returncode, 1)

        # Mutually exclusive flags must return EXIT_ERROR (1)
        res_excl = subprocess.run(
            [wait_bin, "--check-only", "--watch-remove"], capture_output=True, check=False
        )
        self.assertEqual(res_excl.returncode, 1)

        # --watch-remove smoke check with short timeout (returns 0=card removed, 2=no reader, or 3=timeout)
        res_watch = subprocess.run(
            [wait_bin, "--watch-remove", "--timeout", "1"], capture_output=True, check=False
        )
        self.assertIn(res_watch.returncode, (0, 2, 3))

        ext_js = os.path.join(
            PROJECT_DIR,
            "gnome-shell-extension",
            "fido2-login-prompt@ilikepopcorn.local",
            "extension.js",
        )
        with open(ext_js, "r", encoding="utf-8") as f:
            ext_src = f.read()
        # Regression check: GDM's _activateNext(false) sets VERIFICATION_IN_PROGRESS and
        # _onAskQuestion never resets it, so remove-watch must NOT bail on VERIFICATION_IN_PROGRESS.
        self.assertNotIn("VERIFICATION_IN_PROGRESS", ext_src)

        proc = subprocess.run(
            [
                "gjs",
                "-c",
                (
                    f"const src = imports.gi.GLib.file_get_contents({ext_js!r})[1];"
                    "const txt = new TextDecoder().decode(src);"
                    "const ast = Reflect.parse(txt, {target: 'module'});"
                    "if (ast.type !== 'Program' || ast.body.length === 0) throw new Error('bad AST');"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)


if __name__ == "__main__":
    unittest.main()
