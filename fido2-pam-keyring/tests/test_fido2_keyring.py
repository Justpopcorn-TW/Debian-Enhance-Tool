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

    def test_non_interactive_biometric_touch_direct_success_and_pin_fallback(self) -> None:
        expected_secret = "BioTouchKeyringSecret-2026!"

        # 1. Direct non-interactive touch/biometric success (no PIN prompt asked!)
        for mode in ("biometric", "touch"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmpdir:
                capture_file, state_dir = self._setup_mock_env(
                    tmpdir,
                    f"""
import sys
if "--non-interactive" in sys.argv:
    sys.stdout.buffer.write({expected_secret!r}.encode("utf-8"))
    sys.exit(0)
sys.exit(10)
""",
                )
                with open(
                    os.path.join(state_dir, f"{self.current_user}.json"), "w", encoding="utf-8"
                ) as f:
                    f.write(
                        '{"version": 1, "credentials": [{"auth_mode": "' + mode + '"}]}\n'
                    )

                auth_rc, cred_rc, prompts, msgs = self._run_pam_stack_dynamic(
                    tmpdir,
                    "gdm-sim",
                    self.current_user,
                    lambda _text, _idx: None,
                    lang="zh_TW.UTF-8",
                )
                self.assertEqual(auth_rc, PAM_SUCCESS)
                self.assertEqual(cred_rc, PAM_SUCCESS)
                self.assertEqual(prompts, [])
                self.assertEqual(
                    msgs,
                    [(PAM_TEXT_INFO, "請觸碰實體通行密鑰（或指紋）進行驗證...")],
                )
                with open(capture_file, "r", encoding="utf-8") as f:
                    self.assertEqual(f.read(), expected_secret)

        # 2. Non-interactive UV fallback (exit 14 HELPER_EXIT_NEED_PIN) -> prompts for PIN in same session & succeeds!
        with tempfile.TemporaryDirectory() as tmpdir:
            calls_log = os.path.join(tmpdir, "helper_calls.log")
            capture_file, state_dir = self._setup_mock_env(
                tmpdir,
                f"""
import sys
with open({calls_log!r}, "a", encoding="utf-8") as lf:
    lf.write(" ".join(sys.argv[1:]) + "\\n")
if "--non-interactive" in sys.argv:
    sys.exit(14)
pin = sys.stdin.read()
if pin == "864209":
    sys.stdout.buffer.write({expected_secret!r}.encode("utf-8"))
    sys.exit(0)
sys.exit(10)
""",
            )
            with open(
                os.path.join(state_dir, f"{self.current_user}.json"), "w", encoding="utf-8"
            ) as f:
                f.write('{"version": 1, "auth_mode": "biometric"}\n')

            auth_rc, cred_rc, prompts, msgs = self._run_pam_stack_dynamic(
                tmpdir,
                "gdm-sim",
                self.current_user,
                lambda _text, _idx: "864209",
                lang="en_US.UTF-8",
            )
            self.assertEqual(auth_rc, PAM_SUCCESS)
            self.assertEqual(cred_rc, PAM_SUCCESS)
            self.assertEqual(prompts, ["Passkey PIN: "])
            self.assertEqual(
                msgs,
                [(PAM_TEXT_INFO, "Touch your physical passkey (or fingerprint) to authenticate...")],
            )
            with open(capture_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), expected_secret)
            with open(calls_log, "r", encoding="utf-8") as lf:
                lines = lf.read().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertIn("--non-interactive", lines[0])
            self.assertNotIn("--non-interactive", lines[1])

    def test_helper_exits_14_on_non_interactive_uv_or_pin_required(self) -> None:
        import importlib.machinery
        import importlib.util
        from unittest import mock

        helper_script = os.path.join(LIBEXEC_DIR, "fido2-keyring-helper")
        loader = importlib.machinery.SourceFileLoader("fido2_keyring_helper_uv_mod", helper_script)
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        helper_mod = importlib.util.module_from_spec(spec)
        loader.exec_module(helper_mod)

        self.assertEqual(helper_mod.EXIT_NEED_PIN, 14)
        for exc in (
            klib.PinRequiredError("need pin"),
            klib.UvInvalidError(retries_remaining=2),
            klib.UvBlockedError("uv blocked"),
        ):
            with mock.patch.object(helper_mod, "verify_and_unwrap_for_user", side_effect=exc):
                rc = helper_mod.main(["verify", "--non-interactive", "--user", self.current_user])
                self.assertEqual(rc, 14, msg=f"Expected exit 14 for {type(exc).__name__}")

    def test_usb_hid_sysfs_probing_in_card_wait_and_pam_module(self) -> None:
        import shutil

        fido_rdesc = bytes(
            [
                0x06, 0xD0, 0xF1,  # Usage Page (FIDO Alliance 0xF1D0)
                0x09, 0x01,        # Usage (CTAPHID 0x01)
                0xA1, 0x01,        # Collection (Application)
                0xC0,              # End Collection
            ]
        )
        kbd_rdesc = bytes([0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0xC0])
        wait_bin = os.path.join(PROJECT_DIR, "fido2-card-wait")

        def write_hidraw_node(root: str, name: str, vid: int, pid: int, hid_name: str, rdesc: bytes) -> str:
            dev_dir = os.path.join(root, name, "device")
            os.makedirs(dev_dir, exist_ok=True)
            with open(os.path.join(dev_dir, "uevent"), "w", encoding="utf-8") as uf:
                uf.write(
                    f"DRIVER=hid-generic\n"
                    f"HID_ID=0003:{vid:08X}:{pid:08X}\n"
                    f"HID_NAME={hid_name}\n"
                )
            with open(os.path.join(dev_dir, "report_descriptor"), "wb") as rf:
                rf.write(rdesc)
            return os.path.join(root, name)

        isolated_env = dict(os.environ)
        isolated_env["PCSCLITE_CSOCK_NAME"] = "/tmp/fido2-test-nonexistent-pcscd.comm"

        with tempfile.TemporaryDirectory(prefix="fido2-hidraw-sysfs-") as tmpdir:
            sysfs_dir = os.path.join(tmpdir, "sysfs")
            os.makedirs(sysfs_dir, exist_ok=True)

            # Populate virtual bridge 0x9999:0x9999 (with FIDO descriptor) + USB keyboard
            write_hidraw_node(sysfs_dir, "hidraw0", 0x9999, 0x9999, "FIDO2 Virtual USB Device", fido_rdesc)
            write_hidraw_node(sysfs_dir, "hidraw1", 0x046D, 0xC31C, "USB Keyboard", kbd_rdesc)

            self.assertEqual(klib.list_physical_fido_hid_descriptors(sysfs_dir), [])
            res_bridge_only = subprocess.run(
                [wait_bin, "--check-only", "--hidraw-sysfs", sysfs_dir],
                env=isolated_env,
                capture_output=True,
                check=False,
            )
            self.assertEqual(res_bridge_only.returncode, 2)

            # Set up PAM stack using hidraw_sysfs=<sysfs_dir> (no skip_pcsc)
            state_dir = os.path.join(tmpdir, "state")
            os.makedirs(state_dir, mode=0o700, exist_ok=True)
            with open(os.path.join(state_dir, f"{self.current_user}.json"), "w", encoding="utf-8") as f:
                f.write('{"version": 1}\n')

            expected_secret = "UsbHidDirectSecret!"
            helper_path = os.path.join(tmpdir, "usb-helper.py")
            arg_capture = os.path.join(tmpdir, "helper_argv.txt")
            with open(helper_path, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/python3\n"
                    "import sys\n"
                    f"open({arg_capture!r}, 'w', encoding='utf-8').write(' '.join(sys.argv[1:]))\n"
                    "pin = sys.stdin.read()\n"
                    "if pin == '112233':\n"
                    f"    sys.stdout.buffer.write({expected_secret!r}.encode('utf-8'))\n"
                    "    sys.exit(0)\n"
                    "sys.exit(10)\n"
                )
            os.chmod(helper_path, 0o755)

            capture_file = os.path.join(tmpdir, "captured_usb_authtok.txt")
            mock_common = os.path.join(tmpdir, "mock-common-auth")
            with open(mock_common, "w", encoding="utf-8") as f:
                f.write(f"#%PAM-1.0\nauth required {self.probe_so} fallback_pw CorrectLinuxPassword123!\n")
            with open(os.path.join(tmpdir, "gdm-usb-sim"), "w", encoding="utf-8") as f:
                f.write(
                    f"#%PAM-1.0\n"
                    f"auth [success=1 auth_err=die default=ignore] {self.pam_mod_so} "
                    f"hidraw_sysfs={sysfs_dir} helper={helper_path} state_dir={state_dir}\n"
                    f"auth substack {mock_common}\n"
                    f"auth optional {self.probe_so} capture_authtok {capture_file}\n"
                    f"account required pam_permit.so\n"
                )

            old_sock = os.environ.get("PCSCLITE_CSOCK_NAME")
            os.environ["PCSCLITE_CSOCK_NAME"] = "/tmp/fido2-test-nonexistent-pcscd.comm"
            try:
                # Virtual bridge only -> PAM_IGNORE -> goes straight to Password:
                auth_rc, _, prompts, _ = self._run_pam_stack(
                    tmpdir, "gdm-usb-sim", self.current_user, ["CorrectLinuxPassword123!"], lang="en_US.UTF-8"
                )
                self.assertEqual(auth_rc, PAM_SUCCESS)
                self.assertEqual(prompts, ["Password: "])

                # Add physical USB-HID FIDO2 device (0x1050:0x0407)
                phys_node = write_hidraw_node(
                    sysfs_dir, "hidraw2", 0x1050, 0x0407, "Yubico YubiKey FIDO", fido_rdesc
                )
                found = klib.list_physical_fido_hid_descriptors(sysfs_dir)
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0]["hidraw"], "hidraw2")
                self.assertEqual((found[0]["vid"], found[0]["pid"]), (0x1050, 0x0407))

                res_phys = subprocess.run(
                    [wait_bin, "--check-only", "--hidraw-sysfs", sysfs_dir],
                    env=isolated_env,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(res_phys.returncode, 0)

                # PAM module sees CARD_READY from hidraw_sysfs and forwards --hidraw-sysfs to helper
                auth_rc2, cred_rc2, prompts2, _ = self._run_pam_stack(
                    tmpdir, "gdm-usb-sim", self.current_user, ["112233"], lang="en_US.UTF-8"
                )
                self.assertEqual(auth_rc2, PAM_SUCCESS)
                self.assertEqual(cred_rc2, PAM_SUCCESS)
                self.assertEqual(prompts2, ["Passkey PIN: "])
                with open(capture_file, "r", encoding="utf-8") as f:
                    self.assertEqual(f.read(), expected_secret)
                with open(arg_capture, "r", encoding="utf-8") as f:
                    self.assertIn(f"--hidraw-sysfs {sysfs_dir}", f.read())
            finally:
                if old_sock is None:
                    os.environ.pop("PCSCLITE_CSOCK_NAME", None)
                else:
                    os.environ["PCSCLITE_CSOCK_NAME"] = old_sock

            # fido2-card-wait --watch-remove --hidraw-sysfs <sysfs_dir>: immediate exit on removal!
            watch_proc = subprocess.Popen(
                [wait_bin, "--watch-remove", "--timeout", "8", "--hidraw-sysfs", sysfs_dir],
                env=isolated_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                time.sleep(0.15)
                self.assertIsNone(watch_proc.poll(), "watch-remove exited before USB device was removed")
                t_rm = time.monotonic()
                shutil.rmtree(phys_node)
                exit_rc = watch_proc.wait(timeout=2.0)
                rm_elapsed = time.monotonic() - t_rm
                self.assertIn(exit_rc, (0, 2))
                self.assertLess(rm_elapsed, 1.0)
            finally:
                if watch_proc.poll() is None:
                    watch_proc.kill()
                    watch_proc.wait()
                for stream in (watch_proc.stdout, watch_proc.stderr):
                    if stream is not None:
                        stream.close()


class TestUsbHidDescriptorParserPythonAndC(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="fido2-hid-c-test-")
        c_src = os.path.join(cls._tmp.name, "hid_parse_wrap.c")
        cls.so_path = os.path.join(cls._tmp.name, "hid_parse_wrap.so")
        src_dir = os.path.join(PROJECT_DIR, "src")
        with open(c_src, "w", encoding="utf-8") as f:
            f.write(
                """
#include <stddef.h>
#include <stdint.h>
#include "pcsc_fido.h"

int test_parse_hid_desc(const uint8_t *buf, size_t len) {
    return fido_parse_hid_report_descriptor_is_fido(buf, len);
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
                f"-I{src_dir}",
                "-I/usr/include/PCSC",
                "-o",
                cls.so_path,
                c_src,
                "-lpcsclite",
            ],
            check=True,
        )
        cls.clib = ctypes.CDLL(cls.so_path)
        cls.clib.test_parse_hid_desc.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        cls.clib.test_parse_hid_desc.restype = ctypes.c_int

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _check_both(self, desc: bytes, expected: bool, label: str) -> None:
        py_res = klib.parse_fido_hid_report_descriptor(desc)
        c_res = bool(self.clib.test_parse_hid_desc(desc, len(desc)))
        self.assertEqual(py_res, expected, msg=f"Python parser mismatch for {label}")
        self.assertEqual(c_res, expected, msg=f"Native C parser mismatch for {label}")

    def test_valid_non_fido_malformed_and_spoofed_payload_descriptors(self) -> None:
        # Valid 2-byte Usage Page 0xF1D0 + 1-byte Usage 0x01
        self._check_both(
            bytes([0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01, 0xC0]),
            True,
            "standard_ctaphid_2byte",
        )
        # Valid 4-byte Global Usage Page (0x07 = Global Usage Page, size 4) + Usage 0x01
        self._check_both(
            bytes([0x07, 0xD0, 0xF1, 0x00, 0x00, 0x09, 0x01, 0xA1, 0x01, 0xC0]),
            True,
            "global_4byte_usage_page",
        )
        # Valid 4-byte extended Local Usage (0x0B = Local Usage, size 4: upper 16 bits page 0xF1D0, lower 16 bits 0x0001)
        self._check_both(
            bytes([0x0B, 0x01, 0x00, 0xD0, 0xF1, 0xA1, 0x01, 0xC0]),
            True,
            "extended_4byte_local_usage",
        )
        # Valid long item (0xFE) followed by real FIDO descriptor
        self._check_both(
            bytes([0xFE, 0x04, 0xA0, 0x11, 0x22, 0x33, 0x44, 0x06, 0xD0, 0xF1, 0x09, 0x01]),
            True,
            "long_item_then_valid_fido",
        )
        # Local Usage 0x01 declared before Global Usage Page 0xF1D0 within same Main item scope
        self._check_both(
            bytes([0x09, 0x01, 0x06, 0xD0, 0xF1, 0xA1, 0x01, 0xC0]),
            True,
            "local_usage_before_global_page",
        )

        # Non-FIDO keyboard, mouse, vendor page 0xFF00, and FIDO page with non-CTAPHID usage 0x02
        self._check_both(bytes([0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0xC0]), False, "usb_keyboard")
        self._check_both(bytes([0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xC0]), False, "usb_mouse")
        self._check_both(bytes([0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0xC0]), False, "vendor_ff00")
        self._check_both(bytes([0x06, 0xD0, 0xF1, 0x09, 0x02, 0xA1, 0x01, 0xC0]), False, "fido_wrong_usage")
        # Local Usage 0x01 consumed/reset by Main Collection before Usage Page 0xF1D0
        self._check_both(
            bytes([0x05, 0x01, 0x09, 0x01, 0xA1, 0x01, 0x06, 0xD0, 0xF1, 0xC0]),
            False,
            "local_usage_reset_by_main_item",
        )

        # Truncated / malformed descriptors
        self._check_both(b"", False, "empty")
        self._check_both(bytes([0x06, 0xD0]), False, "truncated_2byte")
        self._check_both(bytes([0x07, 0xD0, 0xF1]), False, "truncated_4byte")
        self._check_both(bytes([0xFE, 0x02]), False, "truncated_long_header")
        self._check_both(bytes([0xFE, 0x05, 0x01, 0xAA, 0xBB]), False, "truncated_long_payload")

        # Spoofed 06 d0 f1 09 01 bytes inside a Long item payload or a 4-byte item payload
        self._check_both(
            bytes([0xFE, 0x05, 0x99, 0x06, 0xD0, 0xF1, 0x09, 0x01]),
            False,
            "fake_fido_bytes_inside_long_item",
        )
        self._check_both(
            bytes([0x07, 0x06, 0xD0, 0xF1, 0x09, 0x09, 0x01]),
            False,
            "fake_fido_bytes_inside_4byte_item",
        )


class TestCtap2AuthModesMultiDeviceAndMultiCred(unittest.TestCase):
    def setUp(self) -> None:
        self.rp_id = "pam://test-workstation"
        self.rp_hash = hashlib.sha256(self.rp_id.encode("utf-8")).digest()
        self.priv1 = ec.generate_private_key(ec.SECP256R1())
        self.cose1 = ES256.from_cryptography_key(self.priv1.public_key())
        self.cred1 = bytes.fromhex("a1" * 32)
        self.priv2 = ec.generate_private_key(ec.SECP256R1())
        self.cose2 = ES256.from_cryptography_key(self.priv2.public_key())
        self.cred2 = bytes.fromhex("b2" * 32)

    def _build_fake_attestation_dict(
        self,
        cred_id: bytes,
        cose_key: ES256,
        flags: AuthenticatorData.FLAG,
    ) -> dict[int, object]:
        from fido2.webauthn import AttestedCredentialData

        cred_data = AttestedCredentialData.create(b"\x00" * 16, cred_id, cose_key)
        auth_data = AuthenticatorData.create(
            self.rp_hash,
            flags | AuthenticatorData.FLAG.AT,
            1,
            cred_data,
        )
        return {1: "none", 2: bytes(auth_data), 3: {}}

    def _build_signed_assertion(
        self,
        priv_key: ec.EllipticCurvePrivateKey,
        client_data_hash: bytes,
        flags: AuthenticatorData.FLAG,
        counter: int,
        enc_hmac_secret: bytes,
        cred_id: bytes | None = None,
    ):
        from unittest import mock

        auth_data = AuthenticatorData.create(
            self.rp_hash,
            flags | AuthenticatorData.FLAG.ED,
            counter,
            b"",
            {"hmac-secret": enc_hmac_secret},
        )
        sig = priv_key.sign(bytes(auth_data) + client_data_hash, ec.ECDSA(hashes.SHA256()))
        assertion = mock.MagicMock()
        assertion.auth_data = auth_data
        assertion.signature = sig
        assertion.credential = {"type": "public-key", "id": cred_id} if cred_id else None
        return assertion

    def test_create_and_assert_in_pin_biometric_and_touch_modes(self) -> None:
        from unittest import mock

        hmac_salt = b"\x33" * 32
        expected_hmac = b"\x77" * 32
        shared_secret = b"\x99" * 32

        fake_proto = mock.MagicMock()
        fake_proto.VERSION = 1
        fake_proto.authenticate.return_value = b"\xaa" * 16
        fake_proto.encrypt.return_value = b"\xbb" * 32
        fake_proto.decrypt.return_value = expected_hmac

        fake_cp = mock.MagicMock()
        fake_cp.protocol = fake_proto
        fake_cp.get_pin_token.return_value = b"pin-tok"
        fake_cp.get_uv_token.return_value = b"uv-tok"
        fake_cp._get_shared_secret.return_value = ({1: 2, -1: 1}, shared_secret)

        # 1. PIN mode
        ctap_pin = mock.MagicMock()
        ctap_pin.info.versions = ["FIDO_2_0"]
        ctap_pin.info.extensions = ["hmac-secret"]
        ctap_pin.info.options = {"rk": True, "clientPin": True, "pinUvAuthToken": True}
        ctap_pin.send_cbor.return_value = self._build_fake_attestation_dict(
            self.cred1, self.cose1, AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.UV
        )
        ctap_pin.get_assertion.side_effect = lambda _rp, cdh, **_kw: self._build_signed_assertion(
            self.priv1, cdh, AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.UV, 2, b"enc"
        )

        with mock.patch.object(klib, "ClientPin", side_effect=lambda _c: fake_cp) as cp_cls:
            cp_cls.PERMISSION = klib.ClientPin.PERMISSION
            cp_cls.is_token_supported = staticmethod(klib.ClientPin.is_token_supported)

            cid, pub = klib.create_unified_hmac_credential(
                ctap_pin, self.rp_id, "ilikepopcorn", pin="123456", auth_mode="pin"
            )
            self.assertEqual(cid, self.cred1)
            fake_cp.get_pin_token.assert_called()
            out, cnt = klib.assert_and_extract_hmac_secret(
                ctap_pin, self.rp_id, cid, pub, pin="123456", hmac_salt=hmac_salt, auth_mode="pin"
            )
            self.assertEqual(out, expected_hmac)
            self.assertEqual(cnt, 2)

        # 2. Biometric mode (get_uv_token, no PIN, requires UV)
        fake_cp.reset_mock()
        ctap_bio = mock.MagicMock()
        ctap_bio.info.versions = ["FIDO_2_1"]
        ctap_bio.info.extensions = ["hmac-secret"]
        ctap_bio.info.options = {"rk": True, "clientPin": True, "uv": True, "pinUvAuthToken": True}
        ctap_bio.send_cbor.return_value = self._build_fake_attestation_dict(
            self.cred1, self.cose1, AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.UV
        )
        ctap_bio.get_assertion.side_effect = lambda _rp, cdh, **_kw: self._build_signed_assertion(
            self.priv1, cdh, AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.UV, 4, b"enc"
        )

        with mock.patch.object(klib, "ClientPin", side_effect=lambda _c: fake_cp) as cp_cls:
            cp_cls.PERMISSION = klib.ClientPin.PERMISSION
            cp_cls.is_token_supported = staticmethod(klib.ClientPin.is_token_supported)

            cid_b, pub_b = klib.create_unified_hmac_credential(
                ctap_bio, self.rp_id, "ilikepopcorn", pin=None, auth_mode="biometric"
            )
            self.assertEqual(cid_b, self.cred1)
            fake_cp.get_uv_token.assert_called()
            fake_cp.get_pin_token.assert_not_called()

            out_b, cnt_b = klib.assert_and_extract_hmac_secret(
                ctap_bio, self.rp_id, cid_b, pub_b, pin=None, hmac_salt=hmac_salt, auth_mode="biometric"
            )
            self.assertEqual(out_b, expected_hmac)
            self.assertEqual(cnt_b, 4)

            # Biometric mode MUST reject missing UV flag
            ctap_bio.get_assertion.side_effect = lambda _rp, cdh, **_kw: self._build_signed_assertion(
                self.priv1, cdh, AuthenticatorData.FLAG.UP, 5, b"enc"
            )
            with self.assertRaises(klib.VerificationError):
                klib.assert_and_extract_hmac_secret(
                    ctap_bio, self.rp_id, cid_b, pub_b, pin=None, hmac_salt=hmac_salt, auth_mode="biometric"
                )

        # 3. Touch-only mode (require_uv=False, ECDH without pin_uv_param)
        fake_cp.reset_mock()
        ctap_touch = mock.MagicMock()
        ctap_touch.info.versions = ["FIDO_2_0"]
        ctap_touch.info.extensions = ["hmac-secret"]
        ctap_touch.info.options = {"rk": True, "clientPin": False}
        ctap_touch.send_cbor.return_value = self._build_fake_attestation_dict(
            self.cred2, self.cose2, AuthenticatorData.FLAG.UP
        )
        captured_assert_kwargs: dict[str, object] = {}

        def _touch_get_assertion(_rp, cdh, **kw):
            captured_assert_kwargs.update(kw)
            return self._build_signed_assertion(self.priv2, cdh, AuthenticatorData.FLAG.UP, 9, b"enc")

        ctap_touch.get_assertion.side_effect = _touch_get_assertion

        with mock.patch.object(klib, "ClientPin", side_effect=lambda _c: fake_cp) as cp_cls:
            cp_cls.PERMISSION = klib.ClientPin.PERMISSION
            cp_cls.is_token_supported = staticmethod(klib.ClientPin.is_token_supported)

            cid_t, pub_t = klib.create_unified_hmac_credential(
                ctap_touch, self.rp_id, "ilikepopcorn", pin=None, auth_mode="touch"
            )
            self.assertEqual(cid_t, self.cred2)
            fake_cp.get_pin_token.assert_not_called()
            fake_cp.get_uv_token.assert_not_called()

            out_t, cnt_t = klib.assert_and_extract_hmac_secret(
                ctap_touch, self.rp_id, cid_t, pub_t, pin=None, hmac_salt=hmac_salt, auth_mode="touch"
            )
            self.assertEqual(out_t, expected_hmac)
            self.assertEqual(cnt_t, 9)
            self.assertIsNone(captured_assert_kwargs.get("pin_uv_param"))
            self.assertIsNone(captured_assert_kwargs.get("pin_uv_protocol"))

        # Verify verify_assertion_crypto still strictly rejects missing UV when require_uv=True
        cdh_check = os.urandom(32)
        ad_up_only = AuthenticatorData.create(self.rp_hash, AuthenticatorData.FLAG.UP, 10)
        sig_up_only = self.priv2.sign(bytes(ad_up_only) + cdh_check, ec.ECDSA(hashes.SHA256()))
        with self.assertRaises(klib.VerificationError):
            klib.verify_assertion_crypto(
                self.rp_id, cdh_check, ad_up_only, sig_up_only, self.cose2, prev_sign_count=0, require_uv=True
            )
        self.assertEqual(
            klib.verify_assertion_crypto(
                self.rp_id, cdh_check, ad_up_only, sig_up_only, self.cose2, prev_sign_count=0, require_uv=False
            ),
            10,
        )

    def test_open_fido2_device_multi_device_silent_up_false_selection(self) -> None:
        from unittest import mock
        from fido2.ctap import CtapError

        dev1 = mock.MagicMock(name="dev1")
        dev2 = mock.MagicMock(name="dev2")

        ctap1 = mock.MagicMock(name="ctap1")
        ctap1.get_assertion.side_effect = CtapError(CtapError.ERR.NO_CREDENTIALS)

        matched_assertion = mock.MagicMock()
        matched_assertion.credential = {"type": "public-key", "id": self.cred2}
        ctap2 = mock.MagicMock(name="ctap2")
        ctap2.get_assertion.return_value = matched_assertion

        with (
            mock.patch.object(
                klib,
                "list_fido2_devices",
                return_value=[(dev1, "Key 1", "usb"), (dev2, "Key 2", "pcsc")],
            ),
            mock.patch.object(
                klib,
                "Ctap2",
                side_effect=lambda d: ctap1 if d is dev1 else ctap2,
            ),
        ):
            with klib.open_fido2_device(
                allow_cred_ids=[self.cred2], rp_id=self.rp_id
            ) as (chosen_dev, chosen_name, chosen_transport):
                self.assertIs(chosen_dev, dev2)
                self.assertEqual(chosen_name, "Key 2")
                self.assertEqual(chosen_transport, "pcsc")
                # Unchosen device 1 must already be closed immediately
                dev1.close.assert_called_once()
                dev2.close.assert_not_called()

            dev2.close.assert_called_once()
            ctap1.get_assertion.assert_called_once()
            self.assertEqual(ctap1.get_assertion.call_args.kwargs.get("options"), {"up": False})
            ctap2.get_assertion.assert_called_once()
            self.assertEqual(ctap2.get_assertion.call_args.kwargs.get("options"), {"up": False})

    def test_multi_credential_state_and_independent_unwrap_sign_counts(self) -> None:
        from unittest import mock
        from fido2.ctap import CtapError

        username = "alice"
        uid = 1001
        fake_pw = pwd.struct_passwd((username, "x", uid, uid, "Alice", "/home/alice", "/bin/bash"))
        secret = b"UnifiedGnomeKeyringPassphrase!2026"

        hmac1 = b"\x11" * 32
        salt1 = b"\x21" * 32
        hkdf1, nonce1, ct1 = klib.wrap_passphrase(secret, hmac1, uid, username, self.rp_id, self.cred1)

        hmac2 = b"\x22" * 32
        salt2 = b"\x32" * 32
        hkdf2, nonce2, ct2 = klib.wrap_passphrase(secret, hmac2, uid, username, self.rp_id, self.cred2)

        entry1 = {
            "cred_id_hex": self.cred1.hex(),
            "cose_public_key": klib.cose_key_to_json(self.cose1),
            "hmac_salt_hex": salt1.hex(),
            "hkdf_salt_hex": hkdf1.hex(),
            "nonce_hex": nonce1.hex(),
            "ciphertext_hex": ct1.hex(),
            "sign_count": 5,
            "auth_mode": "pin",
            "credential_source": "primary_key",
            "enrolled_at": "2026-01-01T00:00:00+00:00",
        }
        entry2 = {
            "cred_id_hex": self.cred2.hex(),
            "cose_public_key": klib.cose_key_to_json(self.cose2),
            "hmac_salt_hex": salt2.hex(),
            "hkdf_salt_hex": hkdf2.hex(),
            "nonce_hex": nonce2.hex(),
            "ciphertext_hex": ct2.hex(),
            "sign_count": 20,
            "auth_mode": "touch",
            "credential_source": "backup_key",
            "enrolled_at": "2026-01-02T00:00:00+00:00",
        }

        with tempfile.TemporaryDirectory(prefix="fido2-multicred-") as state_dir:
            klib.upsert_state_credential(username, uid, self.rp_id, entry1, state_dir=state_dir)
            klib.upsert_state_credential(username, uid, self.rp_id, entry2, state_dir=state_dir)

            st = klib.load_enrolled_state(username, state_dir=state_dir)
            # v1 top-level fields mirror credentials[0] (entry1)
            self.assertEqual(st["cred_id_hex"], self.cred1.hex())
            self.assertEqual(st["sign_count"], 5)
            creds = klib.get_state_credentials(st)
            self.assertEqual([c["cred_id_hex"] for c in creds], [self.cred1.hex(), self.cred2.hex()])

            # Unwrap using backup key (cred2) in non_interactive touch mode!
            fake_dev2 = mock.MagicMock()
            fake_ctap2 = mock.MagicMock()
            fake_ctap2.info.extensions = ["hmac-secret"]
            fake_ctap2.info.options = {"clientPin": False}
            fake_ctap2.get_assertion.side_effect = CtapError(CtapError.ERR.INVALID_OPTION)

            with (
                mock.patch.object(pwd, "getpwnam", return_value=fake_pw),
                mock.patch.object(klib, "list_fido2_devices", return_value=[(fake_dev2, "Backup Key", "usb")]),
                mock.patch.object(klib, "Ctap2", return_value=fake_ctap2),
                mock.patch.object(klib, "assert_and_extract_hmac_secret", return_value=(hmac2, 21)) as mock_assert2,
            ):
                recovered2 = klib.verify_and_unwrap_for_user(
                    username=username, pin=None, state_dir=state_dir, non_interactive=True
                )
            self.assertEqual(recovered2, secret)
            self.assertEqual(mock_assert2.call_args.kwargs["cred_id"], self.cred2)
            self.assertEqual(mock_assert2.call_args.kwargs["auth_mode"], "touch")

            st_after_2 = klib.load_enrolled_state(username, state_dir=state_dir)
            creds_after_2 = klib.get_state_credentials(st_after_2)
            self.assertEqual(creds_after_2[0]["sign_count"], 5)
            self.assertEqual(creds_after_2[1]["sign_count"], 21)
            # v1 top-level fields remain pinned to primary key (cred1)
            self.assertEqual(st_after_2["cred_id_hex"], self.cred1.hex())
            self.assertEqual(st_after_2["sign_count"], 5)

            # Unwrap using primary key (cred1) with PIN!
            fake_dev1 = mock.MagicMock()
            fake_ctap1 = mock.MagicMock()
            fake_ctap1.info.extensions = ["hmac-secret"]
            fake_ctap1.info.options = {"clientPin": True}
            probe_hit = mock.MagicMock()
            probe_hit.credential = {"type": "public-key", "id": self.cred1}
            fake_ctap1.get_assertion.return_value = probe_hit

            with (
                mock.patch.object(pwd, "getpwnam", return_value=fake_pw),
                mock.patch.object(klib, "list_fido2_devices", return_value=[(fake_dev1, "Primary Key", "pcsc")]),
                mock.patch.object(klib, "Ctap2", return_value=fake_ctap1),
                mock.patch.object(klib, "assert_and_extract_hmac_secret", return_value=(hmac1, 8)) as mock_assert1,
            ):
                recovered1 = klib.verify_and_unwrap_for_user(
                    username=username, pin="654321", state_dir=state_dir, non_interactive=False
                )
            self.assertEqual(recovered1, secret)
            self.assertEqual(mock_assert1.call_args.kwargs["cred_id"], self.cred1)
            self.assertEqual(mock_assert1.call_args.kwargs["auth_mode"], "pin")

            st_after_1 = klib.load_enrolled_state(username, state_dir=state_dir)
            creds_after_1 = klib.get_state_credentials(st_after_1)
            self.assertEqual(creds_after_1[0]["sign_count"], 8)
            self.assertEqual(creds_after_1[1]["sign_count"], 21)
            self.assertEqual(st_after_1["sign_count"], 8)

            # Remove primary key -> backup key promoted to v1 top-level fields
            self.assertTrue(klib.remove_state_credential(username, self.cred1.hex(), state_dir=state_dir))
            st_rem = klib.load_enrolled_state(username, state_dir=state_dir)
            self.assertEqual(st_rem["cred_id_hex"], self.cred2.hex())
            self.assertEqual(st_rem["sign_count"], 21)
            self.assertEqual(st_rem["auth_mode"], "touch")

            # Remove last key -> state file unlinked
            self.assertTrue(klib.remove_state_credential(username, self.cred2.hex(), state_dir=state_dir))
            self.assertFalse(os.path.exists(klib.state_file_path(username, state_dir=state_dir)))


class TestFido2HidBridgeCancelAndErrors(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import importlib.util
        import types
        from unittest import mock

        bridge_path = os.path.normpath(
            os.path.join(PROJECT_DIR, "..", "fido2-hid-bridge", "fido2_hid_bridge", "ctap_hid_device.py")
        )
        fake_uhid = types.ModuleType("uhid")

        class FakeUHIDDevice:
            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.sent_inputs: list[bytes] = []
                self.receive_output = None
                self.receive_close = None
                self.receive_open = None

            def send_input(self, data: bytes) -> None:
                self.sent_inputs.append(bytes(data))

        fake_uhid.UHIDDevice = FakeUHIDDevice
        fake_uhid._ReportType = int
        fake_uhid.AsyncioBlockingUHID = object
        fake_uhid.Bus = types.SimpleNamespace(USB=0x03)

        with mock.patch.dict(sys.modules, {"uhid": fake_uhid}):
            spec = importlib.util.spec_from_file_location("test_ctap_hid_device_mod", bridge_path)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        cls.bridge_mod = mod

    def test_parse_initial_packet_invalid_cmd_sends_ctaphid_error(self) -> None:
        hid_dev = self.bridge_mod.CTAPHIDDevice()
        channel = b"\x12\x34\x56\x78"
        # Report ID 0x00 + 4-byte channel + invalid command 0x7E (with 0x80 init bit = 0xFE) + len 0
        bad_pkt = b"\x00" + channel + bytes([0x80 | 0x7E, 0x00, 0x00]) + b"\x00" * 57
        parsed = hid_dev.parse_initial_packet(bad_pkt)
        self.assertIsNone(parsed)

        self.assertEqual(len(hid_dev.device.sent_inputs), 1)
        err_pkt = hid_dev.device.sent_inputs[0]
        self.assertEqual(len(err_pkt), 64)
        self.assertEqual(err_pkt[:4], channel)
        self.assertEqual(err_pkt[4], int(self.bridge_mod.CommandType.ERROR) | 0x80)
        self.assertEqual(err_pkt[5:7], b"\x00\x01")
        self.assertEqual(err_pkt[7], 0x01)  # ERR_INVALID_CMD

    def test_handle_cancel_sets_event_and_aborts_pcsc_keepalive_loop(self) -> None:
        import threading
        from fido2.ctap import CtapError

        entered_keepalive = threading.Event()

        class FakeKeepaliveConn:
            def connect(self, disposition=None) -> None:
                pass

            def disconnect(self) -> None:
                pass

            def transmit(self, data: list[int], protocol=None):
                raw = bytes(data)
                if raw[:4] == b"\x00\xa4\x04\x00":
                    return list(b"FIDO_2_0"), 0x90, 0x00
                if raw[:2] == b"\x80\x10":
                    # Let CTAP2 GET_INFO (0x04) during CtapPcscDevice.__init__ succeed immediately
                    if len(raw) >= 6 and raw[5] == 0x04:
                        return [0x00], 0x90, 0x00
                    return [0x02], 0x91, 0x00  # SW_UPDATE (UPNEEDED keepalive)
                if raw[:2] == b"\x80\x11":
                    entered_keepalive.set()
                    return [0x02], 0x91, 0x00
                return [], 0x6F, 0x00

        pcsc_dev = self.bridge_mod.PatchedCtapPcscDevice(FakeKeepaliveConn(), "Mock Keepalive Reader")
        hid_dev = self.bridge_mod.CTAPHIDDevice()
        hid_dev.chosen_device = pcsc_dev

        channel = [0x01, 0x02, 0x03, 0x04]
        result_holder: list[bytes | None] = []

        def _worker() -> None:
            res = hid_dev.handle_cbor(channel, b"\x02\xa0")
            result_holder.append(res)

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        self.assertTrue(entered_keepalive.wait(timeout=2.0), "Worker never entered PC/SC keepalive loop")

        channel_key = hid_dev.get_channel_key(channel)
        cancel_ev = hid_dev.channel_cancel_events.get(channel_key)
        self.assertIsNotNone(cancel_ev)
        assert cancel_ev is not None

        hid_dev.handle_cancel(channel, b"")
        self.assertTrue(cancel_ev.is_set())

        t.join(timeout=2.0)
        self.assertFalse(t.is_alive(), "Worker thread did not abort after handle_cancel")
        self.assertEqual(result_holder, [bytes([CtapError.ERR.KEEPALIVE_CANCEL])])

    def test_blue_team_bridge_channel_auth_short_frames_payload_and_apdu_caps(self) -> None:
        from fido2.ctap import CtapError

        dev_a = self.bridge_mod.CTAPHIDDevice()
        dev_b = self.bridge_mod.CTAPHIDDevice()
        self.assertIsNot(dev_a.channels_to_state, dev_b.channels_to_state)
        self.assertIsNot(dev_a.allocated_channels, dev_b.allocated_channels)

        # 1. Short HID frames (< 6 and < 8 bytes) must not raise IndexError
        dev_a.process_hid_message([0x00, 0x01, 0x02], 0)
        dev_a.process_hid_message([0x00, 0x01, 0x02, 0x03, 0x04, 0x90], 0)
        self.assertEqual(dev_a.channels_to_state, {})

        # 2. Unallocated channel packet rejected with 0x0B without allocating RAM in channels_to_state
        unalloc_ch = b"\xaa\xbb\xcc\xdd"
        flood_pkt = b"\x00" + unalloc_ch + bytes([0x80 | 0x10, 0x01, 0x00]) + b"\x41" * 57
        dev_a.process_hid_message(list(flood_pkt), 0)
        self.assertEqual(dev_a.channels_to_state, {})
        self.assertEqual(dev_a.device.sent_inputs[-1][7], 0x0B)  # ERR_INVALID_CHANNEL

        # 3. Allocate a legitimate channel via INIT, then test oversized lc > 7609 -> 0x03
        dev_a.allocated_channels[unalloc_ch.hex()] = time.time()
        oversize_pkt = b"\x00" + unalloc_ch + bytes([0x80 | 0x10, 0x20, 0x00]) + b"\x00" * 57
        dev_a.process_hid_message(list(oversize_pkt), 0)
        self.assertEqual(dev_a.channels_to_state, {})
        self.assertEqual(dev_a.device.sent_inputs[-1][7], 0x03)  # ERR_INVALID_LEN

        # 4. Endless SW1=0x61 APDU response chaining must cap at 64 KiB and raise CtapError
        class EndlessChainConn:
            def connect(self, disposition=None) -> None:
                pass

            def disconnect(self) -> None:
                pass

            def transmit(self, data: list[int], protocol=None):
                raw = bytes(data)
                if raw[:4] == b"\x00\xa4\x04\x00":
                    return list(b"FIDO_2_0"), 0x90, 0x00
                if raw[:2] == b"\x80\x10" and len(raw) >= 6 and raw[5] == 0x04:
                    return [0x00], 0x90, 0x00
                return [0x42] * 256, 0x61, 0xFF

        bridge_pcsc = self.bridge_mod.PatchedCtapPcscDevice(EndlessChainConn(), "Rogue Reader")
        with self.assertRaises(CtapError):
            bridge_pcsc._chain_apdus(0x80, 0x10, 0x80, 0x00, b"\x02")

        keyring_pcsc = klib.PatchedCtapPcscDevice(EndlessChainConn(), "Rogue Reader")
        with self.assertRaises(CtapError):
            keyring_pcsc._chain_apdus(0x80, 0x10, 0x80, 0x00, b"\x02")


class TestBlueTeamKeyringHardening(unittest.TestCase):
    def test_symlink_rejection_locale_sanitization_and_large_state_scan(self) -> None:
        import json

        current_user = pwd.getpwuid(os.getuid()).pw_name
        pam_mod_so = os.path.join(PROJECT_DIR, "pam_fido2_keyring.so")

        with tempfile.TemporaryDirectory(prefix="fido2-bt-") as tmpdir:
            real_json = os.path.join(tmpdir, "target.json")
            with open(real_json, "w", encoding="utf-8") as f:
                f.write(json.dumps({"version": 1, "user": current_user}) + "\n")

            state_dir = os.path.join(tmpdir, "state")
            os.makedirs(state_dir, mode=0o700, exist_ok=True)
            sym_path = os.path.join(state_dir, f"{current_user}.json")
            os.symlink(real_json, sym_path)

            # Python load_enrolled_state refuses symlinked state file
            with self.assertRaises(klib.VerificationError):
                klib.load_enrolled_state(current_user, state_dir=state_dir)

            # Replace symlink with > 75 KiB regular state file placing "auth_mode": "touch" past 70 KiB
            os.unlink(sym_path)
            padding = "x" * 72000
            with open(sym_path, "w", encoding="utf-8") as f:
                f.write(
                    '{"version": 1, "pad": "'
                    + padding
                    + '", "credentials": [{"auth_mode": "touch"}]}\n'
                )

            env_capture = os.path.join(tmpdir, "helper_env.txt")
            helper_path = os.path.join(tmpdir, "bt-helper.py")
            with open(helper_path, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/python3\n"
                    "import os, sys\n"
                    f"open({env_capture!r}, 'w', encoding='utf-8').write(os.environ.get('LANG', '') + '|' + ' '.join(sys.argv[1:]))\n"
                    "if '--non-interactive' in sys.argv:\n"
                    "    sys.stdout.buffer.write(b'LargeScanSecret!')\n"
                    "    sys.exit(0)\n"
                    "sys.exit(10)\n"
                )
            os.chmod(helper_path, 0o755)

            with open(os.path.join(tmpdir, "gdm-bt"), "w", encoding="utf-8") as f:
                f.write(
                    f"#%PAM-1.0\n"
                    f"auth required {pam_mod_so} skip_pcsc helper={helper_path} state_dir={state_dir}\n"
                    f"account required pam_permit.so\n"
                )

            # Run PAM with malicious LANG containing shell/newline metacharacters
            libpam = ctypes.CDLL("libpam.so.0")
            conv_type = ctypes.CFUNCTYPE(
                ctypes.c_int,
                ctypes.c_int,
                ctypes.POINTER(ctypes.POINTER(_PamMessage)),
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.c_void_p,
            )

            def _conv(_n, _m, resp_out, _app):
                resp_out[0] = None
                return 0

            cb = conv_type(_conv)
            conv = _PamConv(cb, None)
            pamh = ctypes.c_void_p()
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
            libpam.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
            libpam.pam_end.restype = ctypes.c_int

            rc = libpam.pam_start_confdir(
                b"gdm-bt",
                current_user.encode("utf-8"),
                ctypes.byref(conv),
                tmpdir.encode("utf-8"),
                ctypes.byref(pamh),
            )
            self.assertEqual(rc, 0)
            libpam.pam_putenv(pamh, b"LANG=evil$(id);foo")
            auth_rc = libpam.pam_authenticate(pamh, 0)
            libpam.pam_end(pamh, auth_rc)

            self.assertEqual(auth_rc, 0)
            with open(env_capture, "r", encoding="utf-8") as f:
                captured = f.read()
            lang_val, argv_val = captured.split("|", 1)
            self.assertEqual(lang_val, "C.UTF-8")
            self.assertIn("--non-interactive", argv_val)


if __name__ == "__main__":
    unittest.main()
