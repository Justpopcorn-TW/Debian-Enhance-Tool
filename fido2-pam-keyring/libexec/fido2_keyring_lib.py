#!/usr/bin/python3 -sP
"""Core PC/SC FIDO2 CTAP2 hmac-secret key-wrapping & verification library."""

from __future__ import annotations

import base64
import binascii
import contextlib
import dataclasses
import hashlib
import hmac
import json
import os
import pwd
import re
import socket
import struct
import tempfile
import time
from datetime import datetime
from threading import Event
from typing import Any, Iterator, Mapping, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from fido2.cose import CoseKey, ES256, EdDSA
from fido2.ctap import CtapError, STATUS
from fido2.ctap2.base import AttestationResponse, AuthenticatorData, Ctap2, args as ctap_args
from fido2.ctap2.pin import ClientPin
from fido2.pcsc import CtapPcscDevice, SW_SUCCESS, SW_UPDATE
from fido2.webauthn import AttestedCredentialData

try:
    from smartcard.pcsc.PCSCContext import PCSCContext
    from smartcard.scard import SCARD_LEAVE_CARD, SCardReleaseContext
except Exception:  # pragma: no cover
    PCSCContext = None
    SCARD_LEAVE_CARD = None
    SCardReleaseContext = None


DEFAULT_STATE_DIR = "/etc/fido2-keyring"
DEFAULT_U2F_KEYS_PATH = "/etc/Yubico/u2f_keys"
HKDF_INFO = b"fido2-pam-keyring-wrap-v1"
STATE_SCHEMA_VERSION = 1

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$")


class Fido2KeyringError(Exception):
    """Base error for FIDO2 PAM keyring operations."""


class NoSmartcardError(Fido2KeyringError):
    """Raised when no PC/SC FIDO2 smartcard is present."""


class NotEnrolledError(Fido2KeyringError):
    """Raised when the user does not have an enrolled state file."""


class PinInvalidError(Fido2KeyringError):
    """Raised when the FIDO2 card PIN is wrong."""

    def __init__(self, retries_remaining: Optional[int] = None) -> None:
        self.retries_remaining = retries_remaining
        msg = (
            f"Incorrect FIDO2 PIN (retries remaining: {retries_remaining})"
            if retries_remaining is not None
            else "Incorrect FIDO2 PIN"
        )
        super().__init__(msg)


class PinBlockedError(Fido2KeyringError):
    """Raised when the FIDO2 card PIN or PIN auth is blocked."""


class HmacSecretMissingError(Fido2KeyringError):
    """Raised when an assertion succeeds without returning hmac-secret output."""


class VerificationError(Fido2KeyringError):
    """Raised when cryptographic signature, flags, counter, or AEAD unwrap fails."""


@dataclasses.dataclass(frozen=True)
class LocalizedMessages:
    locale_kind: str  # "zh_hant", "zh_hans", "en"
    wrong_pin_with_retries: str
    wrong_pin_generic: str
    pin_blocked: str

    @classmethod
    def for_locale(cls, locale_str: str) -> "LocalizedMessages":
        norm = locale_str.split(".", 1)[0].split("@", 1)[0].lower().replace("-", "_")
        if norm.startswith(("zh_tw", "zh_hk", "zh_mo", "zh_hant")):
            return cls(
                locale_kind="zh_hant",
                wrong_pin_with_retries="通行密鑰 PIN 碼錯誤（剩餘重試次數：{retries}）。",
                wrong_pin_generic="通行密鑰 PIN 碼錯誤。",
                pin_blocked="通行密鑰 PIN 碼已被鎖定，自動改用系統密碼驗證。",
            )
        if norm.startswith(("zh_cn", "zh_sg", "zh_hans")) or norm == "zh":
            return cls(
                locale_kind="zh_hans",
                wrong_pin_with_retries="通行密钥 PIN 码错误（剩余重试次数：{retries}）。",
                wrong_pin_generic="通行密钥 PIN 码错误。",
                pin_blocked="通行密钥 PIN 码已被锁定，自动改用系统密码验证。",
            )
        return cls(
            locale_kind="en",
            wrong_pin_with_retries="Incorrect passkey PIN ({retries} retries remaining).",
            wrong_pin_generic="Incorrect passkey PIN.",
            pin_blocked="Passkey PIN is blocked; falling back to system password.",
        )

    def format_wrong_pin(self, retries: Optional[int]) -> str:
        if retries is not None:
            return self.wrong_pin_with_retries.format(retries=retries)
        return self.wrong_pin_generic


def detect_locale(env_lang: str = "") -> str:
    if env_lang:
        return env_lang
    for key in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    for path in ("/etc/locale.conf", "/etc/default/locale"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    s = line.strip()
                    if s.startswith("LANG="):
                        val = s.split("=", 1)[1].strip().strip("\"'")
                        if val:
                            return val
        except OSError:
            continue
    return "C.UTF-8"


def validate_username(username: str) -> None:
    if not username or ".." in username or not _USERNAME_RE.match(username):
        raise ValueError(f"Invalid username: {username!r}")


def get_real_hostname() -> str:
    host = socket.gethostname().strip()
    if not host or host == "sandbox":
        try:
            with open("/etc/hostname", "r", encoding="utf-8") as f:
                etc_host = f.read().strip()
            if etc_host:
                return etc_host
        except OSError:
            pass
    return host or "localhost"


def default_pam_origin() -> str:
    return f"pam://{get_real_hostname()}"


# PatchedCtapPcscDevice (_chain_apdus and _call_cbor) below is adapted from
# Yubico/python-fido2 (fido2/pcsc.py), BSD-2-Clause License:
#   Copyright (c) 2019 Yubico AB
#   Copyright (c) 2019 Oleg Moiseenko
# See ../THIRD_PARTY_LICENSES.md for the full BSD-2-Clause license text.
class PatchedCtapPcscDevice(CtapPcscDevice):
    """CtapPcscDevice with P1=0x00 fallback (SW=6A86), SW=6Cxx Le retry, and empty SW=9100 keepalive safety."""

    _cbor_p1: int = 0x80

    def connect(self) -> None:
        if SCARD_LEAVE_CARD is not None:
            try:
                self._conn.connect(disposition=SCARD_LEAVE_CARD)
            except TypeError:
                self._conn.connect()
        else:
            self._conn.connect()
        self._select()

    def _chain_apdus(
        self, cla: int, ins: int, p1: int, p2: int, data: bytes = b""
    ) -> tuple[bytes, int, int]:
        if self.use_ext_apdu:
            header = struct.pack("!BBBBBH", cla, ins, p1, p2, 0x00, len(data))
            return self.apdu_exchange(header + data)

        while len(data) > 250:
            to_send, data = data[:250], data[250:]
            header = struct.pack("!BBBBB", 0x10 | cla, ins, p1, p2, len(to_send))
            resp, sw1, sw2 = self.apdu_exchange(header + to_send)
            if (sw1, sw2) != SW_SUCCESS:
                return resp, sw1, sw2

        apdu = struct.pack("!BBBB", cla, ins, p1, p2)
        if data:
            apdu += struct.pack("!B", len(data)) + data
        resp, sw1, sw2 = self.apdu_exchange(apdu + b"\x00")
        if sw1 == 0x6C:
            resp, sw1, sw2 = self.apdu_exchange(apdu + struct.pack("!B", sw2))
        while sw1 == 0x61:
            get_resp = b"\x00\xc0\x00\x00" + struct.pack("!B", sw2)
            lres, sw1, sw2 = self.apdu_exchange(get_resp)
            if sw1 == 0x6C:
                lres, sw1, sw2 = self.apdu_exchange(b"\x00\xc0\x00\x00" + struct.pack("!B", sw2))
            resp += lres
        return resp, sw1, sw2

    def _call_cbor(
        self,
        data: bytes = b"",
        event: Optional[Event] = None,
        on_keepalive: Any = None,
    ) -> bytes:
        event = event or Event()
        resp, sw1, sw2 = self._chain_apdus(0x80, 0x10, self._cbor_p1, 0x00, data)
        if (sw1, sw2) == (0x6A, 0x86) and self._cbor_p1 == 0x80:
            self._cbor_p1 = 0x00
            resp, sw1, sw2 = self._chain_apdus(0x80, 0x10, 0x00, 0x00, data)

        last_ka = None
        while not event.is_set():
            while (sw1, sw2) == SW_UPDATE:
                if resp:
                    try:
                        ka_status = STATUS(resp[0])
                    except ValueError:
                        ka_status = None
                    if on_keepalive and ka_status is not None and last_ka != ka_status:
                        last_ka = ka_status
                        on_keepalive(ka_status)
                time.sleep(0.04)
                resp, sw1, sw2 = self._chain_apdus(0x80, 0x11, 0x00, 0x00)

            if (sw1, sw2) != SW_SUCCESS or not resp:
                raise CtapError(CtapError.ERR.OTHER)

            return resp

        raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)


def _release_pcsc_singleton() -> None:
    if PCSCContext is not None and SCardReleaseContext is not None:
        try:
            if PCSCContext.instance is not None:
                ctx = PCSCContext.instance
                if getattr(ctx, "hcontext", None) is not None:
                    SCardReleaseContext(ctx.hcontext)
                    ctx.hcontext = None
                PCSCContext.instance = None
        except Exception:
            pass


@contextlib.contextmanager
def open_fido2_pcsc_device(reader_filter: str = "") -> Iterator[tuple[PatchedCtapPcscDevice, str]]:
    """Open the first connected PC/SC FIDO2 smartcard directly via pcscd."""
    chosen: Optional[PatchedCtapPcscDevice] = None
    chosen_name = ""
    try:
        for dev in PatchedCtapPcscDevice.list_devices(reader_filter):
            if chosen is None:
                assert isinstance(dev, PatchedCtapPcscDevice)
                chosen = dev
                chosen_name = getattr(dev, "_name", "") or repr(dev)
            else:
                try:
                    dev.close()
                except Exception:
                    pass
        if chosen is None:
            raise NoSmartcardError("No PC/SC FIDO2 smartcard detected.")
        yield chosen, chosen_name
    finally:
        if chosen is not None:
            try:
                chosen.close()
            except Exception:
                pass
        _release_pcsc_singleton()


@dataclasses.dataclass(frozen=True)
class U2fKeyEntry:
    username: str
    cred_id: bytes
    cose_key: CoseKey
    cose_type: str
    options: str


def _b64_decode_flexible(s: str) -> bytes:
    s = s.strip()
    if "-" in s or "_" in s:
        pad = "=" * ((4 - len(s) % 4) % 4)
        return base64.urlsafe_b64decode(s + pad)
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s + pad, validate=False)


def _decode_u2f_pubkey(pubkey_str: str, cose_type: str) -> CoseKey:
    pubkey_str = pubkey_str.strip()
    ctype = cose_type.strip().lower()

    raw: Optional[bytes] = None
    if all(c in "0123456789abcdefABCDEF" for c in pubkey_str) and len(pubkey_str) in (64, 128, 130):
        try:
            raw = binascii.unhexlify(pubkey_str)
        except binascii.Error:
            raw = None
    if raw is None:
        raw = _b64_decode_flexible(pubkey_str)

    if ctype == "es256":
        if len(raw) == 65 and raw[0] == 0x04:
            raw_xy = raw[1:]
        elif len(raw) == 64:
            raw_xy = raw
        else:
            raise ValueError(f"Unexpected ES256 public key length: {len(raw)}")
        x_bytes = raw_xy[:32]
        y_bytes = raw_xy[32:64]
        # Validate point lies on SECP256R1
        ec.EllipticCurvePublicNumbers(
            int.from_bytes(x_bytes, "big"),
            int.from_bytes(y_bytes, "big"),
            ec.SECP256R1(),
        ).public_key()
        return ES256({1: 2, 3: ES256.ALGORITHM, -1: 1, -2: x_bytes, -3: y_bytes})

    if ctype == "eddsa":
        if len(raw) != 32:
            raise ValueError(f"Unexpected EdDSA public key length: {len(raw)}")
        ed25519.Ed25519PublicKey.from_public_bytes(raw)
        return EdDSA({1: 1, 3: EdDSA.ALGORITHM, -1: 6, -2: raw})

    raise ValueError(f"Unsupported pam_u2f COSE type: {cose_type!r}")


def parse_u2f_keys_line(line: str) -> list[U2fKeyEntry]:
    """Parse a single non-comment line from /etc/Yubico/u2f_keys."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or ":" not in stripped:
        return []
    parts = stripped.split(":")
    username = parts[0].strip()
    if not username:
        return []

    entries: list[U2fKeyEntry] = []
    for raw_entry in parts[1:]:
        raw_entry = raw_entry.strip()
        if not raw_entry:
            continue
        fields = raw_entry.split(",")
        if len(fields) == 2:
            cred_b64, pk_field = fields
            cose_type = "es256"
            options = "+presence"
        elif len(fields) >= 3:
            cred_b64 = fields[0]
            pk_field = fields[1]
            cose_type = fields[2].strip() or "es256"
            options = ",".join(fields[3:]).strip() if len(fields) > 3 else "+presence"
        else:
            continue

        cred_id = _b64_decode_flexible(cred_b64)
        cose_key = _decode_u2f_pubkey(pk_field, cose_type)
        entries.append(
            U2fKeyEntry(
                username=username,
                cred_id=cred_id,
                cose_key=cose_key,
                cose_type=cose_type.lower(),
                options=options,
            )
        )
    return entries


def load_user_u2f_keys(
    username: str,
    path: str = DEFAULT_U2F_KEYS_PATH,
) -> list[U2fKeyEntry]:
    if not os.path.isfile(path):
        return []
    results: list[U2fKeyEntry] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or ":" not in stripped:
                continue
            line_user = stripped.split(":", 1)[0].strip()
            if line_user != username:
                continue
            for entry in parse_u2f_keys_line(stripped):
                if entry.username == username:
                    results.append(entry)
    return results


def format_u2f_key_segment(
    cred_id: bytes,
    cose_key: Mapping[int, Any],
    options: str = "+presence+pin",
) -> str:
    """Format a single <cred_b64>,<pk_b64>,<cose_type>,<options> segment matching pamu2fcfg 1.4.0."""
    cred_b64 = base64.b64encode(cred_id).decode("ascii")
    alg = int(cose_key[3])
    if alg == ES256.ALGORITHM:
        x_bytes = bytes(cose_key[-2])
        y_bytes = bytes(cose_key[-3])
        if len(x_bytes) != 32 or len(y_bytes) != 32:
            raise ValueError("Invalid ES256 coordinate length")
        pk_b64 = base64.b64encode(x_bytes + y_bytes).decode("ascii")
        cose_type = "es256"
    elif alg == EdDSA.ALGORITHM:
        pk_raw = bytes(cose_key[-2])
        if len(pk_raw) != 32:
            raise ValueError("Invalid EdDSA public key length")
        pk_b64 = base64.b64encode(pk_raw).decode("ascii")
        cose_type = "eddsa"
    else:
        raise ValueError(f"Unsupported COSE algorithm for pam_u2f: {alg}")

    return f"{cred_b64},{pk_b64},{cose_type},{options}"


def format_u2f_keys_line(
    username: str,
    cred_id: bytes,
    cose_key: Mapping[int, Any],
    options: str = "+presence+pin",
) -> str:
    validate_username(username)
    seg = format_u2f_key_segment(cred_id, cose_key, options=options)
    return f"{username}:{seg}"


def update_u2f_keys_file(
    username: str,
    cred_id: bytes,
    cose_key: Mapping[int, Any],
    options: str = "+presence+pin",
    path: str = DEFAULT_U2F_KEYS_PATH,
    backup_dir: str = "/var/backups",
) -> Optional[str]:
    """Back up /etc/Yubico/u2f_keys and atomically set username's unified credential."""
    validate_username(username)
    new_line = format_u2f_keys_line(username, cred_id, cose_key, options=options)

    backup_path: Optional[str] = None
    existing_lines: list[str] = []
    if os.path.isfile(path):
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        os.makedirs(backup_dir, mode=0o700, exist_ok=True)
        backup_path = os.path.join(backup_dir, f"u2f_keys-pre-unify-{ts}")
        with open(path, "rb") as src:
            raw_old = src.read()
        fd_b = os.open(backup_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd_b, raw_old)
            os.fsync(fd_b)
        finally:
            os.close(fd_b)
        existing_lines = raw_old.decode("utf-8", errors="replace").splitlines()

    out_lines: list[str] = []
    replaced = False
    prefix = f"{username}:"
    for line in existing_lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and stripped.startswith(prefix):
            if not replaced:
                out_lines.append(new_line)
                replaced = True
        else:
            out_lines.append(line)
    if not replaced:
        out_lines.append(new_line)

    parent_dir = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent_dir, mode=0o755, exist_ok=True)
    payload = ("\n".join(out_lines) + "\n").encode("utf-8")
    _atomic_write_bytes(path, payload, mode=0o600)
    return backup_path


def _atomic_write_bytes(path: str, data: bytes, mode: int = 0o600) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=parent)
    try:
        os.fchmod(fd, mode)
        if os.geteuid() == 0:
            os.fchown(fd, 0, 0)
        view = memoryview(data)
        off = 0
        while off < len(data):
            off += os.write(fd, view[off:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def cose_key_to_json(cose_key: Mapping[int, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in cose_key.items():
        ks = str(int(k))
        if isinstance(v, (bytes, bytearray)):
            out[ks] = {"hex": bytes(v).hex()}
        else:
            out[ks] = v
    return out


def cose_key_from_json(data: Mapping[str, Any]) -> CoseKey:
    raw_map: dict[int, Any] = {}
    for k, v in data.items():
        ki = int(k)
        if isinstance(v, Mapping) and "hex" in v:
            raw_map[ki] = bytes.fromhex(str(v["hex"]))
        else:
            raw_map[ki] = v
    return CoseKey.parse(raw_map)


def build_aad(uid: int, username: str, rp_id: str, cred_id: bytes) -> bytes:
    validate_username(username)
    obj = {
        "cred_id": cred_id.hex(),
        "rp_id": rp_id,
        "uid": int(uid),
        "user": username,
        "v": STATE_SCHEMA_VERSION,
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def derive_wrapping_key(hmac_output: bytes, hkdf_salt: bytes) -> bytes:
    if len(hmac_output) != 32:
        raise ValueError(f"hmac_output must be 32 bytes, got {len(hmac_output)}")
    if len(hkdf_salt) != 32:
        raise ValueError(f"hkdf_salt must be 32 bytes, got {len(hkdf_salt)}")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hkdf_salt,
        info=HKDF_INFO,
    ).derive(hmac_output)


def wrap_passphrase(
    passphrase: bytes,
    hmac_output: bytes,
    uid: int,
    username: str,
    rp_id: str,
    cred_id: bytes,
    hkdf_salt: Optional[bytes] = None,
    nonce: Optional[bytes] = None,
) -> tuple[bytes, bytes, bytes]:
    if not passphrase:
        raise ValueError("Passphrase must not be empty")
    salt = hkdf_salt if hkdf_salt is not None else os.urandom(32)
    iv = nonce if nonce is not None else os.urandom(12)
    if len(iv) != 12:
        raise ValueError("AES-GCM nonce must be 12 bytes")
    key = derive_wrapping_key(hmac_output, salt)
    aad = build_aad(uid=uid, username=username, rp_id=rp_id, cred_id=cred_id)
    ciphertext = AESGCM(key).encrypt(iv, passphrase, aad)
    return salt, iv, ciphertext


def unwrap_passphrase(
    ciphertext: bytes,
    hmac_output: bytes,
    hkdf_salt: bytes,
    nonce: bytes,
    uid: int,
    username: str,
    rp_id: str,
    cred_id: bytes,
) -> bytes:
    key = derive_wrapping_key(hmac_output, hkdf_salt)
    aad = build_aad(uid=uid, username=username, rp_id=rp_id, cred_id=cred_id)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise VerificationError("AEAD tag/AAD verification failed when unwrapping passphrase") from exc


def verify_assertion_crypto(
    rp_id: str,
    client_data_hash: bytes,
    auth_data: AuthenticatorData,
    signature: bytes,
    cose_key: Mapping[int, Any],
    prev_sign_count: int = 0,
) -> int:
    expected_rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(auth_data.rp_id_hash, expected_rp_hash):
        raise VerificationError("RP ID hash mismatch in AuthenticatorData")

    if not (auth_data.flags & AuthenticatorData.FLAG.UP):
        raise VerificationError("AuthenticatorData missing UP (User Present) flag")

    if not (auth_data.flags & AuthenticatorData.FLAG.UV):
        raise VerificationError("AuthenticatorData missing UV (User Verified) flag")

    parsed_key = cose_key if isinstance(cose_key, CoseKey) else CoseKey.parse(cose_key)
    try:
        parsed_key.verify(bytes(auth_data) + client_data_hash, signature)
    except Exception as exc:
        raise VerificationError("Cryptographic assertion signature verification failed") from exc

    counter = int(auth_data.counter)
    if prev_sign_count > 0 and counter <= prev_sign_count:
        raise VerificationError(
            f"Signature counter rollback detected ({counter} <= {prev_sign_count})"
        )
    return max(prev_sign_count, counter)


def state_file_path(username: str, state_dir: str = DEFAULT_STATE_DIR) -> str:
    validate_username(username)
    return os.path.join(state_dir, f"{username}.json")


def load_enrolled_state(
    username: str,
    state_dir: str = DEFAULT_STATE_DIR,
) -> dict[str, Any]:
    path = state_file_path(username, state_dir=state_dir)
    if not os.path.isfile(path):
        raise NotEnrolledError(f"User {username!r} is not enrolled ({path} missing)")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or data.get("version") != STATE_SCHEMA_VERSION:
        raise VerificationError(f"Unsupported state schema in {path}")
    if data.get("user") != username:
        raise VerificationError("State file username mismatch")
    return data


def save_enrolled_state(
    username: str,
    state: Mapping[str, Any],
    state_dir: str = DEFAULT_STATE_DIR,
) -> str:
    path = state_file_path(username, state_dir=state_dir)
    payload = (json.dumps(dict(state), indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_bytes(path, payload, mode=0o600)
    return path


def update_sign_count_atomic(
    username: str,
    new_sign_count: int,
    state_dir: str = DEFAULT_STATE_DIR,
) -> None:
    state = load_enrolled_state(username, state_dir=state_dir)
    old_count = int(state.get("sign_count", 0))
    if new_sign_count > old_count:
        state["sign_count"] = int(new_sign_count)
        save_enrolled_state(username, state, state_dir=state_dir)


def _translate_pin_ctap_error(ctap: Ctap2, client_pin: ClientPin, exc: CtapError) -> Fido2KeyringError:
    if exc.code == CtapError.ERR.PIN_INVALID:
        retries: Optional[int] = None
        try:
            retries, _power = client_pin.get_pin_retries()
        except Exception:
            retries = None
        if retries == 0:
            return PinBlockedError("FIDO2 card PIN is now blocked (0 retries remaining)")
        return PinInvalidError(retries_remaining=retries)

    if exc.code in (
        CtapError.ERR.PIN_BLOCKED,
        CtapError.ERR.PIN_AUTH_BLOCKED,
        getattr(CtapError.ERR, "UV_BLOCKED", CtapError.ERR.PIN_BLOCKED),
    ):
        return PinBlockedError(f"FIDO2 card PIN blocked ({exc.code.name})")

    return Fido2KeyringError(f"CTAP2 error: {exc}")


def assert_and_extract_hmac_secret(
    ctap: Ctap2,
    rp_id: str,
    cred_id: bytes,
    cose_key: Mapping[int, Any],
    pin: str,
    hmac_salt: bytes,
    prev_sign_count: int = 0,
) -> tuple[bytes, int]:
    """Perform a single CTAP2 getAssertion with hmac-secret, verify COSE signature, and return (hmac_output, sign_count)."""
    if len(hmac_salt) != 32:
        raise ValueError("hmac_salt must be 32 bytes")

    extensions_supported = list(ctap.info.extensions or [])
    if "hmac-secret" not in extensions_supported:
        raise Fido2KeyringError("Smartcard does not advertise CTAP2 hmac-secret extension")

    client_pin = ClientPin(ctap)
    try:
        pin_token = client_pin.get_pin_token(
            pin,
            permissions=ClientPin.PERMISSION.GET_ASSERTION,
            permissions_rpid=rp_id,
        )
    except CtapError as exc:
        raise _translate_pin_ctap_error(ctap, client_pin, exc) from exc

    key_agreement, shared_secret = client_pin._get_shared_secret()
    salt_enc = client_pin.protocol.encrypt(shared_secret, hmac_salt)
    salt_auth = client_pin.protocol.authenticate(shared_secret, salt_enc)

    hmac_ext_req: dict[int, Any] = {
        1: key_agreement,
        2: salt_enc,
        3: salt_auth,
    }
    if "FIDO_2_1" in (ctap.info.versions or []) or client_pin.protocol.VERSION != 1:
        hmac_ext_req[4] = client_pin.protocol.VERSION

    client_data_hash = os.urandom(32)
    pin_uv_param = client_pin.protocol.authenticate(pin_token, client_data_hash)

    try:
        assertion = ctap.get_assertion(
            rp_id,
            client_data_hash,
            allow_list=[{"type": "public-key", "id": cred_id}],
            extensions={"hmac-secret": hmac_ext_req},
            pin_uv_param=pin_uv_param,
            pin_uv_protocol=client_pin.protocol.VERSION,
        )
    except (IndexError, ValueError) as exc:
        raise HmacSecretMissingError(
            f"Credential returned malformed/empty hmac-secret extension CBOR ({exc})"
        ) from exc
    except CtapError as exc:
        if exc.code in (
            getattr(CtapError.ERR, "UNSUPPORTED_EXTENSION", None),
            getattr(CtapError.ERR, "INVALID_OPTION", None),
        ):
            raise HmacSecretMissingError(
                f"Credential rejected hmac-secret extension ({exc.code.name})"
            ) from exc
        raise _translate_pin_ctap_error(ctap, client_pin, exc) from exc

    new_count = verify_assertion_crypto(
        rp_id=rp_id,
        client_data_hash=client_data_hash,
        auth_data=assertion.auth_data,
        signature=assertion.signature,
        cose_key=cose_key,
        prev_sign_count=prev_sign_count,
    )

    ext_outputs = assertion.auth_data.extensions or {}
    enc_output = ext_outputs.get("hmac-secret")
    if not enc_output:
        raise HmacSecretMissingError(
            "Authenticator omitted hmac-secret output for this credential"
        )

    hmac_output = client_pin.protocol.decrypt(shared_secret, bytes(enc_output))
    if len(hmac_output) != 32:
        raise VerificationError(f"Unexpected decrypted hmac-secret length: {len(hmac_output)}")

    return hmac_output, new_count


def create_unified_hmac_credential(
    ctap: Ctap2,
    rp_id: str,
    username: str,
    pin: str,
    cose_alg: int = ES256.ALGORITHM,
) -> tuple[bytes, CoseKey]:
    """Create one non-resident FIDO2 credential with hmac-secret enabled for rp_id."""
    validate_username(username)
    client_pin = ClientPin(ctap)
    try:
        pin_token = client_pin.get_pin_token(
            pin,
            permissions=ClientPin.PERMISSION.MAKE_CREDENTIAL,
            permissions_rpid=rp_id,
        )
    except CtapError as exc:
        raise _translate_pin_ctap_error(ctap, client_pin, exc) from exc

    client_data_hash = os.urandom(32)
    pin_uv_param = client_pin.protocol.authenticate(pin_token, client_data_hash)

    options = {"rk": False} if "rk" in (ctap.info.options or {}) else None
    try:
        raw_resp = ctap.send_cbor(
            Ctap2.CMD.MAKE_CREDENTIAL,
            ctap_args(
                client_data_hash,
                {"id": rp_id, "name": rp_id},
                {
                    "id": os.urandom(32),
                    "name": username,
                    "displayName": username,
                },
                [{"type": "public-key", "alg": cose_alg}],
                None,
                {"hmac-secret": True},
                options,
                pin_uv_param,
                client_pin.protocol.VERSION,
                None,
            ),
        )
    except CtapError as exc:
        raise _translate_pin_ctap_error(ctap, client_pin, exc) from exc

    try:
        att = AttestationResponse.from_dict(raw_resp)
        raw_rp_hash = att.auth_data.rp_id_hash
        raw_flags = int(att.auth_data.flags)
        if att.auth_data.credential_data is None:
            raise VerificationError("makeCredential response missing attested credential data")
        cred_id = bytes(att.auth_data.credential_data.credential_id)
        pub_key = att.auth_data.credential_data.public_key
    except (IndexError, ValueError):
        auth_bytes = bytes(raw_resp[2])
        if len(auth_bytes) < 55:
            raise VerificationError("Truncated authData in makeCredential response")
        raw_rp_hash = auth_bytes[:32]
        raw_flags = auth_bytes[32]
        if not (raw_flags & int(AuthenticatorData.FLAG.AT)):
            raise VerificationError("makeCredential response missing AT flag")
        _aaguid, cred_id, pub_key, _rest = AttestedCredentialData._parse(auth_bytes[37:])

    expected_rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(raw_rp_hash, expected_rp_hash):
        raise VerificationError("makeCredential RP ID hash mismatch")
    if not (raw_flags & int(AuthenticatorData.FLAG.UP)):
        raise VerificationError("makeCredential missing UP flag")
    if not (raw_flags & int(AuthenticatorData.FLAG.UV)):
        raise VerificationError("makeCredential missing UV flag")

    return bytes(cred_id), pub_key


def verify_and_unwrap_for_user(
    username: str,
    pin: str,
    state_dir: str = DEFAULT_STATE_DIR,
) -> bytes:
    """Load user state, perform live PC/SC CTAP2 assertion + hmac-secret, update sign_count, and return unwrapped passphrase bytes."""
    validate_username(username)
    pw = pwd.getpwnam(username)
    if pw.pw_uid == 0:
        raise NotEnrolledError("root is excluded from FIDO2 keyring unlock")

    state = load_enrolled_state(username, state_dir=state_dir)
    expected_uid = int(state["uid"])
    if expected_uid != pw.pw_uid:
        raise VerificationError(f"UID mismatch: state has {expected_uid}, system has {pw.pw_uid}")

    rp_id = str(state["rp_id"])
    cred_id = bytes.fromhex(str(state["cred_id_hex"]))
    cose_key = cose_key_from_json(state["cose_public_key"])
    hmac_salt = bytes.fromhex(str(state["hmac_salt_hex"]))
    hkdf_salt = bytes.fromhex(str(state["hkdf_salt_hex"]))
    nonce = bytes.fromhex(str(state["nonce_hex"]))
    ciphertext = bytes.fromhex(str(state["ciphertext_hex"]))
    prev_sign_count = int(state.get("sign_count", 0))

    with open_fido2_pcsc_device() as (dev, _reader_name):
        ctap = Ctap2(dev)
        hmac_output, new_sign_count = assert_and_extract_hmac_secret(
            ctap=ctap,
            rp_id=rp_id,
            cred_id=cred_id,
            cose_key=cose_key,
            pin=pin,
            hmac_salt=hmac_salt,
            prev_sign_count=prev_sign_count,
        )

    plaintext = unwrap_passphrase(
        ciphertext=ciphertext,
        hmac_output=hmac_output,
        hkdf_salt=hkdf_salt,
        nonce=nonce,
        uid=pw.pw_uid,
        username=username,
        rp_id=rp_id,
        cred_id=cred_id,
    )

    if new_sign_count > prev_sign_count:
        try:
            update_sign_count_atomic(username, new_sign_count, state_dir=state_dir)
        except OSError:
            pass

    return plaintext
