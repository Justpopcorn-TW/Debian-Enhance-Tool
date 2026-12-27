#!/usr/bin/python3 -EsP
"""Core USB-HID & PC/SC FIDO2 CTAP2 hmac-secret key-wrapping & verification library."""

from __future__ import annotations

import base64
import binascii
import contextlib
import dataclasses
import errno
import hashlib
import hmac
import json
import os
import pwd
import re
import socket
import stat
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
from fido2.hid import CtapHidDevice, get_descriptor as get_hid_descriptor, open_connection as open_hid_connection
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
DEFAULT_HIDRAW_SYSFS = "/sys/class/hidraw"
HKDF_INFO = b"fido2-pam-keyring-wrap-v1"
STATE_SCHEMA_VERSION = 1

VIRTUAL_BRIDGE_VID = 0x9999
VIRTUAL_BRIDGE_PID = 0x9999
FIDO_USAGE_PAGE = 0xF1D0
FIDO_USAGE_CTAPHID = 0x01
MAX_APDU_RESP_LEN = 65536

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$")
_HIDRAW_NAME_RE = re.compile(r"^hidraw([0-9]+)$")
_HID_ID_RE = re.compile(r"^([0-9a-fA-F]+):([0-9a-fA-F]+):([0-9a-fA-F]+)$")
_VALID_AUTH_MODES = ("pin", "biometric", "touch")


class Fido2KeyringError(Exception):
    """Base error for FIDO2 PAM keyring operations."""


class NoSmartcardError(Fido2KeyringError):
    """Raised when no physical FIDO2 passkey (USB-HID or PC/SC) is present."""


NoPasskeyDeviceError = NoSmartcardError


class NotEnrolledError(Fido2KeyringError):
    """Raised when the user does not have an enrolled state file."""


class PinRequiredError(Fido2KeyringError):
    """Raised when non-interactive verification requires a FIDO2 PIN."""


class PinInvalidError(Fido2KeyringError):
    """Raised when the FIDO2 passkey PIN is wrong."""

    def __init__(self, retries_remaining: Optional[int] = None) -> None:
        self.retries_remaining = retries_remaining
        msg = (
            f"Incorrect FIDO2 PIN (retries remaining: {retries_remaining})"
            if retries_remaining is not None
            else "Incorrect FIDO2 PIN"
        )
        super().__init__(msg)


class PinBlockedError(Fido2KeyringError):
    """Raised when the FIDO2 passkey PIN or PIN auth is blocked."""


class UvInvalidError(Fido2KeyringError):
    """Raised when built-in FIDO2 biometric/UV verification fails."""

    def __init__(self, retries_remaining: Optional[int] = None) -> None:
        self.retries_remaining = retries_remaining
        msg = (
            f"FIDO2 biometric/UV verification failed (retries remaining: {retries_remaining})"
            if retries_remaining is not None
            else "FIDO2 biometric/UV verification failed"
        )
        super().__init__(msg)


class UvBlockedError(Fido2KeyringError):
    """Raised when built-in FIDO2 biometric/UV verification is blocked."""


class NoMatchingCredentialError(Fido2KeyringError):
    """Raised when an authenticator reports ERR.NO_CREDENTIALS for an assertion."""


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


def parse_fido_hid_report_descriptor(desc: bytes) -> bool:
    """Parse a USB HID 1.11 §6.2.2.2 report descriptor for Usage Page 0xF1D0 + Usage 0x01."""
    if not desc:
        return False

    short_sizes = (0, 1, 2, 4)
    current_usage_page = 0
    seen_local_usage_01 = False
    i = 0
    n = len(desc)

    while i < n:
        prefix = desc[i]
        if prefix == 0xFE:
            if i + 3 > n:
                return False
            data_len = desc[i + 1]
            if i + 3 + data_len > n:
                return False
            i += 3 + data_len
            continue

        data_len = short_sizes[prefix & 0x03]
        if i + 1 + data_len > n:
            return False

        b_type = (prefix >> 2) & 0x03
        b_tag = (prefix >> 4) & 0x0F
        val = int.from_bytes(desc[i + 1 : i + 1 + data_len], "little") if data_len else 0

        if b_type == 1 and b_tag == 0:
            current_usage_page = val
            if current_usage_page == FIDO_USAGE_PAGE and seen_local_usage_01:
                return True
        elif b_type == 2 and b_tag == 0:
            if data_len == 4:
                ext_page = (val >> 16) & 0xFFFF
                ext_usage = val & 0xFFFF
                if ext_page == FIDO_USAGE_PAGE and ext_usage == FIDO_USAGE_CTAPHID:
                    return True
            elif val == FIDO_USAGE_CTAPHID:
                if current_usage_page == FIDO_USAGE_PAGE:
                    return True
                seen_local_usage_01 = True
        elif b_type == 0:
            seen_local_usage_01 = False

        i += 1 + data_len

    return False


def list_physical_fido_hid_descriptors(
    hidraw_sysfs: str = DEFAULT_HIDRAW_SYSFS,
) -> list[dict[str, Any]]:
    """Scan sysfs for physical USB-HID FIDO2 devices, excluding the 0x9999:0x9999 virtual bridge."""
    sysfs_root = hidraw_sysfs or DEFAULT_HIDRAW_SYSFS
    if not os.path.isdir(sysfs_root):
        return []

    try:
        raw_names = os.listdir(sysfs_root)
    except OSError:
        return []

    candidates: list[tuple[int, str]] = []
    for name in raw_names:
        m = _HIDRAW_NAME_RE.match(name)
        if m:
            candidates.append((int(m.group(1)), name))
    candidates.sort(key=lambda item: item[0])

    results: list[dict[str, Any]] = []
    for _idx, name in candidates:
        dev_dir = os.path.join(sysfs_root, name, "device")
        uevent_path = os.path.join(dev_dir, "uevent")
        rdesc_path = os.path.join(dev_dir, "report_descriptor")

        try:
            with open(uevent_path, "r", encoding="utf-8", errors="replace") as uf:
                uevent_text = uf.read(4096)
        except OSError:
            continue

        vid: Optional[int] = None
        pid: Optional[int] = None
        hid_name = ""
        for line in uevent_text.splitlines():
            if line.startswith("HID_ID="):
                m_id = _HID_ID_RE.match(line[7:].strip())
                if m_id:
                    vid = int(m_id.group(2), 16)
                    pid = int(m_id.group(3), 16)
            elif line.startswith("HID_NAME="):
                hid_name = line[9:].strip()

        if vid is None or pid is None:
            continue
        if vid == VIRTUAL_BRIDGE_VID and pid == VIRTUAL_BRIDGE_PID:
            continue

        try:
            with open(rdesc_path, "rb") as rf:
                rdesc = rf.read(4096)
        except OSError:
            continue

        if not parse_fido_hid_report_descriptor(rdesc):
            continue

        results.append(
            {
                "hidraw": name,
                "dev_path": f"/dev/{name}",
                "vid": vid,
                "pid": pid,
                "name": hid_name or f"USB FIDO2 Key ({vid:04x}:{pid:04x})",
            }
        )

    return results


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
            if len(resp) + len(lres) > MAX_APDU_RESP_LEN:
                raise CtapError(CtapError.ERR.OTHER)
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
                if event.is_set():
                    raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)
                if resp:
                    try:
                        ka_status = STATUS(resp[0])
                    except ValueError:
                        ka_status = None
                    if on_keepalive and ka_status is not None and last_ka != ka_status:
                        last_ka = ka_status
                        on_keepalive(ka_status)
                time.sleep(0.04)
                if event.is_set():
                    raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)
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


def _close_device_quietly(dev: Any) -> None:
    if dev is not None and hasattr(dev, "close"):
        try:
            dev.close()
        except Exception:
            pass


def list_fido2_devices(
    reader_filter: str = "",
    hidraw_sysfs: str = DEFAULT_HIDRAW_SYSFS,
) -> list[tuple[Any, str, str]]:
    """Enumerate physical FIDO2 authenticators across USB-HID and PC/SC as (dev, display_name, transport)."""
    results: list[tuple[Any, str, str]] = []
    filt = reader_filter.strip().lower()

    for info in list_physical_fido_hid_descriptors(hidraw_sysfs=hidraw_sysfs):
        if (info["vid"], info["pid"]) == (VIRTUAL_BRIDGE_VID, VIRTUAL_BRIDGE_PID):
            continue
        dev_path = str(info["dev_path"])
        try:
            desc = get_hid_descriptor(dev_path)
            if (desc.vid, desc.pid) == (VIRTUAL_BRIDGE_VID, VIRTUAL_BRIDGE_PID):
                continue
            display_name = (
                getattr(desc, "product_name", None)
                or info["name"]
                or f"USB FIDO2 Key ({desc.vid:04x}:{desc.pid:04x})"
            )
            if filt and (
                filt not in display_name.lower()
                and filt not in dev_path.lower()
                and filt != str(info["hidraw"]).lower()
            ):
                continue
            conn = open_hid_connection(desc)
            try:
                hid_dev = CtapHidDevice(desc, conn)
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                raise
            results.append((hid_dev, f"{display_name} ({dev_path})", "usb"))
        except Exception:
            continue

    try:
        for pcsc_dev in PatchedCtapPcscDevice.list_devices(reader_filter):
            pcsc_name = getattr(pcsc_dev, "_name", "") or repr(pcsc_dev)
            results.append((pcsc_dev, pcsc_name, "pcsc"))
    except Exception:
        pass

    return results


def _probe_device_matching_cred_ids(
    ctap: Ctap2,
    rp_id: str,
    cred_ids: list[bytes],
) -> Optional[list[bytes]]:
    """
    Use CTAP2 silent getAssertion (options={'up': False}) to check if device holds any cred_ids.

    Returns:
      - [] if authenticator explicitly responds ERR.NO_CREDENTIALS (definitely no match).
      - [matched_id] if silent getAssertion succeeded and identified a specific credential.
      - None if authenticator holds a credential or does not support silent up=False probing.
    """
    if not cred_ids or not rp_id:
        return None
    try:
        assertion = ctap.get_assertion(
            rp_id,
            b"\x00" * 32,
            allow_list=[{"type": "public-key", "id": cid} for cid in cred_ids],
            options={"up": False},
        )
        cred_map = getattr(assertion, "credential", None)
        if isinstance(cred_map, Mapping) and isinstance(cred_map.get("id"), (bytes, bytearray)):
            matched = bytes(cred_map["id"])
            if matched in cred_ids:
                return [matched]
        return list(cred_ids)
    except CtapError as exc:
        if exc.code == CtapError.ERR.NO_CREDENTIALS:
            return []
        return None
    except Exception:
        return None


@contextlib.contextmanager
def open_fido2_device(
    reader_filter: str = "",
    hidraw_sysfs: str = DEFAULT_HIDRAW_SYSFS,
    allow_cred_ids: Optional[list[bytes]] = None,
    rp_id: str = "",
) -> Iterator[tuple[Any, str, str]]:
    """Open a physical USB-HID or PC/SC FIDO2 passkey, auto-selecting matching device if multiple are attached."""
    devices = list_fido2_devices(reader_filter=reader_filter, hidraw_sysfs=hidraw_sysfs)
    if not devices:
        _release_pcsc_singleton()
        raise NoSmartcardError("No physical FIDO2 passkey detected.")

    chosen_idx = 0
    if len(devices) > 1 and allow_cred_ids and rp_id:
        definite_idx: Optional[int] = None
        fallback_idx: Optional[int] = None
        for idx, (dev, _name, _transport) in enumerate(devices):
            try:
                ctap = Ctap2(dev)
            except Exception:
                continue
            probe = _probe_device_matching_cred_ids(ctap, rp_id, allow_cred_ids)
            if probe == []:
                continue
            if probe is not None and len(probe) > 0:
                definite_idx = idx
                break
            if fallback_idx is None:
                fallback_idx = idx

        if definite_idx is not None:
            chosen_idx = definite_idx
        elif fallback_idx is not None:
            chosen_idx = fallback_idx

    chosen_dev, chosen_name, chosen_transport = devices[chosen_idx]
    for idx, (dev, _name, _transport) in enumerate(devices):
        if idx != chosen_idx:
            _close_device_quietly(dev)

    try:
        yield chosen_dev, chosen_name, chosen_transport
    finally:
        _close_device_quietly(chosen_dev)
        _release_pcsc_singleton()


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
                _close_device_quietly(dev)
        if chosen is None:
            raise NoSmartcardError("No PC/SC FIDO2 smartcard detected.")
        yield chosen, chosen_name
    finally:
        _close_device_quietly(chosen)
        _release_pcsc_singleton()


def get_authenticator_capabilities(ctap: Ctap2) -> dict[str, Any]:
    """Inspect CTAP2 getInfo capabilities, PIN/UV retry counters, and preferred auth_mode."""
    info = ctap.info
    versions = list(info.versions or [])
    extensions = list(info.extensions or [])
    options = dict(info.options or {})
    hmac_secret = "hmac-secret" in extensions
    client_pin_supported = "clientPin" in options
    client_pin_set = bool(options.get("clientPin"))
    uv_supported = "uv" in options
    uv_configured = bool(options.get("uv"))
    pin_uv_token_supported = ClientPin.is_token_supported(info)
    min_pin_length = max(4, int(getattr(info, "min_pin_length", 4) or 4))

    pin_retries: Optional[int] = None
    uv_retries: Optional[int] = None
    if getattr(info, "pin_uv_protocols", None):
        try:
            cp = ClientPin(ctap)
            if client_pin_set:
                try:
                    pin_retries, _ = cp.get_pin_retries()
                except Exception:
                    pin_retries = None
            if uv_configured and pin_uv_token_supported:
                try:
                    uv_retries = cp.get_uv_retries()
                except Exception:
                    uv_retries = None
        except Exception:
            pass

    if uv_configured and pin_uv_token_supported:
        preferred_auth_mode = "biometric"
    elif client_pin_set:
        preferred_auth_mode = "pin"
    else:
        preferred_auth_mode = "touch"

    return {
        "versions": versions,
        "extensions": extensions,
        "options": options,
        "hmac_secret": hmac_secret,
        "client_pin_supported": client_pin_supported,
        "client_pin_set": client_pin_set,
        "uv_supported": uv_supported,
        "uv_configured": uv_configured,
        "pin_uv_token_supported": pin_uv_token_supported,
        "min_pin_length": min_pin_length,
        "pin_retries": pin_retries,
        "uv_retries": uv_retries,
        "preferred_auth_mode": preferred_auth_mode,
    }


def u2f_options_for_auth_mode(auth_mode: str) -> str:
    """Return the pam_u2f options string matching auth_mode."""
    mode = auth_mode.strip().lower()
    if mode == "pin":
        return "+presence+pin"
    if mode == "biometric":
        return "+presence+verification"
    if mode == "touch":
        return "+presence"
    raise ValueError(f"Unsupported auth_mode: {auth_mode!r}")


def set_or_change_fido2_pin(ctap: Ctap2, new_pin: str, current_pin: str = "") -> None:
    """Set an initial FIDO2 PIN or change an existing FIDO2 PIN with CTAP2 length validation."""
    min_len = max(4, int(getattr(ctap.info, "min_pin_length", 4) or 4))
    if len(new_pin) < min_len:
        raise ValueError(f"FIDO2 PIN must be at least {min_len} characters")
    if len(new_pin.encode("utf-8")) > 63:
        raise ValueError("FIDO2 PIN must not exceed 63 UTF-8 bytes")

    client_pin = ClientPin(ctap)
    try:
        if current_pin:
            client_pin.change_pin(current_pin, new_pin)
        else:
            client_pin.set_pin(new_pin)
    except CtapError as exc:
        raise _translate_pin_ctap_error(ctap, client_pin, exc) from exc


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
    append: bool = False,
    replace_cred_id: Optional[bytes] = None,
) -> Optional[str]:
    """Back up /etc/Yubico/u2f_keys and atomically update or append username's credential."""
    validate_username(username)
    new_seg = format_u2f_key_segment(cred_id, cose_key, options=options)

    backup_path: Optional[str] = None
    existing_lines: list[str] = []
    if os.path.isfile(path):
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        os.makedirs(backup_dir, mode=0o700, exist_ok=True)
        backup_path = os.path.join(backup_dir, f"u2f_keys-pre-unify-{ts}")
        with open(path, "rb") as src:
            raw_old = src.read()
        b_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_TRUNC
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd_b = os.open(backup_path, b_flags, 0o600)
        try:
            os.fchmod(fd_b, 0o600)
            if os.geteuid() == 0:
                os.fchown(fd_b, 0, 0)
            view = memoryview(raw_old)
            off = 0
            while off < len(raw_old):
                off += os.write(fd_b, view[off:])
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
                if append:
                    kept_segs: list[str] = []
                    replaced_in_place = False
                    for entry in parse_u2f_keys_line(stripped):
                        if entry.cred_id == cred_id or (
                            replace_cred_id is not None and entry.cred_id == replace_cred_id
                        ):
                            if not replaced_in_place:
                                kept_segs.append(new_seg)
                                replaced_in_place = True
                        else:
                            kept_segs.append(
                                format_u2f_key_segment(
                                    entry.cred_id, entry.cose_key, options=entry.options
                                )
                            )
                    if not replaced_in_place:
                        kept_segs.append(new_seg)
                    out_lines.append(f"{username}:" + ":".join(kept_segs))
                else:
                    out_lines.append(f"{username}:{new_seg}")
                replaced = True
        else:
            out_lines.append(line)
    if not replaced:
        out_lines.append(f"{username}:{new_seg}")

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
    require_uv: bool = True,
) -> int:
    expected_rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(auth_data.rp_id_hash, expected_rp_hash):
        raise VerificationError("RP ID hash mismatch in AuthenticatorData")

    if not (auth_data.flags & AuthenticatorData.FLAG.UP):
        raise VerificationError("AuthenticatorData missing UP (User Present) flag")

    if require_uv and not (auth_data.flags & AuthenticatorData.FLAG.UV):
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
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise VerificationError(f"Refusing symlinked state file: {path}") from exc
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            raise NotEnrolledError(f"User {username!r} is not enrolled ({path} missing)") from exc
        raise VerificationError(f"Cannot open state file {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VerificationError(f"Refusing non-regular state file: {path}")
        if os.geteuid() == 0 and os.path.abspath(state_dir) == os.path.abspath(DEFAULT_STATE_DIR):
            if st.st_uid != 0 or (st.st_mode & 0o077) != 0:
                raise VerificationError(f"Unsafe ownership or permissions on state file: {path}")
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            fd = -1
            data = json.load(f)
    finally:
        if fd >= 0:
            os.close(fd)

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


def _normalize_credential_entry(raw: Mapping[str, Any]) -> dict[str, Any]:
    auth_mode = str(raw.get("auth_mode") or "pin").strip().lower()
    if auth_mode not in _VALID_AUTH_MODES:
        auth_mode = "pin"
    out = dict(raw)
    out["cred_id_hex"] = bytes.fromhex(str(raw["cred_id_hex"])).hex()
    cose_pk = raw["cose_public_key"]
    out["cose_public_key"] = dict(cose_pk) if isinstance(cose_pk, Mapping) else cose_pk
    out["hmac_salt_hex"] = bytes.fromhex(str(raw["hmac_salt_hex"])).hex()
    out["hkdf_salt_hex"] = bytes.fromhex(str(raw["hkdf_salt_hex"])).hex()
    out["nonce_hex"] = bytes.fromhex(str(raw["nonce_hex"])).hex()
    out["ciphertext_hex"] = bytes.fromhex(str(raw["ciphertext_hex"])).hex()
    out["sign_count"] = int(raw.get("sign_count", 0) or 0)
    out["auth_mode"] = auth_mode
    out["credential_source"] = str(raw.get("credential_source") or "")
    out["enrolled_at"] = str(raw.get("enrolled_at") or "")
    return out


def get_state_credentials(state: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return normalized list of enrolled credentials from either v1 single-cred or multi-cred state."""
    raw_creds = state.get("credentials")
    if isinstance(raw_creds, list) and len(raw_creds) > 0:
        return [_normalize_credential_entry(item) for item in raw_creds if isinstance(item, Mapping)]
    if "cred_id_hex" in state:
        return [
            _normalize_credential_entry(
                {
                    "cred_id_hex": state["cred_id_hex"],
                    "cose_public_key": state["cose_public_key"],
                    "hmac_salt_hex": state["hmac_salt_hex"],
                    "hkdf_salt_hex": state["hkdf_salt_hex"],
                    "nonce_hex": state["nonce_hex"],
                    "ciphertext_hex": state["ciphertext_hex"],
                    "sign_count": state.get("sign_count", 0),
                    "auth_mode": state.get("auth_mode", "pin"),
                    "credential_source": state.get("credential_source", ""),
                    "enrolled_at": state.get("enrolled_at", ""),
                }
            )
        ]
    return []


def _build_mirrored_state(
    username: str,
    uid: int,
    rp_id: str,
    creds: list[dict[str, Any]],
) -> dict[str, Any]:
    if not creds:
        raise ValueError("Cannot build enrolled state with an empty credential list")
    primary = creds[0]
    return {
        "version": STATE_SCHEMA_VERSION,
        "user": username,
        "uid": int(uid),
        "rp_id": rp_id,
        "cred_id_hex": primary["cred_id_hex"],
        "cose_public_key": primary["cose_public_key"],
        "hmac_salt_hex": primary["hmac_salt_hex"],
        "hkdf_salt_hex": primary["hkdf_salt_hex"],
        "nonce_hex": primary["nonce_hex"],
        "ciphertext_hex": primary["ciphertext_hex"],
        "sign_count": int(primary.get("sign_count", 0)),
        "auth_mode": str(primary.get("auth_mode", "pin")),
        "credential_source": str(primary.get("credential_source", "")),
        "enrolled_at": str(primary.get("enrolled_at", "")),
        "credentials": creds,
    }


def upsert_state_credential(
    username: str,
    uid: int,
    rp_id: str,
    cred_entry: Mapping[str, Any],
    state_dir: str = DEFAULT_STATE_DIR,
    replace_cred_id_hex: Optional[str] = None,
) -> str:
    """Insert or update a credential entry in user's state file, mirroring credentials[0] to v1 keys."""
    validate_username(username)
    norm_entry = _normalize_credential_entry(cred_entry)

    try:
        existing_state = load_enrolled_state(username, state_dir=state_dir)
        creds = get_state_credentials(existing_state)
    except NotEnrolledError:
        creds = []

    match_ids = {norm_entry["cred_id_hex"]}
    if replace_cred_id_hex:
        match_ids.add(bytes.fromhex(replace_cred_id_hex.strip()).hex())

    updated: list[dict[str, Any]] = []
    inserted = False
    for item in creds:
        if item["cred_id_hex"] in match_ids:
            if not inserted:
                updated.append(norm_entry)
                inserted = True
        else:
            updated.append(item)
    if not inserted:
        updated.append(norm_entry)

    state_obj = _build_mirrored_state(username=username, uid=uid, rp_id=rp_id, creds=updated)
    return save_enrolled_state(username, state_obj, state_dir=state_dir)


def remove_state_credential(
    username: str,
    cred_id_hex: str,
    state_dir: str = DEFAULT_STATE_DIR,
) -> bool:
    """Remove a specific credential from user's state file; unlink file if none remain."""
    validate_username(username)
    try:
        state = load_enrolled_state(username, state_dir=state_dir)
    except NotEnrolledError:
        return False

    try:
        target_hex = bytes.fromhex(cred_id_hex.strip()).hex()
    except ValueError:
        return False

    creds = get_state_credentials(state)
    remaining = [c for c in creds if c["cred_id_hex"] != target_hex]
    if len(remaining) == len(creds):
        return False

    path = state_file_path(username, state_dir=state_dir)
    if not remaining:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        return True

    state_obj = _build_mirrored_state(
        username=username,
        uid=int(state["uid"]),
        rp_id=str(state["rp_id"]),
        creds=remaining,
    )
    save_enrolled_state(username, state_obj, state_dir=state_dir)
    return True


def update_sign_count_atomic(
    username: str,
    new_sign_count: int,
    state_dir: str = DEFAULT_STATE_DIR,
    cred_id_hex: Optional[str] = None,
) -> None:
    state = load_enrolled_state(username, state_dir=state_dir)
    if isinstance(state.get("credentials"), list) and len(state["credentials"]) > 0:
        creds = get_state_credentials(state)
        target = bytes.fromhex(cred_id_hex).hex() if cred_id_hex else creds[0]["cred_id_hex"]
        changed = False
        for c in creds:
            if c["cred_id_hex"] == target and int(new_sign_count) > int(c.get("sign_count", 0)):
                c["sign_count"] = int(new_sign_count)
                changed = True
        if changed:
            mirrored = _build_mirrored_state(
                username=username,
                uid=int(state["uid"]),
                rp_id=str(state["rp_id"]),
                creds=creds,
            )
            save_enrolled_state(username, mirrored, state_dir=state_dir)
        return

    old_count = int(state.get("sign_count", 0))
    if new_sign_count > old_count:
        state["sign_count"] = int(new_sign_count)
        save_enrolled_state(username, state, state_dir=state_dir)


def _translate_pin_ctap_error(
    ctap: Ctap2,
    client_pin: Optional[ClientPin],
    exc: CtapError,
    eff_mode: str = "pin",
) -> Fido2KeyringError:
    if exc.code == CtapError.ERR.NO_CREDENTIALS:
        return NoMatchingCredentialError("Authenticator does not hold the requested credential")

    if exc.code == CtapError.ERR.PIN_INVALID:
        retries: Optional[int] = None
        if client_pin is not None:
            try:
                retries, _power = client_pin.get_pin_retries()
            except Exception:
                retries = None
        if retries == 0:
            return PinBlockedError("FIDO2 passkey PIN is now blocked (0 retries remaining)")
        return PinInvalidError(retries_remaining=retries)

    if exc.code in (
        CtapError.ERR.PIN_BLOCKED,
        CtapError.ERR.PIN_AUTH_BLOCKED,
    ):
        return PinBlockedError(f"FIDO2 passkey PIN blocked ({exc.code.name})")

    if exc.code == getattr(CtapError.ERR, "UV_INVALID", None):
        uv_retries: Optional[int] = None
        if client_pin is not None:
            try:
                uv_retries = client_pin.get_uv_retries()
            except Exception:
                uv_retries = None
        if uv_retries == 0:
            return UvBlockedError("FIDO2 biometric/UV verification is now blocked (0 retries remaining)")
        return UvInvalidError(retries_remaining=uv_retries)

    if exc.code == getattr(CtapError.ERR, "UV_BLOCKED", None):
        return UvBlockedError(f"FIDO2 biometric/UV blocked ({exc.code.name})")

    if eff_mode == "touch" and exc.code in (
        getattr(CtapError.ERR, "PUAT_REQUIRED", None),
        getattr(CtapError.ERR, "PIN_AUTH_INVALID", None),
        getattr(CtapError.ERR, "PIN_NOT_SET", None),
        getattr(CtapError.ERR, "OPERATION_DENIED", None),
    ):
        return PinRequiredError(f"Authenticator requires PIN/UV ({exc.code.name})")

    return Fido2KeyringError(f"CTAP2 error: {exc}")


def _resolve_effective_auth_mode(
    ctap: Ctap2,
    pin: Optional[str],
    auth_mode: str,
) -> str:
    mode = auth_mode.strip().lower()
    if mode not in ("auto", "pin", "biometric", "touch"):
        raise ValueError(f"Unsupported auth_mode: {auth_mode!r}")

    if pin:
        return "pin"
    if mode == "pin":
        raise PinRequiredError("FIDO2 PIN is required for PIN authentication mode")
    if mode in ("biometric", "touch"):
        return mode

    # mode == "auto" and no PIN supplied
    opts = ctap.info.options or {}
    if bool(opts.get("uv")) and ClientPin.is_token_supported(ctap.info):
        return "biometric"
    return "touch"


def assert_and_extract_hmac_secret(
    ctap: Ctap2,
    rp_id: str,
    cred_id: bytes,
    cose_key: Mapping[int, Any],
    pin: Optional[str] = None,
    hmac_salt: bytes = b"",
    prev_sign_count: int = 0,
    auth_mode: str = "auto",
    require_uv: Optional[bool] = None,
) -> tuple[bytes, int]:
    """Perform a CTAP2 getAssertion with hmac-secret across PIN, Biometric, or Touch modes."""
    if len(hmac_salt) != 32:
        raise ValueError("hmac_salt must be 32 bytes")

    extensions_supported = list(ctap.info.extensions or [])
    if "hmac-secret" not in extensions_supported:
        raise Fido2KeyringError("Passkey does not advertise CTAP2 hmac-secret extension")

    eff_mode = _resolve_effective_auth_mode(ctap, pin, auth_mode)
    client_pin = ClientPin(ctap)
    client_data_hash = os.urandom(32)
    pin_uv_param: Optional[bytes] = None
    pin_uv_protocol: Optional[int] = None
    assertion_options: Optional[dict[str, Any]] = None

    if eff_mode == "pin":
        assert pin is not None
        try:
            pin_token = client_pin.get_pin_token(
                pin,
                permissions=ClientPin.PERMISSION.GET_ASSERTION,
                permissions_rpid=rp_id,
            )
        except CtapError as exc:
            raise _translate_pin_ctap_error(ctap, client_pin, exc, eff_mode=eff_mode) from exc
        pin_uv_param = client_pin.protocol.authenticate(pin_token, client_data_hash)
        pin_uv_protocol = client_pin.protocol.VERSION
        effective_require_uv = True if require_uv is None else bool(require_uv)
    elif eff_mode == "biometric":
        if ClientPin.is_token_supported(ctap.info):
            try:
                uv_token = client_pin.get_uv_token(
                    permissions=ClientPin.PERMISSION.GET_ASSERTION,
                    permissions_rpid=rp_id,
                )
            except CtapError as exc:
                raise _translate_pin_ctap_error(ctap, client_pin, exc, eff_mode=eff_mode) from exc
            pin_uv_param = client_pin.protocol.authenticate(uv_token, client_data_hash)
            pin_uv_protocol = client_pin.protocol.VERSION
        else:
            if not bool((ctap.info.options or {}).get("uv")):
                raise UvInvalidError()
            assertion_options = {"uv": True}
        effective_require_uv = True if require_uv is None else bool(require_uv)
    else:
        # eff_mode == "touch": ECDH key agreement works without a PIN on CTAP2
        effective_require_uv = False if require_uv is None else bool(require_uv)

    try:
        key_agreement, shared_secret = client_pin._get_shared_secret()
    except CtapError as exc:
        raise _translate_pin_ctap_error(ctap, client_pin, exc, eff_mode=eff_mode) from exc

    salt_enc = client_pin.protocol.encrypt(shared_secret, hmac_salt)
    salt_auth = client_pin.protocol.authenticate(shared_secret, salt_enc)

    hmac_ext_req: dict[int, Any] = {
        1: key_agreement,
        2: salt_enc,
        3: salt_auth,
    }
    if "FIDO_2_1" in (ctap.info.versions or []) or client_pin.protocol.VERSION != 1:
        hmac_ext_req[4] = client_pin.protocol.VERSION

    try:
        assertion = ctap.get_assertion(
            rp_id,
            client_data_hash,
            allow_list=[{"type": "public-key", "id": cred_id}],
            extensions={"hmac-secret": hmac_ext_req},
            options=assertion_options,
            pin_uv_param=pin_uv_param,
            pin_uv_protocol=pin_uv_protocol,
        )
    except (IndexError, ValueError) as exc:
        raise HmacSecretMissingError(
            f"Credential returned malformed/empty hmac-secret extension CBOR ({exc})"
        ) from exc
    except CtapError as exc:
        if assertion_options is None and exc.code in (
            getattr(CtapError.ERR, "UNSUPPORTED_EXTENSION", None),
            getattr(CtapError.ERR, "INVALID_OPTION", None),
        ):
            raise HmacSecretMissingError(
                f"Credential rejected hmac-secret extension ({exc.code.name})"
            ) from exc
        raise _translate_pin_ctap_error(ctap, client_pin, exc, eff_mode=eff_mode) from exc

    new_count = verify_assertion_crypto(
        rp_id=rp_id,
        client_data_hash=client_data_hash,
        auth_data=assertion.auth_data,
        signature=assertion.signature,
        cose_key=cose_key,
        prev_sign_count=prev_sign_count,
        require_uv=effective_require_uv,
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
    pin: Optional[str] = None,
    cose_alg: int = ES256.ALGORITHM,
    auth_mode: str = "auto",
) -> tuple[bytes, CoseKey]:
    """Create one non-resident FIDO2 credential with hmac-secret enabled across PIN, Biometric, or Touch modes."""
    validate_username(username)
    eff_mode = _resolve_effective_auth_mode(ctap, pin, auth_mode)
    client_data_hash = os.urandom(32)

    options_dict: dict[str, Any] = {}
    if "rk" in (ctap.info.options or {}):
        options_dict["rk"] = False

    client_pin: Optional[ClientPin] = None
    pin_uv_param: Optional[bytes] = None
    pin_uv_protocol: Optional[int] = None
    require_uv = False

    if eff_mode == "pin":
        assert pin is not None
        client_pin = ClientPin(ctap)
        try:
            pin_token = client_pin.get_pin_token(
                pin,
                permissions=ClientPin.PERMISSION.MAKE_CREDENTIAL,
                permissions_rpid=rp_id,
            )
        except CtapError as exc:
            raise _translate_pin_ctap_error(ctap, client_pin, exc, eff_mode=eff_mode) from exc
        pin_uv_param = client_pin.protocol.authenticate(pin_token, client_data_hash)
        pin_uv_protocol = client_pin.protocol.VERSION
        require_uv = True
    elif eff_mode == "biometric":
        client_pin = ClientPin(ctap)
        if ClientPin.is_token_supported(ctap.info):
            try:
                uv_token = client_pin.get_uv_token(
                    permissions=ClientPin.PERMISSION.MAKE_CREDENTIAL,
                    permissions_rpid=rp_id,
                )
            except CtapError as exc:
                raise _translate_pin_ctap_error(ctap, client_pin, exc, eff_mode=eff_mode) from exc
            pin_uv_param = client_pin.protocol.authenticate(uv_token, client_data_hash)
            pin_uv_protocol = client_pin.protocol.VERSION
        else:
            if not bool((ctap.info.options or {}).get("uv")):
                raise UvInvalidError()
            options_dict["uv"] = True
        require_uv = True

    options_arg = options_dict if options_dict else None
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
                options_arg,
                pin_uv_param,
                pin_uv_protocol,
                None,
            ),
        )
    except CtapError as exc:
        raise _translate_pin_ctap_error(ctap, client_pin, exc, eff_mode=eff_mode) from exc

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
    if require_uv and not (raw_flags & int(AuthenticatorData.FLAG.UV)):
        raise VerificationError("makeCredential missing UV flag")

    return bytes(cred_id), pub_key


def verify_and_unwrap_for_user(
    username: str,
    pin: Optional[str] = None,
    state_dir: str = DEFAULT_STATE_DIR,
    hidraw_sysfs: str = DEFAULT_HIDRAW_SYSFS,
    non_interactive: bool = False,
) -> bytes:
    """
    Load user state, match connected USB-HID / PC/SC passkey(s) against enrolled credentials,
    perform CTAP2 assertion + hmac-secret unwrap, update sign_count, and return passphrase bytes.
    """
    validate_username(username)
    pw = pwd.getpwnam(username)
    if pw.pw_uid == 0:
        raise NotEnrolledError("root is excluded from FIDO2 keyring unlock")

    state = load_enrolled_state(username, state_dir=state_dir)
    expected_uid = int(state["uid"])
    if expected_uid != pw.pw_uid:
        raise VerificationError(f"UID mismatch: state has {expected_uid}, system has {pw.pw_uid}")

    default_rp_id = str(state["rp_id"])
    all_creds = get_state_credentials(state)
    if not all_creds:
        raise NotEnrolledError(f"User {username!r} has no enrolled credentials")

    has_pin_cred = any(c.get("auth_mode", "pin") == "pin" for c in all_creds)

    if non_interactive:
        candidate_creds = [c for c in all_creds if c.get("auth_mode", "pin") in ("biometric", "touch")]
        if not candidate_creds:
            raise PinRequiredError("All enrolled passkeys for this user require a PIN")
    else:
        candidate_creds = list(all_creds)

    devices = list_fido2_devices(hidraw_sysfs=hidraw_sysfs)
    try:
        if not devices:
            raise NoSmartcardError("No physical FIDO2 passkey detected.")

        saw_pin_capable_device = False
        last_err: Optional[Exception] = None

        for dev, _dev_name, _transport in devices:
            try:
                ctap = Ctap2(dev)
            except Exception as exc:
                last_err = exc
                continue

            opts = ctap.info.options or {}
            if bool(opts.get("clientPin")):
                saw_pin_capable_device = True

            if "hmac-secret" not in (ctap.info.extensions or []):
                continue

            creds_to_try = list(candidate_creds)
            if len(devices) > 1 or len(candidate_creds) > 1:
                probe_ids = [bytes.fromhex(c["cred_id_hex"]) for c in candidate_creds]
                probed = _probe_device_matching_cred_ids(ctap, default_rp_id, probe_ids)
                if probed == []:
                    continue
                if probed is not None and len(probed) == 1:
                    matched_hex = probed[0].hex()
                    creds_to_try = [c for c in candidate_creds if c["cred_id_hex"] == matched_hex]

            for cred in creds_to_try:
                cred_rp_id = str(cred.get("rp_id") or default_rp_id)
                cred_id = bytes.fromhex(cred["cred_id_hex"])
                cose_key = cose_key_from_json(cred["cose_public_key"])
                hmac_salt = bytes.fromhex(cred["hmac_salt_hex"])
                hkdf_salt = bytes.fromhex(cred["hkdf_salt_hex"])
                nonce = bytes.fromhex(cred["nonce_hex"])
                ciphertext = bytes.fromhex(cred["ciphertext_hex"])
                prev_sign_count = int(cred.get("sign_count", 0))
                enrolled_mode = str(cred.get("auth_mode") or "pin")

                if pin:
                    if not bool(opts.get("clientPin")):
                        continue
                    run_mode = "pin"
                else:
                    if enrolled_mode == "pin":
                        raise PinRequiredError("Enrolled passkey requires PIN")
                    if enrolled_mode == "biometric" and not bool(opts.get("uv")):
                        continue
                    run_mode = enrolled_mode

                try:
                    hmac_output, new_sign_count = assert_and_extract_hmac_secret(
                        ctap=ctap,
                        rp_id=cred_rp_id,
                        cred_id=cred_id,
                        cose_key=cose_key,
                        pin=pin,
                        hmac_salt=hmac_salt,
                        prev_sign_count=prev_sign_count,
                        auth_mode=run_mode,
                    )
                except NoMatchingCredentialError as exc:
                    last_err = exc
                    continue

                plaintext = unwrap_passphrase(
                    ciphertext=ciphertext,
                    hmac_output=hmac_output,
                    hkdf_salt=hkdf_salt,
                    nonce=nonce,
                    uid=pw.pw_uid,
                    username=username,
                    rp_id=cred_rp_id,
                    cred_id=cred_id,
                )

                if new_sign_count > prev_sign_count:
                    try:
                        update_sign_count_atomic(
                            username,
                            new_sign_count,
                            state_dir=state_dir,
                            cred_id_hex=cred["cred_id_hex"],
                        )
                    except OSError:
                        pass

                return plaintext

        if non_interactive and (has_pin_cred or saw_pin_capable_device):
            raise PinRequiredError("Connected passkey requires PIN authentication")
        if last_err is not None:
            raise last_err
        raise Fido2KeyringError("Connected FIDO2 passkey does not match any enrolled credential.")
    finally:
        for dev, _dev_name, _transport in devices:
            _close_device_quietly(dev)
        _release_pcsc_singleton()
