import asyncio
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import logging
import os
import secrets
import struct
import threading
import time
from enum import IntEnum
from threading import Event
from typing import Any, Optional, Callable, Deque, Dict, Tuple, List

from uhid import UHIDDevice, _EventType, _ReportType, AsyncioBlockingUHID, Bus
from fido2.ctap import STATUS
from fido2.hid import CAPABILITY
from fido2.pcsc import (
    AID_FIDO,
    CtapDevice,
    CTAPHID,
    CtapError,
    CtapPcscDevice,
    SW_SUCCESS,
    SW_UPDATE,
)

# Import core pyscard APIs directly without grouping optional/removed legacy modules
# (PCSCContext was removed in pyscard 2.2.2; grouping it here would silently disable monitoring).
try:
    from smartcard import System as SmartcardSystem
    from smartcard.scard import (
        SCARD_E_NO_READERS_AVAILABLE,
        SCARD_E_TIMEOUT,
        SCARD_LEAVE_CARD,
        SCARD_S_SUCCESS,
        SCARD_SCOPE_USER,
        SCARD_STATE_CHANGED,
        SCARD_STATE_MUTE,
        SCARD_STATE_PRESENT,
        SCARD_STATE_UNAVAILABLE,
        SCARD_STATE_UNAWARE,
        SCARD_STATE_UNKNOWN,
        SCardCancel,
        SCardEstablishContext,
        SCardGetStatusChange,
        SCardListReaders,
        SCardReleaseContext,
    )
except ImportError as exc:
    logging.getLogger(__name__).error("Failed to import pyscard SCard APIs: %s", exc)
    SmartcardSystem = None
    SCARD_E_NO_READERS_AVAILABLE = 0x8010002E
    SCARD_E_TIMEOUT = 0x8010000A
    SCARD_LEAVE_CARD = None
    SCARD_S_SUCCESS = 0
    SCARD_SCOPE_USER = 0
    SCARD_STATE_CHANGED = 0x0002
    SCARD_STATE_MUTE = 0x0200
    SCARD_STATE_PRESENT = 0x0020
    SCARD_STATE_UNAVAILABLE = 0x0008
    SCARD_STATE_UNAWARE = 0x0000
    SCARD_STATE_UNKNOWN = 0x0004
    SCardCancel = None
    SCardEstablishContext = None
    SCardGetStatusChange = None
    SCardListReaders = None
    SCardReleaseContext = None


MAX_SIMULTANEOUS_CONNECTIONS = 100
"""How many simultaneous connections to allow open at one time."""
INACTIVITY_CLEANUP_SECONDS = 30.0
"""How many seconds a connection is allowed to remain idle before being closed."""
KEEPALIVE_INTERVAL_SECONDS = 0.1
"""CTAPHID_KEEPALIVE interval per FIDO2 CTAPHID spec (100 ms)."""
MAX_CBOR_WAIT_SECONDS = 120.0
"""Maximum wall-clock duration to wait on SW=9100 keepalive responses before aborting."""
MAX_GET_RESPONSE_ITERS = 64
"""Maximum ISO7816-4 GET RESPONSE (0x61) chaining iterations per APDU."""
MAX_UHID_WRITE_QUEUE = 512
"""Maximum number of pending UHID_INPUT2 frames queued to /dev/uhid (bounds memory under flood)."""
PCSC_WATCH_TIMEOUT_MS = 1000
"""SCardGetStatusChange timeout in ms when monitoring PC/SC readers/cards."""
PCSC_PROBE_RETRIES = 3
"""Quick power-up retries when probing a newly inserted PC/SC card."""
PCSC_PROBE_RETRY_DELAY = 0.1
"""Delay in seconds between card power-up probe retries."""
PCSC_CONNECT_RETRIES = 2
"""Quick retries when opening a PC/SC card for a command."""
PCSC_CONNECT_RETRY_DELAY = 0.05
"""Delay in seconds between PC/SC connect retries."""
MAX_CTAP_PAYLOAD_LEN = 7609
"""Maximum CTAPHID message payload size per FIDO2 specification (64 - 7 + 128 * (64 - 5))."""
MAX_APDU_RESP_LEN = MAX_CTAP_PAYLOAD_LEN
"""Maximum accumulated ISO7816-4 GET RESPONSE (0x61) payload length (matches CTAPHID max)."""
VID = 0x9999
"""USB vendor ID."""
PID = 0x9999
"""USB product ID."""

BROADCAST_CHANNEL = bytes([0xFF, 0xFF, 0xFF, 0xFF])
"""Standard CTAP-HID broadcast channel."""
PNP_READER_NAME = r"\\?PnP?\Notification"
"""PC/SC pseudo-reader name for reader plug/unplug notifications."""

# CTAPHID error codes (FIDO2 spec §11.2.9.1.5)
ERR_INVALID_CMD = 0x01
ERR_INVALID_PAR = 0x02
ERR_INVALID_LEN = 0x03
ERR_INVALID_SEQ = 0x04
ERR_MSG_TIMEOUT = 0x05
ERR_CHANNEL_BUSY = 0x06
ERR_INVALID_CHANNEL = 0x0B
ERR_OTHER = 0x7F

# Allowlisted U2F / CTAP1 instructions for CTAPHID_MSG (blocks SELECT 0xA4 & non-FIDO applets)
ALLOWED_U2F_INS = frozenset((0x01, 0x02, 0x03))
SW_WRONG_LENGTH = b"\x67\x00"
SW_INS_NOT_SUPPORTED = b"\x6D\x00"
SW_CLA_NOT_SUPPORTED = b"\x6E\x00"

UHID_REPORT_DESCRIPTOR = [
    0x06,
    0xD0,
    0xF1,  # Usage Page (FIDO)
    0x09,
    0x01,  # Usage (CTAPHID)
    0xA1,
    0x01,  # Collection (Application)
    0x09,
    0x20,  # Usage (Data In)
    0x15,
    0x00,  # Logical min (0)
    0x26,
    0xFF,
    0x00,  # Logical max (255)
    0x75,
    0x08,  # Report Size (8)
    0x95,
    0x40,  # Report count (64 bytes per packet)
    0x81,
    0x02,  # Input(HID_Data | HID_Absolute | HID_Variable)
    0x09,
    0x21,  # Usage (Data Out)
    0x15,
    0x00,  # Logical min (0)
    0x26,
    0xFF,
    0x00,  # Logical max (255)
    0x75,
    0x08,  # Report Size (8)
    0x95,
    0x40,  # Report count (64 bytes per packet)
    0x91,
    0x02,  # Output(HID_Data | HID_Absolute | HID_Variable)
    0xC0,  # End Collection
]


class CommandType(IntEnum):
    """Catalog of CTAP-HID command type bytes."""

    PING = 0x01
    MSG = 0x03
    INIT = 0x06
    WINK = 0x08
    CBOR = 0x10
    CANCEL = 0x11
    KEEPALIVE = 0x3B
    ERROR = 0x3F


HOST_ALLOWED_COMMANDS = frozenset(
    (
        CommandType.PING,
        CommandType.MSG,
        CommandType.INIT,
        CommandType.WINK,
        CommandType.CBOR,
        CommandType.CANCEL,
    )
)


def validate_u2f_apdu(apdu: bytes) -> Optional[bytes]:
    """
    Validate a CTAPHID_MSG U2F/CTAP1 APDU before forwarding to PC/SC.

    Returns None if valid, or a 2-byte ISO 7816-4 error SW to return to the client.
    Strictly allows only CLA=0x00 and U2F instructions (0x01, 0x02, 0x03), preventing
    SELECT (0xA4) / arbitrary applet access through the privileged bridge daemon.
    """
    if len(apdu) < 4:
        return SW_WRONG_LENGTH
    cla, ins = apdu[0], apdu[1]
    if cla != 0x00:
        return SW_CLA_NOT_SUPPORTED
    if ins not in ALLOWED_U2F_INS:
        return SW_INS_NOT_SUPPORTED

    n = len(apdu)
    if n == 4:
        # Case 1: CLA INS P1 P2
        return None
    if n == 5:
        # Case 2S: CLA INS P1 P2 Le (only Le=0x00 is unambiguous for python-fido2's parser)
        if apdu[4] != 0x00:
            return SW_WRONG_LENGTH
        return None
    if apdu[4] == 0x00:
        # Extended APDU: Case 2E (7 bytes: 00 Le1 Le2), Case 3E (7 + Lc), Case 4E (7 + Lc + 2)
        if n == 7:
            return None
        if n < 7:
            return SW_WRONG_LENGTH
        lc = (apdu[5] << 8) | apdu[6]
        if n == 7 + lc or n == 7 + lc + 2:
            return None
        return SW_WRONG_LENGTH
    else:
        # Short APDU: Case 3S (5 + Lc) or Case 4S (5 + Lc + 1)
        lc = apdu[4]
        if n == 5 + lc or n == 5 + lc + 1:
            return None
        return SW_WRONG_LENGTH


class BoundedAsyncioUHID(AsyncioBlockingUHID):
    """AsyncioBlockingUHID with O(1) bounded deque and non-dropping BlockingIOError handling."""

    def __init__(self, loop: Optional[asyncio.AbstractEventLoop] = None) -> None:
        super().__init__(loop=loop)
        self._write_queue: Deque[bytes] = deque()

    def _async_writer(self) -> None:
        if not self._write_queue:
            self._loop.remove_writer(self._uhid)
            self._writer_registered = False
            return
        event = self._write_queue[0]
        try:
            self._write(event)
        except BlockingIOError:
            return
        except OSError as exc:
            logging.warning("UHID write failed: %s", exc)
            self._write_queue.clear()
            self._loop.remove_writer(self._uhid)
            self._writer_registered = False
            return
        self._write_queue.popleft()
        if not self._write_queue:
            self._loop.remove_writer(self._uhid)
            self._writer_registered = False

    def _send_event(self, event: bytes) -> None:
        if len(self._write_queue) >= MAX_UHID_WRITE_QUEUE:
            logging.warning(
                "UHID write queue full (%d frames); dropping outgoing frame",
                MAX_UHID_WRITE_QUEUE,
            )
            return
        self._write_queue.append(event)
        if not self._writer_registered:
            self._loop.add_writer(self._uhid, self._async_writer)
            self._writer_registered = True


# PatchedCtapPcscDevice (_chain_apdus and _call_cbor) below is adapted from
# Yubico/python-fido2 (fido2/pcsc.py), BSD-2-Clause License:
#   Copyright (c) 2019 Yubico AB
#   Copyright (c) 2019 Oleg Moiseenko
# See ../THIRD_PARTY_LICENSES.md for the full BSD-2-Clause license text.
class PatchedCtapPcscDevice(CtapPcscDevice):
    """CtapPcscDevice with spec-correct CAPABILITY.NMSG, P1=0x00 fallback, 6Cxx/61xx safety, and bounded keepalive."""

    _cbor_p1: int = 0x80

    def __init__(self, connection: Any, name: str):
        self._name = name
        self._capabilities = CAPABILITY(0)
        self._u2f_supported = False
        self.use_ext_apdu = False
        self._conn = connection
        self.connect()

        try:  # Probe for CTAP2 by calling GET_INFO
            self.call(CTAPHID.CBOR, b"\x04")
            self._capabilities |= CAPABILITY.CBOR
        except CtapError:
            if not self._u2f_supported:
                raise ValueError("Unsupported device")

        # Per CTAPHID spec §11.2.9.1.3, CAPABILITY.NMSG (0x08) means CTAPHID_MSG is NOT supported.
        if not self._u2f_supported:
            self._capabilities |= CAPABILITY.NMSG

    def connect(self) -> None:
        if SCARD_LEAVE_CARD is not None:
            try:
                self._conn.connect(disposition=SCARD_LEAVE_CARD)
            except TypeError:
                self._conn.connect()
        else:
            self._conn.connect()
        self._select()

    def _select(self) -> None:
        apdu = b"\x00\xa4\x04\x00" + struct.pack("!B", len(AID_FIDO)) + AID_FIDO
        resp, sw1, sw2 = self._chained_apdu_exchange(apdu)
        if (sw1, sw2) != SW_SUCCESS:
            raise ValueError("FIDO applet selection failure.")
        self._u2f_supported = resp == b"U2F_V2"

    def _chain_apdus(
        self,
        cla: int,
        ins: int,
        p1: int,
        p2: int,
        data: bytes = b"",
        event: Optional[Event] = None,
    ) -> Tuple[bytes, int, int]:
        if self.use_ext_apdu:
            header = struct.pack("!BBBBBH", cla, ins, p1, p2, 0x00, len(data))
            return self.apdu_exchange(header + data)

        while len(data) > 250:
            if event is not None and event.is_set():
                raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)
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
        if len(resp) > MAX_APDU_RESP_LEN:
            raise CtapError(CtapError.ERR.OTHER)

        iters = 0
        while sw1 == 0x61:
            if event is not None and event.is_set():
                raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)
            iters += 1
            if iters > MAX_GET_RESPONSE_ITERS:
                raise CtapError(CtapError.ERR.OTHER)
            get_resp = b"\x00\xc0\x00\x00" + struct.pack("!B", sw2)
            lres, sw1, sw2 = self.apdu_exchange(get_resp)
            if sw1 == 0x6C:
                lres, sw1, sw2 = self.apdu_exchange(
                    b"\x00\xc0\x00\x00" + struct.pack("!B", sw2)
                )
            if not lres:
                raise CtapError(CtapError.ERR.OTHER)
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
        if event.is_set():
            raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)
        resp, sw1, sw2 = self._chain_apdus(
            0x80, 0x10, self._cbor_p1, 0x00, data, event=event
        )
        if (sw1, sw2) == (0x6A, 0x86) and self._cbor_p1 == 0x80:
            self._cbor_p1 = 0x00
            resp, sw1, sw2 = self._chain_apdus(
                0x80, 0x10, 0x00, 0x00, data, event=event
            )

        last_ka = None
        deadline = time.monotonic() + MAX_CBOR_WAIT_SECONDS
        while not event.is_set():
            while (sw1, sw2) == SW_UPDATE:
                if event.is_set():
                    raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)
                if time.monotonic() >= deadline:
                    raise CtapError(CtapError.ERR.OTHER)
                if resp:
                    try:
                        ka_status = STATUS(resp[0])
                    except ValueError:
                        ka_status = None
                    if on_keepalive and ka_status is not None and last_ka != ka_status:
                        last_ka = ka_status
                        on_keepalive(ka_status)
                if event.wait(0.04):
                    raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)
                resp, sw1, sw2 = self._chain_apdus(
                    0x80, 0x11, 0x00, 0x00, event=event
                )

            if event.is_set():
                raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)

            if (sw1, sw2) != SW_SUCCESS or not resp:
                raise CtapError(CtapError.ERR.OTHER)

            return resp

        raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)


def _open_pcsc_device_for_reader(
    reader_name: str,
) -> Optional[PatchedCtapPcscDevice]:
    """Open a PatchedCtapPcscDevice strictly matching reader_name (never falls back to another reader)."""
    if not reader_name or SmartcardSystem is None:
        return None
    try:
        readers = SmartcardSystem.readers()
    except Exception:
        return None
    for reader in readers:
        if str(reader) == reader_name:
            try:
                return PatchedCtapPcscDevice(reader.createConnection(), str(reader))
            except Exception as e:
                logging.debug("Failed opening reader %r: %r", reader_name, e)
                return None
    return None


class CTAPHIDDevice:
    device: Optional[UHIDDevice]
    """Underlying UHID device (created dynamically only while a PC/SC FIDO card is present)."""
    chosen_device: Optional[CtapDevice]
    """Connected PC/SC CTAP device (accessed exclusively from the PC/SC worker thread)."""
    channels_to_state: Dict[str, Tuple[CommandType, int, int, bytes, float]]
    """
    Mapping from channel strings to incomplete receive buffer state.

    Each value consists of:
    1. The command type in use on the channel
    2. The total length of the incoming request
    3. The sequence number of the most recently received packet (-1 for initial)
    4. The accumulated data received on the channel
    5. Timestamp of last activity
    """
    channel_cancel_events: Dict[str, Event]
    """Per-channel cancellation events for in-flight CTAP CBOR calls."""
    allocated_channels: Dict[str, float]
    """Channels allocated via CTAPHID_INIT mapped to last-activity timestamp."""
    reference_count: int
    """Number of open handles to the device: clear state when it hits zero."""

    def __init__(
        self,
        loop: Optional[asyncio.AbstractEventLoop] = None,
        device_factory: Optional[Callable[[], Any]] = None,
        enable_pcsc_monitor: bool = True,
    ):
        self.loop = loop
        self._device_factory = device_factory or self._create_uhid_device
        self._enable_pcsc_monitor = enable_pcsc_monitor

        self.device = None
        self.chosen_device = None
        self._chosen_reader_name: Optional[str] = None
        self.channels_to_state = {}
        self.channel_cancel_events = {}
        self.allocated_channels = {}
        self.reference_count = 0

        self._active_reader_name: Optional[str] = None
        self._card_capabilities: Optional[int] = None
        self._device_generation: int = 0

        # Single-transaction runtime state (mutated only on the asyncio event loop thread)
        self._busy_channel: Optional[str] = None
        self._active_tx_id: Optional[int] = None
        self._active_cancel_event: Optional[Event] = None
        self._active_keepalive_task: Optional[asyncio.Task] = None
        self._next_tx_id: int = 1
        self._suppressed_tx_ids: set[int] = set()

        # Single-worker executor serializes all pyscard / PC/SC calls off the event loop
        self._pcsc_executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="fido2-pcsc"
        )
        self._close_pending_lock = threading.Lock()
        self._close_pcsc_pending = False

        self._stop_event = Event()
        self._stopped = False
        self._monitor_thread: Optional[threading.Thread] = None
        self._monitor_ctx_lock = threading.Lock()
        self._monitor_hcontext: Optional[int] = None

    def _get_loop(self) -> asyncio.AbstractEventLoop:
        if self.loop is None:
            self.loop = asyncio.get_running_loop()
        return self.loop

    def _create_uhid_device(self) -> UHIDDevice:
        return UHIDDevice(
            vid=VID,
            pid=PID,
            name="FIDO2 Virtual USB Device",
            report_descriptor=UHID_REPORT_DESCRIPTOR,
            backend=BoundedAsyncioUHID,
            version=0,
            bus=Bus.USB,
        )

    def _destroy_uhid_device(self, uhid_dev: Any) -> None:
        """Destroy a UHIDDevice and cleanly unregister/close its /dev/uhid fd."""
        backend = getattr(uhid_dev, "_uhid", None)
        fd = getattr(backend, "_uhid", None) if backend is not None else None
        if fd is not None and isinstance(fd, int) and fd >= 0:
            loop = self.loop
            if loop is not None:
                try:
                    loop.remove_reader(fd)
                except Exception:
                    pass
                try:
                    loop.remove_writer(fd)
                except Exception:
                    pass
            if backend is not None:
                backend._writer_registered = False
                if hasattr(backend, "_write_queue"):
                    backend._write_queue.clear()
                try:
                    destroy_ev = backend._construct_event[_EventType.UHID_DESTROY]()
                    os.write(fd, destroy_ev)
                except Exception:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass
            if backend is not None:
                backend._uhid = -1
                backend._created = False
        elif hasattr(uhid_dev, "destroy"):
            try:
                uhid_dev.destroy()
            except Exception:
                pass

    def _reset_protocol_state(self, suppress_active: bool = True) -> None:
        """Clear all HID channel/receive state and cancel any in-flight transaction."""
        self._cancel_active_transaction(suppress_reply=suppress_active)
        for ev in list(self.channel_cancel_events.values()):
            ev.set()
        self.channel_cancel_events.clear()
        self.channels_to_state.clear()
        self.allocated_channels.clear()

    def attach_virtual_device(self, reader_name: str, capabilities: int) -> None:
        """Expose the virtual UHID device when a PC/SC FIDO2 card becomes present."""
        if (
            self.device is not None
            and self._active_reader_name == reader_name
            and self._card_capabilities == capabilities
        ):
            return

        if self.device is not None:
            self.detach_virtual_device()

        self._active_reader_name = reader_name
        self._card_capabilities = int(capabilities)
        self._device_generation += 1
        self.reference_count = 0

        logging.info(
            "Attaching virtual FIDO2 HID device for PC/SC reader %r (capabilities=0x%02x)",
            reader_name,
            self._card_capabilities,
        )
        uhid_dev = self._device_factory()
        uhid_dev.receive_output = self.process_hid_message
        uhid_dev.receive_close = self.process_close
        uhid_dev.receive_open = self.process_open
        self.device = uhid_dev

    def detach_virtual_device(self) -> None:
        """Tear down the virtual UHID device when the PC/SC FIDO2 card is removed."""
        old_reader = self._active_reader_name
        self._device_generation += 1
        self._active_reader_name = None
        self._card_capabilities = None
        self.reference_count = 0
        self._reset_protocol_state(suppress_active=True)

        uhid_dev = self.device
        self.device = None
        if uhid_dev is not None:
            logging.info(
                "Detaching virtual FIDO2 HID device (reader %r removed)", old_reader
            )
            self._destroy_uhid_device(uhid_dev)

        self._schedule_close_pcsc_connection()

    def _schedule_close_pcsc_connection(self) -> None:
        """Close the PC/SC connection safely on the serialized PC/SC worker thread (deduplicated)."""
        if self._stop_event.is_set():
            return
        with self._close_pending_lock:
            if self._close_pcsc_pending:
                return
            self._close_pcsc_pending = True

        def _run_close() -> None:
            with self._close_pending_lock:
                self._close_pcsc_pending = False
            self._close_pcsc_connection()

        try:
            self._pcsc_executor.submit(_run_close)
        except RuntimeError:
            with self._close_pending_lock:
                self._close_pcsc_pending = False

    def _close_pcsc_connection(self) -> None:
        """Close the PCSC connection if it exists (must run on PC/SC worker thread)."""
        if self.chosen_device is not None:
            try:
                if hasattr(self.chosen_device, "close"):
                    logging.info("CLOSED DEVICE CONNECTION")
                    self.chosen_device.close()
            except Exception as e:
                logging.warning("Failed to close PCSC connection: %s", e)
            finally:
                self.chosen_device = None
                self._chosen_reader_name = None

    def _probe_fido_reader(self, reader_name: str) -> Optional[int]:
        """Probe reader_name for a FIDO2/U2F card and return its capabilities (or None)."""
        for attempt in range(PCSC_PROBE_RETRIES):
            if self._stop_event.is_set():
                return None
            dev = _open_pcsc_device_for_reader(reader_name)
            if dev is not None:
                try:
                    return int(dev.capabilities)
                finally:
                    try:
                        dev.close()
                    except Exception:
                        pass
            if attempt + 1 < PCSC_PROBE_RETRIES:
                if self._stop_event.wait(PCSC_PROBE_RETRY_DELAY):
                    return None
        return None

    def _detach_and_wait_close(self) -> None:
        """Detach virtual UHID on loop and flush any PC/SC close on the worker before re-probing."""
        self._call_on_loop(self.detach_virtual_device)
        if not self._stop_event.is_set():
            try:
                fut = self._pcsc_executor.submit(self._close_pcsc_connection)
                fut.result(timeout=2.0)
            except Exception:
                pass

    def _reconcile_monitored_card(
        self,
        reader_order: List[str],
        probed_readers: Dict[str, Tuple[bytes, Optional[int], int]],
        current_active: Optional[str],
    ) -> Optional[str]:
        """Update the virtual UHID device on the event loop to match currently present FIDO cards."""
        if current_active is not None:
            entry = probed_readers.get(current_active)
            if entry is None or entry[1] is None:
                self._call_on_loop(self.detach_virtual_device)
                current_active = None

        if current_active is None:
            for rname in reader_order:
                entry = probed_readers.get(rname)
                if entry is not None and entry[1] is not None:
                    caps = entry[1]
                    self._call_on_loop(self.attach_virtual_device, rname, caps)
                    current_active = rname
                    break

        return current_active

    def _call_on_loop(self, func: Callable[..., Any], *args: Any) -> None:
        loop = self.loop
        if loop is None or loop.is_closed():
            return
        try:
            loop.call_soon_threadsafe(func, *args)
        except RuntimeError:
            pass

    def _pcsc_monitor_loop(self) -> None:
        """Watch PC/SC readers/cards via SCardGetStatusChange and attach/detach UHID dynamically."""
        if (
            SCardEstablishContext is None
            or SCardListReaders is None
            or SCardGetStatusChange is None
            or SCardReleaseContext is None
        ):
            logging.error("pyscard SCard APIs unavailable; PC/SC monitor cannot start")
            return

        probed_readers: Dict[str, Tuple[bytes, Optional[int], int]] = {}
        current_active: Optional[str] = None

        while not self._stop_event.is_set():
            hr, hcontext = SCardEstablishContext(SCARD_SCOPE_USER)
            if hr != SCARD_S_SUCCESS:
                if current_active is not None:
                    probed_readers.clear()
                    self._call_on_loop(self.detach_virtual_device)
                    current_active = None
                self._stop_event.wait(1.0)
                continue

            with self._monitor_ctx_lock:
                self._monitor_hcontext = hcontext

            try:
                while not self._stop_event.is_set():
                    hr, readers = SCardListReaders(hcontext, [])
                    if hr == SCARD_E_NO_READERS_AVAILABLE or (
                        hr == SCARD_S_SUCCESS and not readers
                    ):
                        if probed_readers or current_active is not None:
                            probed_readers.clear()
                            if current_active is not None:
                                self._call_on_loop(self.detach_virtual_device)
                                current_active = None
                        # Block cleanly in pcscd until a USB/NFC reader is plugged in
                        hr_pnp, _ = SCardGetStatusChange(
                            hcontext,
                            PCSC_WATCH_TIMEOUT_MS,
                            [(PNP_READER_NAME, SCARD_STATE_UNAWARE)],
                        )
                        if hr_pnp in (SCARD_S_SUCCESS, SCARD_E_TIMEOUT):
                            continue
                        break

                    if hr != SCARD_S_SUCCESS:
                        break

                    reader_list = list(readers)
                    for gone in [r for r in probed_readers if r not in reader_list]:
                        probed_readers.pop(gone, None)

                    state_specs = [(r, SCARD_STATE_UNAWARE) for r in reader_list]
                    use_pnp = True
                    hr, states = SCardGetStatusChange(
                        hcontext,
                        0,
                        state_specs + [(PNP_READER_NAME, SCARD_STATE_UNAWARE)],
                    )
                    if hr != SCARD_S_SUCCESS:
                        use_pnp = False
                        hr, states = SCardGetStatusChange(hcontext, 0, state_specs)
                    if hr != SCARD_S_SUCCESS:
                        break

                    cur_states: List[Tuple[str, int]] = []
                    for idx, (rname, ev_state, atr) in enumerate(states):
                        is_pnp = use_pnp and idx == len(reader_list)
                        cur_states.append((rname, ev_state & ~SCARD_STATE_CHANGED))
                        if is_pnp:
                            continue
                        if (
                            ev_state & (SCARD_STATE_UNKNOWN | SCARD_STATE_UNAVAILABLE)
                            or not (ev_state & SCARD_STATE_PRESENT)
                            or (ev_state & SCARD_STATE_MUTE)
                        ):
                            probed_readers.pop(rname, None)
                            continue
                        atr_bytes = bytes(atr) if atr else b""
                        ev_count = (ev_state >> 16) & 0xFFFF
                        prev = probed_readers.get(rname)
                        if prev is None or prev[0] != atr_bytes or prev[2] != ev_count:
                            if current_active == rname:
                                self._detach_and_wait_close()
                                current_active = None
                            caps = self._probe_fido_reader(rname)
                            probed_readers[rname] = (atr_bytes, caps, ev_count)

                    current_active = self._reconcile_monitored_card(
                        reader_list, probed_readers, current_active
                    )

                    # Wait for card insert/remove or reader plug/unplug events
                    idle_ticks = 0
                    need_reenum = False
                    while not self._stop_event.is_set() and not need_reenum:
                        hr, new_states = SCardGetStatusChange(
                            hcontext, PCSC_WATCH_TIMEOUT_MS, cur_states
                        )
                        if hr == SCARD_E_TIMEOUT:
                            idle_ticks += 1
                            if idle_ticks >= 2:
                                idle_ticks = 0
                                lhr, check_readers = SCardListReaders(hcontext, [])
                                if (
                                    lhr != SCARD_S_SUCCESS
                                    or list(check_readers or []) != reader_list
                                ):
                                    need_reenum = True
                            continue
                        if hr != SCARD_S_SUCCESS:
                            need_reenum = True
                            break

                        idle_ticks = 0
                        next_states: List[Tuple[str, int]] = []
                        for idx, (rname, ev_state, atr) in enumerate(new_states):
                            prev_state = cur_states[idx][1] if idx < len(cur_states) else 0
                            next_states.append((rname, ev_state & ~SCARD_STATE_CHANGED))
                            is_pnp = use_pnp and idx == len(reader_list)
                            if is_pnp:
                                if ev_state & SCARD_STATE_CHANGED:
                                    need_reenum = True
                                continue
                            if ev_state & (SCARD_STATE_UNKNOWN | SCARD_STATE_UNAVAILABLE):
                                probed_readers.pop(rname, None)
                                need_reenum = True
                                continue
                            if not (ev_state & SCARD_STATE_PRESENT) or (
                                ev_state & SCARD_STATE_MUTE
                            ):
                                probed_readers.pop(rname, None)
                                continue

                            atr_bytes = bytes(atr) if atr else b""
                            ev_count = (ev_state >> 16) & 0xFFFF
                            prev_present = bool(prev_state & SCARD_STATE_PRESENT)
                            prev_entry = probed_readers.get(rname)
                            # Only probe when newly inserted, ATR changed, or card event counter changed
                            # (never re-probe when SCARD_STATE_INUSE toggles during active usage).
                            if (
                                not prev_present
                                or prev_entry is None
                                or prev_entry[0] != atr_bytes
                                or prev_entry[2] != ev_count
                            ):
                                if current_active == rname:
                                    self._detach_and_wait_close()
                                    current_active = None
                                caps = self._probe_fido_reader(rname)
                                probed_readers[rname] = (atr_bytes, caps, ev_count)

                        cur_states = next_states
                        current_active = self._reconcile_monitored_card(
                            reader_list, probed_readers, current_active
                        )
                    if hr not in (SCARD_S_SUCCESS, SCARD_E_TIMEOUT):
                        break
            except Exception as e:
                logging.warning("PC/SC monitor error: %s", e)
            finally:
                with self._monitor_ctx_lock:
                    self._monitor_hcontext = None
                try:
                    SCardReleaseContext(hcontext)
                except Exception:
                    pass

            if not self._stop_event.is_set():
                if current_active is not None:
                    probed_readers.clear()
                    self._call_on_loop(self.detach_virtual_device)
                    current_active = None
                self._stop_event.wait(1.0)

    def process_open(self) -> None:
        self.reference_count += 1

    def process_close(self) -> None:
        if self.reference_count > 0:
            self.reference_count -= 1
        if self.reference_count == 0:
            self._reset_protocol_state(suppress_active=True)
            self._schedule_close_pcsc_connection()

    def _cancel_active_transaction(self, suppress_reply: bool = False) -> None:
        """Signal cancellation for the in-flight PC/SC transaction (if any)."""
        if self._active_cancel_event is not None:
            self._active_cancel_event.set()
        if suppress_reply and self._active_tx_id is not None:
            self._suppressed_tx_ids.add(self._active_tx_id)
            if self._active_keepalive_task is not None:
                self._active_keepalive_task.cancel()
                self._active_keepalive_task = None
            self._busy_channel = None
            self._active_tx_id = None
            self._active_cancel_event = None

    def process_hid_message(self, buffer: List[int], report_type: _ReportType) -> None:
        """Core method: handle incoming HID messages without blocking the event loop."""
        if report_type != _ReportType.UHID_OUTPUT_REPORT:
            return

        recvd_bytes = bytes(buffer)
        if len(recvd_bytes) < 6:
            return
        # Clamp strictly to 1-byte report ID + 64-byte CTAPHID packet
        pkt = recvd_bytes[:65]
        is_init_pkt = self.is_initial_packet(pkt)
        if is_init_pkt and len(pkt) < 8:
            return

        now = time.time()
        stale_channels = [
            ch
            for ch, data in self.channels_to_state.items()
            if now - data[4] >= INACTIVITY_CLEANUP_SECONDS
        ]
        for ch in stale_channels:
            del self.channels_to_state[ch]

        if is_init_pkt:
            packet_or_none = self.parse_initial_packet(pkt)
            if packet_or_none is None:
                return
            channel, lc, cmd, data = packet_or_none
            channel_key = self.get_channel_key(channel)

            if bytes(channel) == BROADCAST_CHANNEL:
                if cmd != CommandType.INIT:
                    self.send_error(channel, ERR_INVALID_CHANNEL)
                    return
            else:
                if channel_key not in self.allocated_channels:
                    self.send_error(channel, ERR_INVALID_CHANNEL)
                    return
                self.allocated_channels[channel_key] = now

            logging.debug(
                "CMD %s CHANNEL %s len=%d recvd=%d",
                cmd.name,
                channel_key,
                lc,
                len(data),
            )

            # Reject short/truncated single-packet frames that claim lc <= 57
            if lc <= 57 and len(data) < lc:
                self.send_error(channel, ERR_INVALID_LEN)
                return

            # CTAPHID_CANCEL (§11.2.9.1.6): requires lc == 0; abort active tx and send NO reply
            if cmd == CommandType.CANCEL:
                if lc != 0:
                    self.send_error(channel, ERR_INVALID_LEN)
                    return
                self.channels_to_state.pop(channel_key, None)
                self.handle_cancel(channel, data)
                return

            # Validate CTAPHID_INIT length before touching any active transaction
            if cmd == CommandType.INIT and lc != 8:
                self.send_error(channel, ERR_INVALID_LEN)
                return

            # Enforce single active transaction semantics (CTAPHID §11.2.9)
            if self._busy_channel is not None:
                if cmd == CommandType.INIT:
                    if bytes(channel) != BROADCAST_CHANNEL:
                        if channel_key == self._busy_channel:
                            self._cancel_active_transaction(suppress_reply=True)
                        else:
                            self.send_error(channel, ERR_CHANNEL_BUSY)
                            return
                else:
                    self.send_error(channel, ERR_CHANNEL_BUSY)
                    return

            self.channels_to_state[channel_key] = (cmd, lc, -1, data, now)
            if lc == len(data):
                self.finish_receiving(channel)
        else:
            channel, seq, new_data = self.parse_subsequent_packet(pkt)
            channel_key = self.get_channel_key(channel)
            if channel_key not in self.channels_to_state:
                # Per CTAPHID §11.2.4, ignore spurious continuation packets on idle allocated
                # channels or broadcast channel; only error on unallocated channels.
                if (
                    bytes(channel) != BROADCAST_CHANNEL
                    and channel_key not in self.allocated_channels
                ):
                    self.send_error(channel, ERR_INVALID_CHANNEL)
                return

            if self._busy_channel is not None and self._busy_channel != channel_key:
                self.channels_to_state.pop(channel_key, None)
                self.send_error(channel, ERR_CHANNEL_BUSY)
                return

            if channel_key in self.allocated_channels:
                self.allocated_channels[channel_key] = now
            cmd, lc, prev_seq, existing_data, _ = self.channels_to_state[channel_key]
            if seq != prev_seq + 1:
                self.channels_to_state.pop(channel_key, None)
                self.send_error(channel, ERR_INVALID_SEQ)
                return
            remaining = lc - len(existing_data)
            data = existing_data + new_data[:remaining]
            self.channels_to_state[channel_key] = (cmd, lc, seq, data, now)
            logging.debug("Reassembled %d/%d bytes on channel %s", len(data), lc, channel_key)
            if lc == len(data):
                self.finish_receiving(channel)

    async def start(self) -> None:
        self.loop = asyncio.get_running_loop()
        if self._enable_pcsc_monitor and self._monitor_thread is None:
            self._stop_event.clear()
            self._stopped = False
            self._monitor_thread = threading.Thread(
                target=self._pcsc_monitor_loop,
                name="fido2-pcsc-monitor",
                daemon=True,
            )
            self._monitor_thread.start()

    def stop(self) -> None:
        """Stop the PC/SC monitor, destroy any active UHID device, and clean up workers."""
        if self._stopped:
            return
        self._stopped = True
        self._stop_event.set()
        with self._monitor_ctx_lock:
            hctx = self._monitor_hcontext
        if hctx is not None and SCardCancel is not None:
            try:
                SCardCancel(hctx)
            except Exception:
                pass

        self.detach_virtual_device()

        if self._monitor_thread is not None:
            self._monitor_thread.join(timeout=3.0)
            self._monitor_thread = None

        try:
            fut = self._pcsc_executor.submit(self._close_pcsc_connection)
            fut.result(timeout=2.0)
        except Exception:
            pass
        self._pcsc_executor.shutdown(wait=False, cancel_futures=True)

    def parse_initial_packet(
        self, buffer: bytes
    ) -> Optional[Tuple[bytes, int, CommandType, bytes]]:
        """Parse an incoming initial packet (already clamped to <= 65 bytes)."""
        channel = buffer[1:5]
        cmd_byte = buffer[5] & 0x7F
        lc = (int(buffer[6]) << 8) + buffer[7]
        try:
            cmd = CommandType(cmd_byte)
        except ValueError:
            self.send_error(channel, ERR_INVALID_CMD)
            return None
        if cmd not in HOST_ALLOWED_COMMANDS:
            self.send_error(channel, ERR_INVALID_CMD)
            return None
        if lc > MAX_CTAP_PAYLOAD_LEN:
            self.send_error(channel, ERR_INVALID_LEN)
            return None
        data = buffer[8 : min(65, 8 + lc)]
        return channel, lc, cmd, data

    def is_initial_packet(self, buffer: bytes) -> bool:
        """Return true if packet is the start of a new sequence."""
        return (buffer[5] & 0x80) != 0

    def assign_channel_id(self) -> List[int]:
        """Create a new, random, channel ID."""
        for _ in range(10):
            cid = list(secrets.token_bytes(4))
            if bytes(cid) in (b"\x00\x00\x00\x00", BROADCAST_CHANNEL):
                continue
            cid_key = self.get_channel_key(cid)
            if cid_key in self.channels_to_state or cid_key in self.allocated_channels:
                continue
            return cid
        raise ValueError("Unable to assign an unused channel ID!")

    def handle_init(self, channel: bytes, buffer: bytes) -> Optional[bytes]:
        """Initialize or re-initialize a channel immediately without blocking."""
        logging.debug("INIT on channel %s", self.get_channel_key(channel))

        if len(buffer) != 8:
            self.send_error(channel, ERR_INVALID_LEN)
            return None

        if self._card_capabilities is None:
            self.send_error(channel, ERR_OTHER)
            return None

        now = time.time()
        if bytes(channel) == BROADCAST_CHANNEL:
            if len(self.allocated_channels) >= MAX_SIMULTANEOUS_CONNECTIONS:
                expired = [
                    ch_key
                    for ch_key, ts in self.allocated_channels.items()
                    if now - ts >= INACTIVITY_CLEANUP_SECONDS
                    and ch_key != self._busy_channel
                ]
                for ch_key in expired:
                    self.allocated_channels.pop(ch_key, None)
                    ev = self.channel_cancel_events.pop(ch_key, None)
                    if ev is not None:
                        ev.set()
                    self.channels_to_state.pop(ch_key, None)
                # If still at capacity, evict the oldest idle non-busy channel (LRU)
                # to prevent trivial channel-table exhaustion DoS.
                if len(self.allocated_channels) >= MAX_SIMULTANEOUS_CONNECTIONS:
                    evictable = [
                        (ts, ch_key)
                        for ch_key, ts in self.allocated_channels.items()
                        if ch_key != self._busy_channel
                    ]
                    if evictable:
                        _, oldest_key = min(evictable)
                        self.allocated_channels.pop(oldest_key, None)
                        ev = self.channel_cancel_events.pop(oldest_key, None)
                        if ev is not None:
                            ev.set()
                        self.channels_to_state.pop(oldest_key, None)
                    else:
                        self.send_error(channel, ERR_CHANNEL_BUSY)
                        return None

            new_channel = self.assign_channel_id()
            self.allocated_channels[self.get_channel_key(new_channel)] = now
        else:
            channel_key = self.get_channel_key(channel)
            if channel_key not in self.allocated_channels:
                self.send_error(channel, ERR_INVALID_CHANNEL)
                return None
            self.allocated_channels[channel_key] = now
            self.channels_to_state.pop(channel_key, None)
            if self._busy_channel == channel_key:
                self._cancel_active_transaction(suppress_reply=True)
            new_channel = list(channel)

        return bytes(
            list(buffer)
            + list(new_channel)
            + [
                0x02,  # protocol version
                0x01,  # device version major
                0x00,  # device version minor
                0x00,  # device version build/point
                self._card_capabilities,  # capabilities from the underlying PC/SC card
            ]
        )

    def get_pcsc_device(
        self,
        reader_name: Optional[str] = None,
        cancel_event: Optional[Event] = None,
    ) -> Optional[CtapDevice]:
        """Grab a PC/SC device strictly for reader_name on the worker thread."""
        target_reader = reader_name if reader_name is not None else self._active_reader_name
        if not target_reader:
            raise RuntimeError("No active PC/SC reader")

        if self.chosen_device is not None:
            if (
                self._chosen_reader_name is not None
                and self._chosen_reader_name != target_reader
            ):
                self._close_pcsc_connection()
            else:
                return self.chosen_device

        for attempt in range(PCSC_CONNECT_RETRIES):
            if cancel_event is not None and cancel_event.is_set():
                raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)
            dev = _open_pcsc_device_for_reader(target_reader)
            if dev is not None:
                self.chosen_device = dev
                self._chosen_reader_name = target_reader
                return dev
            if attempt + 1 < PCSC_CONNECT_RETRIES:
                if cancel_event is not None:
                    if cancel_event.wait(PCSC_CONNECT_RETRY_DELAY):
                        raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)
                else:
                    time.sleep(PCSC_CONNECT_RETRY_DELAY)

        raise RuntimeError(f"PC/SC FIDO2 device is not available on {target_reader!r}")

    def _execute_pcsc_command(
        self,
        cmd: CommandType,
        buffer: bytes,
        reader_name: Optional[str],
        cancel_event: Event,
        on_keepalive: Optional[Callable[[STATUS], None]],
    ) -> bytes:
        """Run a blocking PC/SC CBOR or MSG command on the worker thread."""
        ctap = self.get_pcsc_device(reader_name=reader_name, cancel_event=cancel_event)
        if ctap is None:
            raise RuntimeError("PC/SC FIDO2 device is not available")

        if cmd == CommandType.CBOR:
            logging.debug("Sending CBOR (%d bytes) to %r", len(buffer), reader_name)
            try:
                return ctap.call(
                    cmd=CommandType.CBOR,
                    data=buffer,
                    event=cancel_event,
                    on_keepalive=on_keepalive,
                )
            except CtapError as e:
                logging.info("Got CTAP error response from device: %s", e)
                return bytes([e.code])
            except Exception:
                self._close_pcsc_connection()
                if cancel_event.is_set():
                    return bytes([CtapError.ERR.KEEPALIVE_CANCEL])
                raise
        elif cmd == CommandType.MSG:
            logging.debug("Sending U2F MSG (%d bytes) to %r", len(buffer), reader_name)
            try:
                return ctap.call(CTAPHID.MSG, buffer)
            except CtapError:
                raise
            except Exception:
                self._close_pcsc_connection()
                raise
        else:
            raise ValueError(f"Unsupported async PC/SC command: {cmd}")

    def _send_packets(self, channel: bytes, cmd: CommandType, data: bytes) -> None:
        if self.device is None:
            return
        if len(data) > MAX_CTAP_PAYLOAD_LEN:
            logging.warning(
                "Response payload (%d bytes) exceeds CTAPHID max (%d); sending ERR_OTHER",
                len(data),
                MAX_CTAP_PAYLOAD_LEN,
            )
            if cmd != CommandType.ERROR:
                self.send_error(channel, ERR_OTHER)
            return
        responses = self.encode_response_packets(channel, cmd, data)
        for response in responses:
            self.device.send_input(response)

    def _send_keepalive_if_active(
        self, tx_id: int, device_gen: int, channel: bytes, status_byte: int
    ) -> None:
        if (
            self._active_tx_id != tx_id
            or self._device_generation != device_gen
            or tx_id in self._suppressed_tx_ids
            or self.device is None
        ):
            return
        self._send_packets(channel, CommandType.KEEPALIVE, bytes([status_byte]))

    async def _keepalive_loop(
        self,
        tx_id: int,
        device_gen: int,
        channel: bytes,
        status_holder: List[int],
    ) -> None:
        """Emit CTAPHID_KEEPALIVE every 100 ms while a CBOR transaction is in progress."""
        try:
            while (
                self._active_tx_id == tx_id
                and self._device_generation == device_gen
                and tx_id not in self._suppressed_tx_ids
            ):
                await asyncio.sleep(KEEPALIVE_INTERVAL_SECONDS)
                if (
                    self._active_tx_id != tx_id
                    or self._device_generation != device_gen
                    or tx_id in self._suppressed_tx_ids
                    or self.device is None
                ):
                    break
                self._send_packets(
                    channel, CommandType.KEEPALIVE, bytes([status_holder[0]])
                )
        except asyncio.CancelledError:
            pass

    def _start_async_pcsc_transaction(
        self, channel: bytes, cmd: CommandType, buffer: bytes
    ) -> None:
        """Dispatch a PC/SC command to the worker thread so the event loop stays responsive."""
        if self._busy_channel is not None:
            self.send_error(channel, ERR_CHANNEL_BUSY)
            return

        if cmd == CommandType.MSG:
            if (
                self._card_capabilities is not None
                and (self._card_capabilities & int(CAPABILITY.NMSG)) != 0
            ):
                self.send_error(channel, ERR_INVALID_CMD)
                return
            apdu_err_sw = validate_u2f_apdu(buffer)
            if apdu_err_sw is not None:
                self._send_packets(channel, CommandType.MSG, apdu_err_sw)
                return

        reader_name = self._active_reader_name
        if not reader_name:
            self.send_error(channel, ERR_OTHER)
            return

        loop = self._get_loop()
        channel_key = self.get_channel_key(channel)
        tx_id = self._next_tx_id
        self._next_tx_id += 1
        device_gen = self._device_generation
        cancel_event = Event()

        self._busy_channel = channel_key
        self._active_tx_id = tx_id
        self._active_cancel_event = cancel_event
        self.channel_cancel_events[channel_key] = cancel_event

        status_holder = [int(STATUS.PROCESSING)]
        on_keepalive: Optional[Callable[[STATUS], None]] = None

        if cmd == CommandType.CBOR:

            def _on_ka(ka_status: STATUS) -> None:
                status_val = int(ka_status)
                status_holder[0] = status_val
                self._call_on_loop(
                    self._send_keepalive_if_active,
                    tx_id,
                    device_gen,
                    channel,
                    status_val,
                )

            on_keepalive = _on_ka
            self._active_keepalive_task = loop.create_task(
                self._keepalive_loop(tx_id, device_gen, channel, status_holder)
            )

        future = loop.run_in_executor(
            self._pcsc_executor,
            self._execute_pcsc_command,
            cmd,
            buffer,
            reader_name,
            cancel_event,
            on_keepalive,
        )

        def _on_done(done_fut: asyncio.Future) -> None:
            if self.channel_cancel_events.get(channel_key) is cancel_event:
                self.channel_cancel_events.pop(channel_key, None)

            if self._active_tx_id == tx_id:
                if self._active_keepalive_task is not None:
                    self._active_keepalive_task.cancel()
                    self._active_keepalive_task = None
                self._busy_channel = None
                self._active_tx_id = None
                self._active_cancel_event = None

            suppressed = tx_id in self._suppressed_tx_ids
            self._suppressed_tx_ids.discard(tx_id)
            if suppressed or device_gen != self._device_generation or self.device is None:
                if not done_fut.cancelled():
                    done_fut.exception()
                return

            if done_fut.cancelled():
                return

            exc = done_fut.exception()
            if exc is not None:
                logging.warning("Error: %s", exc)
                self.send_error(channel, ERR_OTHER)
                return

            response_body = done_fut.result()
            if response_body is not None:
                self._send_packets(channel, cmd, response_body)

        future.add_done_callback(_on_done)

    def handle_cancel(self, channel: bytes, buffer: bytes) -> Optional[bytes]:
        """Abort any active transaction on channel; CTAPHID_CANCEL sends NO response."""
        channel_key = self.get_channel_key(channel)
        cancel_event = self.channel_cancel_events.get(channel_key)
        if cancel_event is not None:
            cancel_event.set()
        if self._busy_channel == channel_key:
            self._cancel_active_transaction(suppress_reply=False)
        self.channels_to_state.pop(channel_key, None)
        return None

    def handle_wink(self, channel: bytes, buffer: bytes) -> Optional[bytes]:
        """Do nothing; this can't be done over PC/SC."""
        return bytes()

    def handle_ping(self, channel: bytes, buffer: bytes) -> Optional[bytes]:
        """Handle an echo request."""
        return buffer

    def encode_response_packets(
        self,
        channel: bytes,
        cmd: CommandType,
        data: bytes,
        packet_size: int = 64,
    ) -> List[bytes]:
        """Chunk response data to be delivered over USB."""
        if len(data) > MAX_CTAP_PAYLOAD_LEN:
            raise ValueError(
                f"CTAPHID payload length {len(data)} exceeds maximum {MAX_CTAP_PAYLOAD_LEN}"
            )
        offset_start = 0
        seq = 0
        responses = []
        while True:
            if seq == 0:
                capacity = packet_size - 7
                chunk = data[offset_start : (offset_start + capacity)]
                data_len_upper = len(data) >> 8
                data_len_lower = len(data) % 256
                response = (
                    bytes(channel)
                    + bytes([cmd | 0x80, data_len_upper, data_len_lower])
                    + chunk
                )
            else:
                capacity = packet_size - 5
                chunk = data[offset_start : (offset_start + capacity)]
                response = bytes(channel) + bytes([seq - 1]) + chunk

            padding_byte_count = packet_size - len(response)
            if padding_byte_count > 0:
                response = response + bytes([0x00] * padding_byte_count)

            responses.append(bytes(response))
            offset_start += capacity
            seq += 1

            if offset_start >= len(data):
                break

        return responses

    def get_channel_key(self, channel: bytes) -> str:
        return bytes(channel).hex()

    def send_error(self, channel: bytes, error_type: int) -> None:
        self._send_packets(channel, CommandType.ERROR, bytes([error_type]))

    def finish_receiving(self, channel: bytes) -> None:
        """When finished receiving packets, dispatch them without blocking the event loop."""
        channel_key = self.get_channel_key(channel)
        cmd, _, _, data, _ = self.channels_to_state.pop(channel_key)

        if cmd in (CommandType.CBOR, CommandType.MSG):
            self._start_async_pcsc_transaction(channel, cmd, data)
            return

        try:
            handler = getattr(self, f"handle_{cmd.name.lower()}", None)
            if handler is not None:
                response_body = handler(channel, data)
                if response_body is None:
                    return
                self._send_packets(channel, cmd, response_body)
            else:
                self.send_error(channel, ERR_INVALID_CMD)
        except Exception as e:
            logging.warning("Error: %s", e)
            self.send_error(channel, ERR_OTHER)
            self._schedule_close_pcsc_connection()

    def parse_subsequent_packet(self, data: bytes) -> Tuple[bytes, int, bytes]:
        """Parse a non-initial packet (already clamped to <= 65 bytes)."""
        return data[1:5], data[5], data[6:65]
