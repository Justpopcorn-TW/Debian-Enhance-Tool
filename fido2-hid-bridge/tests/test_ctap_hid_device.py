import asyncio
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

# Ensure the package under test is importable even without uhid installed in system python
BRIDGE_ROOT = Path(__file__).resolve().parents[1]
if str(BRIDGE_ROOT) not in sys.path:
    sys.path.insert(0, str(BRIDGE_ROOT))

# Add installed venv site-packages if available (for uhid), else provide minimal stub
VENV_SITE = Path("/opt/fido2-hid-bridge/.venv/lib")
for sp in sorted(VENV_SITE.glob("python*/site-packages")):
    if sp.is_dir() and str(sp) not in sys.path:
        sys.path.append(str(sp))

if "uhid" not in sys.modules:
    uhid_stub = types.ModuleType("uhid")

    class _DummyEnum:
        UHID_DESTROY = 1
        UHID_OUTPUT_REPORT = 1
        UHID_FEATURE_REPORT = 0

    class _DummyBus:
        USB = 3

    class _DummyAsyncioBlockingUHID:
        def __init__(self, loop=None):
            self._loop = loop
            self._uhid = -1
            self._write_queue = []
            self._writer_registered = False

        def _write(self, event):
            pass

    class _DummyUHIDDevice:
        def __init__(self, *args, **kwargs):
            self.sent = []
            self.destroyed = False
            self.receive_output = None
            self.receive_close = None
            self.receive_open = None

        def send_input(self, data):
            self.sent.append(bytes(data))

        def destroy(self):
            self.destroyed = True

    uhid_stub.UHIDDevice = _DummyUHIDDevice
    uhid_stub._EventType = _DummyEnum
    uhid_stub._ReportType = _DummyEnum
    uhid_stub.AsyncioBlockingUHID = _DummyAsyncioBlockingUHID
    uhid_stub.Bus = _DummyBus
    sys.modules["uhid"] = uhid_stub

from fido2.ctap import CtapError, STATUS
from fido2.hid import CAPABILITY
from fido2_hid_bridge import ctap_hid_device as mod
from fido2_hid_bridge.ctap_hid_device import (
    BROADCAST_CHANNEL,
    CTAPHIDDevice,
    CommandType,
    ERR_CHANNEL_BUSY,
    ERR_INVALID_CHANNEL,
    ERR_INVALID_CMD,
    ERR_INVALID_LEN,
    ERR_INVALID_SEQ,
    ERR_OTHER,
    MAX_CTAP_PAYLOAD_LEN,
    MAX_SIMULTANEOUS_CONNECTIONS,
    PatchedCtapPcscDevice,
    SW_CLA_NOT_SUPPORTED,
    SW_INS_NOT_SUPPORTED,
    SW_WRONG_LENGTH,
    validate_u2f_apdu,
)


class FakeUHIDDevice:
    def __init__(self):
        self.sent = []
        self.destroyed = False
        self.receive_output = None
        self.receive_close = None
        self.receive_open = None

    def send_input(self, data):
        self.sent.append(bytes(data))

    def destroy(self):
        self.destroyed = True


def make_init_packet(
    channel: bytes, cmd: int, payload: bytes = b"", lc: int | None = None
) -> list[int]:
    if lc is None:
        lc = len(payload)
    pkt = bytearray(65)
    pkt[0] = 0x00
    pkt[1:5] = channel
    pkt[5] = cmd | 0x80
    pkt[6] = (lc >> 8) & 0xFF
    pkt[7] = lc & 0xFF
    chunk = payload[:57]
    pkt[8 : 8 + len(chunk)] = chunk
    return list(pkt)


def make_cont_packet(channel: bytes, seq: int, payload: bytes) -> list[int]:
    pkt = bytearray(65)
    pkt[0] = 0x00
    pkt[1:5] = channel
    pkt[5] = seq & 0x7F
    chunk = payload[:59]
    pkt[6 : 6 + len(chunk)] = chunk
    return list(pkt)


def parse_response(pkt: bytes) -> tuple[bytes, int, int, bytes]:
    assert len(pkt) == 64
    cid = pkt[0:4]
    cmd = pkt[4] & 0x7F
    length = (pkt[5] << 8) | pkt[6]
    data = pkt[7 : 7 + length]
    return cid, cmd, length, data


class TestPyscardImports(unittest.TestCase):
    def test_core_pyscard_symbols_loaded(self):
        # Regression test for C1: PCSCContext removal in pyscard >= 2.2.2 must NOT break SCard imports
        self.assertIsNotNone(mod.SmartcardSystem)
        self.assertIsNotNone(mod.SCardEstablishContext)
        self.assertIsNotNone(mod.SCardListReaders)
        self.assertIsNotNone(mod.SCardGetStatusChange)
        self.assertIsNotNone(mod.SCardReleaseContext)
        self.assertIsNotNone(mod.SCardCancel)
        self.assertIsNotNone(mod.SCARD_LEAVE_CARD)


class TestU2FApduValidation(unittest.TestCase):
    def test_validate_u2f_apdu_blocks_select_and_malformed(self):
        # SELECT FIDO or PIV applet must be blocked (C2)
        select_piv = bytes.fromhex("00a4040009a0000003080000100000")
        self.assertEqual(validate_u2f_apdu(select_piv), SW_INS_NOT_SUPPORTED)
        # Non-zero CLA blocked
        self.assertEqual(validate_u2f_apdu(bytes.fromhex("80010000")), SW_CLA_NOT_SUPPORTED)
        # Short (<4 bytes) blocked
        self.assertEqual(validate_u2f_apdu(b""), SW_WRONG_LENGTH)
        self.assertEqual(validate_u2f_apdu(b"\x00\x03\x00"), SW_WRONG_LENGTH)
        # Ambiguous 5-byte non-zero Le blocked
        self.assertEqual(validate_u2f_apdu(b"\x00\x03\x00\x00\x05"), SW_WRONG_LENGTH)
        # Truncated Case 3S blocked
        self.assertEqual(validate_u2f_apdu(b"\x00\x01\x03\x00\x10\xaa\xbb"), SW_WRONG_LENGTH)

    def test_validate_u2f_apdu_allows_valid_u2f(self):
        # U2F_VERSION Case 1 / Case 2S(Le=00) / Case 2E
        self.assertIsNone(validate_u2f_apdu(b"\x00\x03\x00\x00"))
        self.assertIsNone(validate_u2f_apdu(b"\x00\x03\x00\x00\x00"))
        self.assertIsNone(validate_u2f_apdu(b"\x00\x03\x00\x00\x00\x00\x00"))
        # U2F_REGISTER Case 4E (64-byte payload)
        reg = b"\x00\x01\x03\x00\x00\x00\x40" + (b"\x11" * 64) + b"\x00\x00"
        self.assertIsNone(validate_u2f_apdu(reg))
        # U2F_AUTHENTICATE Case 3S
        auth = b"\x00\x02\x07\x00\x04\xaa\xbb\xcc\xdd"
        self.assertIsNone(validate_u2f_apdu(auth))


class TestCTAPHIDDevice(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.created_devices: list[FakeUHIDDevice] = []

        def factory():
            d = FakeUHIDDevice()
            self.created_devices.append(d)
            return d

        self.loop = asyncio.get_running_loop()
        self.bridge = CTAPHIDDevice(
            loop=self.loop, device_factory=factory, enable_pcsc_monitor=False
        )
        await self.bridge.start()

    async def asyncTearDown(self):
        self.bridge.stop()

    def _init_channel(
        self, nonce: bytes = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    ) -> bytes:
        assert self.bridge.device is not None
        before = len(self.bridge.device.sent)
        self.bridge.process_hid_message(
            make_init_packet(BROADCAST_CHANNEL, CommandType.INIT, nonce),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        self.assertEqual(len(self.bridge.device.sent), before + 1)
        cid, cmd, length, data = parse_response(self.bridge.device.sent[-1])
        self.assertEqual(cid, BROADCAST_CHANNEL)
        self.assertEqual(cmd, CommandType.INIT)
        self.assertEqual(length, 17)
        self.assertEqual(data[:8], nonce)
        return data[8:12]

    async def test_no_uhid_created_without_card(self):
        self.assertIsNone(self.bridge.device)
        self.assertEqual(len(self.created_devices), 0)

    async def test_dynamic_attach_detach_and_fast_init(self):
        self.bridge.attach_virtual_device("NFC Reader 00 00", int(CAPABILITY.CBOR))
        self.assertIsNotNone(self.bridge.device)
        self.assertEqual(len(self.created_devices), 1)
        uhid_dev = self.created_devices[0]

        t0 = time.monotonic()
        cid = self._init_channel()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.2)
        self.assertEqual(len(cid), 4)
        _, _, _, data = parse_response(uhid_dev.sent[-1])
        self.assertEqual(data[16], int(CAPABILITY.CBOR))

        self.bridge.detach_virtual_device()
        self.assertIsNone(self.bridge.device)
        self.assertTrue(uhid_dev.destroyed)
        self.assertEqual(self.bridge.allocated_channels, {})

    async def test_cbor_cancel_interrupts_and_sends_no_cancel_reply(self):
        self.bridge.attach_virtual_device("NFC Reader 00 00", int(CAPABILITY.CBOR))
        uhid_dev = self.created_devices[0]
        cid = self._init_channel()

        started = threading.Event()
        cancelled_seen = threading.Event()

        class FakeCtap:
            def call(self, cmd, data=b"", event=None, on_keepalive=None):
                started.set()
                if on_keepalive:
                    on_keepalive(STATUS.UPNEEDED)
                if event.wait(5.0):
                    cancelled_seen.set()
                    raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)
                return b"\x00"

            def close(self):
                pass

        self.bridge.chosen_device = FakeCtap()
        self.bridge._chosen_reader_name = "NFC Reader 00 00"

        self.bridge.process_hid_message(
            make_init_packet(cid, CommandType.CBOR, b"\x02\xa0"),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )

        await asyncio.to_thread(started.wait, 2.0)
        self.assertTrue(started.is_set())

        await asyncio.sleep(0.15)

        t_cancel = time.monotonic()
        self.bridge.process_hid_message(
            make_init_packet(cid, CommandType.CANCEL, b""),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )

        for _ in range(50):
            if self.bridge._busy_channel is None:
                break
            await asyncio.sleep(0.01)

        self.assertTrue(cancelled_seen.is_set())
        self.assertLess(time.monotonic() - t_cancel, 0.5)
        self.assertIsNone(self.bridge._busy_channel)

        packets = [parse_response(p) for p in uhid_dev.sent[1:]]
        cmds = [p[1] for p in packets]

        self.assertNotIn(CommandType.CANCEL, cmds)
        ka_packets = [p for p in packets if p[1] == CommandType.KEEPALIVE]
        self.assertGreaterEqual(len(ka_packets), 1)
        self.assertIn(bytes([int(STATUS.UPNEEDED)]), [p[3] for p in ka_packets])
        final_cid, final_cmd, final_len, final_data = packets[-1]
        self.assertEqual(final_cid, cid)
        self.assertEqual(final_cmd, CommandType.CBOR)
        self.assertEqual(final_len, 1)
        self.assertEqual(final_data, bytes([CtapError.ERR.KEEPALIVE_CANCEL]))

    async def test_cancel_when_idle_and_invalid_cancel_len(self):
        self.bridge.attach_virtual_device("NFC Reader 00 00", int(CAPABILITY.CBOR))
        uhid_dev = self.created_devices[0]
        cid = self._init_channel()
        count_before = len(uhid_dev.sent)

        # Valid idle CANCEL -> no packet
        self.bridge.process_hid_message(
            make_init_packet(cid, CommandType.CANCEL, b""),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        self.assertEqual(len(uhid_dev.sent), count_before)

        # Invalid CANCEL with non-zero length -> ERR_INVALID_LEN (L1)
        self.bridge.process_hid_message(
            make_init_packet(cid, CommandType.CANCEL, b"\x01"),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        self.assertEqual(parse_response(uhid_dev.sent[-1])[3], bytes([ERR_INVALID_LEN]))

    async def test_continuation_packet_cannot_bypass_busy_channel(self):
        # Regression test for H2
        self.bridge.attach_virtual_device("NFC Reader 00 00", int(CAPABILITY.CBOR))
        uhid_dev = self.created_devices[0]
        cid1 = self._init_channel(b"\x11" * 8)
        cid2 = self._init_channel(b"\x22" * 8)

        started = threading.Event()
        release = threading.Event()

        class BlockingCtap:
            def call(self, cmd, data=b"", event=None, on_keepalive=None):
                started.set()
                release.wait(2.0)
                return b"\x00\xa0"

            def close(self):
                pass

        self.bridge.chosen_device = BlockingCtap()
        self.bridge._chosen_reader_name = "NFC Reader 00 00"

        # cid1 starts a multi-packet CBOR message (incomplete -> _busy_channel still None)
        self.bridge.process_hid_message(
            make_init_packet(cid1, CommandType.CBOR, b"A" * 57, lc=80),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        # cid2 starts and occupies _busy_channel
        self.bridge.process_hid_message(
            make_init_packet(cid2, CommandType.CBOR, b"\x04"),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        await asyncio.to_thread(started.wait, 2.0)
        busy_tx_id = self.bridge._active_tx_id

        # cid1 sends continuation packet trying to bypass _busy_channel -> MUST get ERR_CHANNEL_BUSY
        self.bridge.process_hid_message(
            make_cont_packet(cid1, 0, b"B" * 23),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        r_cid, r_cmd, _, r_data = parse_response(uhid_dev.sent[-1])
        self.assertEqual(r_cid, cid1)
        self.assertEqual(r_cmd, CommandType.ERROR)
        self.assertEqual(r_data, bytes([ERR_CHANNEL_BUSY]))
        # cid2's active transaction must remain intact
        self.assertEqual(self.bridge._busy_channel, cid2.hex())
        self.assertEqual(self.bridge._active_tx_id, busy_tx_id)

        release.set()
        for _ in range(50):
            if self.bridge._busy_channel is None:
                break
            await asyncio.sleep(0.01)

    async def test_malformed_init_does_not_abort_busy_channel(self):
        # Regression test for L1.3
        self.bridge.attach_virtual_device("NFC Reader 00 00", int(CAPABILITY.CBOR))
        uhid_dev = self.created_devices[0]
        cid = self._init_channel(b"\xaa" * 8)

        started = threading.Event()
        release = threading.Event()

        class SlowCtap:
            def call(self, cmd, data=b"", event=None, on_keepalive=None):
                started.set()
                release.wait(2.0)
                return b"\x00\x55"

            def close(self):
                pass

        self.bridge.chosen_device = SlowCtap()
        self.bridge._chosen_reader_name = "NFC Reader 00 00"
        self.bridge.process_hid_message(
            make_init_packet(cid, CommandType.CBOR, b"\x04"),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        await asyncio.to_thread(started.wait, 2.0)

        # Malformed INIT (lc=3 instead of 8) on busy channel must error WITHOUT cancelling active tx
        self.bridge.process_hid_message(
            make_init_packet(cid, CommandType.INIT, b"\x01\x02\x03"),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        self.assertEqual(parse_response(uhid_dev.sent[-1])[3], bytes([ERR_INVALID_LEN]))
        self.assertEqual(self.bridge._busy_channel, cid.hex())
        self.assertFalse(self.bridge._active_cancel_event.is_set())

        release.set()
        for _ in range(50):
            if self.bridge._busy_channel is None:
                break
            await asyncio.sleep(0.01)
        # Active CBOR still delivered its result
        self.assertEqual(parse_response(uhid_dev.sent[-1])[3], b"\x00\x55")

    async def test_msg_blocks_select_and_respects_nmsg(self):
        # Regression test for C2 & L2
        # Case 1: Card supports U2F (NMSG bit = 0), but SELECT APDU is rejected with SW=6D00
        self.bridge.attach_virtual_device("NFC Reader 00 00", int(CAPABILITY.CBOR))
        uhid_dev = self.created_devices[0]
        cid = self._init_channel()

        called = []

        class SpyCtap:
            def call(self, cmd, data=b"", event=None, on_keepalive=None):
                called.append((cmd, data))
                return b"U2F_V2\x90\x00"

            def close(self):
                pass

        self.bridge.chosen_device = SpyCtap()
        self.bridge._chosen_reader_name = "NFC Reader 00 00"

        select_piv = bytes.fromhex("00a4040009a0000003080000100000")
        self.bridge.process_hid_message(
            make_init_packet(cid, CommandType.MSG, select_piv),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        r_cid, r_cmd, _, r_data = parse_response(uhid_dev.sent[-1])
        self.assertEqual(r_cid, cid)
        self.assertEqual(r_cmd, CommandType.MSG)
        self.assertEqual(r_data, SW_INS_NOT_SUPPORTED)
        self.assertEqual(called, [], "SELECT APDU must never reach PC/SC")

        # Case 2: Card sets CAPABILITY.NMSG -> CTAPHID_MSG rejected with ERR_INVALID_CMD
        self.bridge.attach_virtual_device(
            "NFC Reader 00 00", int(CAPABILITY.CBOR | CAPABILITY.NMSG)
        )
        uhid_dev2 = self.created_devices[1]
        cid2 = self._init_channel()
        self.bridge.process_hid_message(
            make_init_packet(cid2, CommandType.MSG, b"\x00\x03\x00\x00\x00"),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        self.assertEqual(parse_response(uhid_dev2.sent[-1])[3], bytes([ERR_INVALID_CMD]))

    async def test_protocol_hardening_and_lru_channel_eviction(self):
        self.bridge.attach_virtual_device("NFC Reader 00 00", int(CAPABILITY.CBOR))
        uhid_dev = self.created_devices[0]
        cid = self._init_channel()

        # Host-sent KEEPALIVE and ERROR must be rejected with ERR_INVALID_CMD (L1.1)
        self.bridge.process_hid_message(
            make_init_packet(cid, CommandType.KEEPALIVE, b"\x01"),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        self.assertEqual(parse_response(uhid_dev.sent[-1])[3], bytes([ERR_INVALID_CMD]))

        self.bridge.process_hid_message(
            make_init_packet(cid, CommandType.ERROR, b"\x01"),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        self.assertEqual(parse_response(uhid_dev.sent[-1])[3], bytes([ERR_INVALID_CMD]))

        # Spurious continuation packet on idle allocated channel or broadcast -> ignored silently (L1.5)
        before = len(uhid_dev.sent)
        self.bridge.process_hid_message(
            make_cont_packet(cid, 0, b"junk"), mod._ReportType.UHID_OUTPUT_REPORT
        )
        self.bridge.process_hid_message(
            make_cont_packet(BROADCAST_CHANNEL, 0, b"junk"),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        self.assertEqual(len(uhid_dev.sent), before)

        # Oversized response (> 7609 bytes) -> ERR_OTHER, never ValueError crash (M2)
        self.bridge._send_packets(cid, CommandType.CBOR, b"\x00" * (MAX_CTAP_PAYLOAD_LEN + 1))
        r_cid, r_cmd, _, r_data = parse_response(uhid_dev.sent[-1])
        self.assertEqual(r_cid, cid)
        self.assertEqual(r_cmd, CommandType.ERROR)
        self.assertEqual(r_data, bytes([ERR_OTHER]))

        # Channel table LRU eviction prevents channel-exhaustion DoS (M1)
        for i in range(MAX_SIMULTANEOUS_CONNECTIONS + 5):
            new_cid = self._init_channel(i.to_bytes(8, "big"))
            self.assertEqual(len(new_cid), 4)
        self.assertLessEqual(len(self.bridge.allocated_channels), MAX_SIMULTANEOUS_CONNECTIONS)

    async def test_process_close_deduplicates_and_serializes_pcsc_close(self):
        self.bridge.attach_virtual_device("NFC Reader 00 00", int(CAPABILITY.CBOR))
        self.bridge.process_open()
        cid = self._init_channel()

        started = threading.Event()
        events = []

        class SerializedCtap:
            def call(self, cmd, data=b"", event=None, on_keepalive=None):
                events.append("call_start")
                started.set()
                event.wait(2.0)
                time.sleep(0.03)
                events.append("call_end")
                raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)

            def close(self):
                events.append("close")

        self.bridge.chosen_device = SerializedCtap()
        self.bridge._chosen_reader_name = "NFC Reader 00 00"
        self.bridge.process_hid_message(
            make_init_packet(cid, CommandType.CBOR, b"\x04"),
            mod._ReportType.UHID_OUTPUT_REPORT,
        )
        await asyncio.to_thread(started.wait, 2.0)

        # Rapid open/close spam while worker is busy must only schedule 1 close (M1)
        for _ in range(10):
            self.bridge.process_close()
            self.bridge.process_open()
        self.bridge.process_close()

        await asyncio.sleep(0.15)
        self.assertEqual(events, ["call_start", "call_end", "close"])
        self.assertIsNone(self.bridge.chosen_device)

    async def test_get_pcsc_device_refuses_none_reader(self):
        # Regression test for M3: never fall back to global list_devices() when reader_name is None
        with self.assertRaises(RuntimeError):
            self.bridge.get_pcsc_device(reader_name=None)


class TestPatchedCtapPcscDevice(unittest.TestCase):
    def _make_dev(self, responses):
        dev = object.__new__(PatchedCtapPcscDevice)
        dev.use_ext_apdu = False
        dev._cbor_p1 = 0x80
        it = iter(responses)
        dev.apdu_exchange = lambda apdu, protocol=None: next(it)
        return dev

    def test_p1_fallback_and_6cxx_and_61xx_chaining(self):
        dev = self._make_dev(
            [
                (b"", 0x6A, 0x86),
                (b"", 0x6C, 0x02),
                (b"\x00\x01", 0x61, 0x02),
                (b"\x02\x03", 0x90, 0x00),
            ]
        )
        res = dev._call_cbor(b"\x04")
        self.assertEqual(res, b"\x00\x01\x02\x03")
        self.assertEqual(dev._cbor_p1, 0x00)

    def test_empty_61xx_aborts_instead_of_infinite_loop(self):
        # Regression test for H3
        dev = object.__new__(PatchedCtapPcscDevice)
        dev.use_ext_apdu = False
        dev._cbor_p1 = 0x80
        calls = 0

        def exchange(apdu, protocol=None):
            nonlocal calls
            calls += 1
            return (b"", 0x61, 0x00)

        dev.apdu_exchange = exchange
        with self.assertRaises(CtapError) as ctx:
            dev._chain_apdus(0x80, 0x10, 0x80, 0x00, b"\x04")
        self.assertEqual(ctx.exception.code, CtapError.ERR.OTHER)
        self.assertLessEqual(calls, 3)

    def test_capability_nmsg_spec_polarity(self):
        # Regression test for L2: NMSG=1 means does NOT support MSG; NMSG=0 means supports U2F/MSG
        class FakeConn:
            def __init__(self, select_resp, cbor_ok=True):
                self._select_resp = select_resp
                self._cbor_ok = cbor_ok

            def connect(self, disposition=None):
                pass

            def transmit(self, apdu, protocol=None):
                if bytes(apdu[:4]) == b"\x00\xa4\x04\x00":
                    return list(self._select_resp), 0x90, 0x00
                if self._cbor_ok:
                    return [0x00, 0xA0], 0x90, 0x00
                return [], 0x6A, 0x82

        # Both U2F + CTAP2 -> CBOR set, NMSG NOT set
        dev_both = PatchedCtapPcscDevice(FakeConn(b"U2F_V2", cbor_ok=True), "R1")
        self.assertEqual(dev_both.capabilities, CAPABILITY.CBOR)

        # CTAP2-only (SELECT returns FIDO_2_0) -> CBOR | NMSG
        dev_cbor_only = PatchedCtapPcscDevice(FakeConn(b"FIDO_2_0", cbor_ok=True), "R2")
        self.assertEqual(dev_cbor_only.capabilities, CAPABILITY.CBOR | CAPABILITY.NMSG)

        # U2F-only -> CAPABILITY(0) (NMSG NOT set, CBOR NOT set)
        dev_u2f_only = PatchedCtapPcscDevice(FakeConn(b"U2F_V2", cbor_ok=False), "R3")
        self.assertEqual(dev_u2f_only.capabilities, CAPABILITY(0))

    def test_sw_update_empty_and_immediate_cancel(self):
        cancel_ev = threading.Event()
        calls = []

        def exchange(apdu, protocol=None):
            calls.append(apdu)
            if len(calls) == 1:
                return (b"", 0x91, 0x00)
            return (b"\x02", 0x91, 0x00)

        dev = object.__new__(PatchedCtapPcscDevice)
        dev.use_ext_apdu = False
        dev._cbor_p1 = 0x80
        dev.apdu_exchange = exchange

        seen_ka = []

        def on_ka(st):
            seen_ka.append(st)
            cancel_ev.set()

        t0 = time.monotonic()
        with self.assertRaises(CtapError) as ctx:
            dev._call_cbor(b"\x02\xa0", event=cancel_ev, on_keepalive=on_ka)
        self.assertEqual(ctx.exception.code, CtapError.ERR.KEEPALIVE_CANCEL)
        self.assertEqual(seen_ka, [STATUS.UPNEEDED])
        self.assertLess(time.monotonic() - t0, 0.2)


class TestPCSCMonitorLifecycle(unittest.IsolatedAsyncioTestCase):
    async def test_monitor_attaches_ignores_inuse_toggle_and_detaches(self):
        created = []

        def factory():
            d = FakeUHIDDevice()
            created.append(d)
            return d

        loop = asyncio.get_running_loop()
        bridge = CTAPHIDDevice(
            loop=loop, device_factory=factory, enable_pcsc_monitor=False
        )
        await bridge.start()

        probe_calls = []

        def fake_probe(rname):
            probe_calls.append(rname)
            return int(CAPABILITY.CBOR)

        reader = "ACS ACR122U 00 00"
        atr = [0x3B, 0x80, 0x80, 0x01, 0x01]
        pnp = mod.PNP_READER_NAME
        ev_present = (1 << 16) | mod.SCARD_STATE_PRESENT
        ev_present_inuse = (
            (1 << 16) | mod.SCARD_STATE_PRESENT | 0x0100 | mod.SCARD_STATE_CHANGED
        )
        ev_removed = (2 << 16) | mod.SCARD_STATE_CHANGED

        step = {"n": 0}
        detached_done = threading.Event()

        def fake_get_status(hctx, timeout, states):
            step["n"] += 1
            n = step["n"]
            if n == 1:
                return mod.SCARD_S_SUCCESS, [(reader, ev_present, atr), (pnp, 0, [])]
            if n == 2:
                return mod.SCARD_S_SUCCESS, [(reader, ev_present_inuse, atr), (pnp, 0, [])]
            if n == 3:
                return mod.SCARD_S_SUCCESS, [(reader, ev_removed, []), (pnp, 0, [])]
            detached_done.set()
            bridge._stop_event.set()
            return mod.SCARD_E_TIMEOUT, states

        with (
            mock.patch.object(
                mod, "SCardEstablishContext", return_value=(mod.SCARD_S_SUCCESS, 1234)
            ),
            mock.patch.object(
                mod, "SCardReleaseContext", return_value=mod.SCARD_S_SUCCESS
            ),
            mock.patch.object(
                mod, "SCardListReaders", return_value=(mod.SCARD_S_SUCCESS, [reader])
            ),
            mock.patch.object(mod, "SCardGetStatusChange", side_effect=fake_get_status),
            mock.patch.object(bridge, "_probe_fido_reader", side_effect=fake_probe),
        ):
            t = threading.Thread(target=bridge._pcsc_monitor_loop, daemon=True)
            t.start()
            await asyncio.to_thread(detached_done.wait, 3.0)
            t.join(timeout=2.0)
            await asyncio.sleep(0.05)

        bridge.stop()

        self.assertEqual(probe_calls, [reader])
        self.assertEqual(len(created), 1)
        self.assertTrue(created[0].destroyed)
        self.assertIsNone(bridge.device)


if __name__ == "__main__":
    unittest.main()
