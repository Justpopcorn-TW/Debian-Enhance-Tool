#!/usr/bin/python3
"""Automated tests for fido2-pam-gui process resolution, D-Bus watcher, and GTK4 CSS."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import pwd
import subprocess
import sys
import tempfile
import time
import unittest

LIBEXEC_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "libexec")
)
sys.path.insert(0, LIBEXEC_DIR)

import fido2_process_info as info  # noqa: E402


def _load_script_module(name: str, filename: str):
    path = os.path.join(LIBEXEC_DIR, filename)
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestArgvParsers(unittest.TestCase):
    def test_parse_sudo_argv(self) -> None:
        self.assertEqual(
            info.parse_sudo_argv(["sudo", "apt", "update"]),
            ("root", False, ["apt", "update"]),
        )
        self.assertEqual(
            info.parse_sudo_argv(["sudo", "-u", "postgres", "-E", "psql"]),
            ("postgres", False, ["psql"]),
        )
        self.assertEqual(
            info.parse_sudo_argv(["sudo", "-i"]),
            ("root", True, []),
        )
        self.assertEqual(
            info.parse_sudo_argv(["sudo", "--user=admin", "--", "-k"]),
            ("admin", False, ["-k"]),
        )

    def test_parse_pkexec_argv(self) -> None:
        self.assertEqual(
            info.parse_pkexec_argv(["pkexec", "--disable-internal-agent", "/usr/sbin/gparted"]),
            ("root", ["/usr/sbin/gparted"]),
        )
        self.assertEqual(
            info.parse_pkexec_argv(["pkexec", "--user", "alice", "/usr/bin/id"]),
            ("alice", ["/usr/bin/id"]),
        )

    def test_short_cmd_label_truncates_multiline_script(self) -> None:
        long_script = "line1\n/usr/bin/foo\n" + ("x" * 200)
        label = info._short_cmd_label([long_script])
        self.assertNotIn("\n", label)
        self.assertLessEqual(len(label), 64)
        self.assertTrue(label.endswith("..."))


class TestPolicyAndDesktopResolution(unittest.TestCase):
    def test_gparted_policy_localized_zh_tw(self) -> None:
        pol = info.resolve_polkit_policy(
            exec_path="/usr/sbin/gparted",
            lang="zh_TW.UTF-8",
        )
        if not os.path.exists("/usr/share/polkit-1/actions/org.gnome.gparted.policy"):
            self.skipTest("org.gnome.gparted.policy not installed")
        self.assertIsNotNone(pol)
        assert pol is not None
        self.assertEqual(pol.action_id, "org.gnome.gparted")
        self.assertEqual(pol.icon_name, "gparted")
        self.assertIn("GParted", pol.message)
        self.assertNotEqual(pol.message, pol.default_message)

    def test_desktop_resolver_common_apps(self) -> None:
        resolver = info.DesktopResolver()
        term = resolver.lookup("", "gnome-terminal-server")
        self.assertIsNotNone(term)
        assert term is not None
        self.assertEqual(term[1], "org.gnome.Terminal")

        if os.path.exists("/usr/share/applications/gparted.desktop"):
            gp = resolver.lookup("/usr/sbin/gparted", "gparted")
            self.assertEqual(gp, ("GParted", "gparted"))


class TestDialogContextBuilder(unittest.TestCase):
    def test_polkit_context_from_live_json_non_pkexec(self) -> None:
        pw = pwd.getpwuid(os.getuid())
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(
                {
                    "updated_at": time.time(),
                    "requests": [
                        {
                            "ts": time.time(),
                            "cookie": "2-test-cookie",
                            "action_id": "org.freedesktop.accounts.user-administration",
                            "message": "若要變更使用者資料需要核對身分",
                            "icon_name": "",
                            "details": {},
                            "uids": [pw.pw_uid],
                            "caller_pid": 999999,
                            "caller_uid": pw.pw_uid,
                            "comm": "gnome-control-center",
                            "exe": "/usr/bin/gnome-control-center",
                            "argv": ["/usr/bin/gnome-control-center"],
                            "cmdline": "/usr/bin/gnome-control-center",
                            "ancestors": [
                                {
                                    "pid": 2000,
                                    "comm": "gnome-shell",
                                    "exe": "/usr/bin/gnome-shell",
                                    "argv": ["/usr/bin/gnome-shell"],
                                    "cmdline": "/usr/bin/gnome-shell",
                                }
                            ],
                        }
                    ],
                },
                tf,
            )
            tmp_path = tf.name

        try:
            ctx = info.build_dialog_context(
                service="polkit-1",
                pw=pw,
                lang="zh_TW.UTF-8",
                polkit_context_path=tmp_path,
            )
        finally:
            os.unlink(tmp_path)

        self.assertEqual(ctx["action_id"], "org.freedesktop.accounts.user-administration")
        self.assertIn("gnome-control-center", ctx["process_label"])
        self.assertIn("999999", ctx["process_label"])
        self.assertEqual(ctx["message"], "若要變更使用者資料需要核對身分")
        self.assertEqual(ctx["icon_name"], "org.gnome.Settings")

    def test_polkit_context_pkexec_gparted_strips_pkexec_clutter(self) -> None:
        pw = pwd.getpwuid(os.getuid())
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(
                {
                    "updated_at": time.time(),
                    "requests": [
                        {
                            "ts": time.time(),
                            "cookie": "2-gparted",
                            "action_id": "org.gnome.gparted",
                            "message": "Authentication is required to run the GParted Partition Editor as root",
                            "icon_name": "gparted",
                            "details": {"program": "/usr/sbin/gparted"},
                            "uids": [pw.pw_uid],
                            "caller_pid": 25341,
                            "caller_uid": pw.pw_uid,
                            "comm": "pkexec",
                            "exe": "/usr/bin/pkexec",
                            "argv": ["pkexec", "--disable-internal-agent", "/usr/sbin/gparted"],
                            "cmdline": "pkexec --disable-internal-agent /usr/sbin/gparted",
                            "ancestors": [
                                {
                                    "pid": 25340,
                                    "comm": "sh",
                                    "exe": "/bin/dash",
                                    "argv": ["/bin/sh", "/usr/sbin/gparted"],
                                    "cmdline": "/bin/sh /usr/sbin/gparted",
                                },
                                {
                                    "pid": 2000,
                                    "comm": "gnome-shell",
                                    "exe": "/usr/bin/gnome-shell",
                                    "argv": ["/usr/bin/gnome-shell"],
                                    "cmdline": "/usr/bin/gnome-shell",
                                },
                            ],
                        }
                    ],
                },
                tf,
            )
            tmp_path = tf.name

        try:
            ctx = info.build_dialog_context(
                service="polkit-1",
                pw=pw,
                lang="zh_TW.UTF-8",
                polkit_context_path=tmp_path,
            )
        finally:
            os.unlink(tmp_path)

        self.assertEqual(ctx["app_name"], "GParted")
        self.assertEqual(ctx["icon_name"], "gparted")
        self.assertNotIn("pkexec", ctx["process_label"].lower())
        self.assertIn("25340", ctx["process_label"])
        self.assertEqual(ctx["command"], "/usr/sbin/gparted")
        self.assertIn("GParted", ctx["message"])

    def test_sudo_context_uses_live_proc_node(self) -> None:
        pw = pwd.getpwuid(os.getuid())
        proc = subprocess.Popen(["sleep", "2"])
        try:
            ctx = info.build_dialog_context(
                service="sudo",
                pw=pw,
                lang="zh_TW.UTF-8",
                sudo_pid=proc.pid,
            )
        finally:
            proc.terminate()
            proc.wait()

        self.assertEqual(ctx["service"], "sudo")
        self.assertIn("sleep 2", ctx["command"])
        self.assertIn(str(os.getpid()), ctx["process_label"])
        self.assertIn("2", ctx["message"])
        self.assertEqual(
            ctx["card_removed"],
            "已移除實體通行密鑰，請重新插入或改用密碼。",
        )

    def test_dialog_strings_card_removed_locales(self) -> None:
        self.assertEqual(
            info.DialogStrings.for_locale("zh_TW.UTF-8").card_removed,
            "已移除實體通行密鑰，請重新插入或改用密碼。",
        )
        self.assertEqual(
            info.DialogStrings.for_locale("zh_CN.UTF-8").card_removed,
            "已移除实体通行密钥，请重新插入或改用密码。",
        )
        self.assertEqual(
            info.DialogStrings.for_locale("en_US.UTF-8").card_removed,
            "Physical passkey removed. Reinsert or use password.",
        )


class TestPolkitDBusWatcherIntegration(unittest.TestCase):
    def test_watcher_records_and_clears_polkit_requests(self) -> None:
        from gi.repository import Gio, GLib

        with tempfile.TemporaryDirectory() as tmpdir:
            bus_sock = os.path.join(tmpdir, "bus")
            state_json = os.path.join(tmpdir, "polkit-context.json")
            bus_proc = subprocess.Popen(
                [
                    "dbus-daemon",
                    "--session",
                    f"--address=unix:path={bus_sock}",
                    "--nopidfile",
                    "--nofork",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            watcher_proc = None
            try:
                for _ in range(40):
                    if os.path.exists(bus_sock):
                        break
                    time.sleep(0.05)
                addr = f"unix:path={bus_sock}"

                watcher_proc = subprocess.Popen(
                    [
                        sys.executable,
                        os.path.join(LIBEXEC_DIR, "fido2-polkit-watch"),
                        "--bus-address",
                        addr,
                        "--output",
                        state_json,
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                for _ in range(50):
                    if os.path.exists(state_json):
                        break
                    time.sleep(0.05)
                self.assertTrue(os.path.exists(state_json))
                mode = os.stat(state_json).st_mode & 0o777
                self.assertEqual(mode, 0o600)

                cli = Gio.DBusConnection.new_for_address_sync(
                    addr,
                    Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
                    | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
                    None,
                    None,
                )
                uid = os.getuid()
                # Simulate CheckAuthorization + BeginAuthentication on D-Bus
                for method, iface, sig, params in [
                    (
                        "CheckAuthorization",
                        "org.freedesktop.PolicyKit1.Authority",
                        "((sa{sv})sa{ss}us)",
                        (
                            ("unix-process", {"pid": GLib.Variant("u", os.getpid())}),
                            "org.gnome.gparted",
                            {"program": "/usr/sbin/gparted"},
                            1,
                            "cancel-1",
                        ),
                    ),
                    (
                        "BeginAuthentication",
                        "org.freedesktop.PolicyKit1.AuthenticationAgent",
                        "(sssa{ss}sa(sa{sv}))",
                        (
                            "org.gnome.gparted",
                            "Authentication is required to run the GParted Partition Editor as root",
                            "gparted",
                            {"program": "/usr/sbin/gparted"},
                            "cookie-42",
                            [("unix-user", {"uid": GLib.Variant("u", uid)})],
                        ),
                    ),
                ]:
                    try:
                        cli.call_sync(
                            "org.freedesktop.PolicyKit1",
                            "/org/freedesktop/PolicyKit1/Authority",
                            iface,
                            method,
                            GLib.Variant(sig, params),
                            None,
                            Gio.DBusCallFlags.NONE,
                            300,
                            None,
                        )
                    except GLib.GError:
                        # Expected because no polkitd owns the test bus name
                        pass

                data = {}
                for _ in range(40):
                    with open(state_json, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if data.get("requests"):
                        break
                    time.sleep(0.05)

                reqs = data.get("requests", [])
                self.assertEqual(len(reqs), 1)
                self.assertEqual(reqs[0]["action_id"], "org.gnome.gparted")
                self.assertEqual(reqs[0]["caller_pid"], os.getpid())
                self.assertEqual(reqs[0]["uids"], [uid])

                # Simulate completion
                try:
                    cli.call_sync(
                        "org.freedesktop.PolicyKit1",
                        "/org/freedesktop/PolicyKit1/Authority",
                        "org.freedesktop.PolicyKit1.Authority",
                        "AuthenticationAgentResponse2",
                        GLib.Variant("(us(sa{sv}))", (uid, "cookie-42", ("unix-user", {"uid": GLib.Variant("u", uid)}))),
                        None,
                        Gio.DBusCallFlags.NONE,
                        300,
                        None,
                    )
                except GLib.GError:
                    pass

                for _ in range(40):
                    with open(state_json, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if not data.get("requests"):
                        break
                    time.sleep(0.05)
                self.assertEqual(data.get("requests"), [])
            finally:
                if watcher_proc is not None:
                    watcher_proc.terminate()
                    watcher_proc.wait(timeout=5)
                    if watcher_proc.stderr is not None:
                        watcher_proc.stderr.close()
                bus_proc.terminate()
                bus_proc.wait(timeout=5)


class TestGtkDialogAndGateModules(unittest.TestCase):
    def test_dialog_css_parses_cleanly(self) -> None:
        import gi

        gi.require_version("Gtk", "4.0")
        from gi.repository import Gtk

        dialog_mod = _load_script_module("fido2_pin_dialog_mod", "fido2-pin-dialog")
        provider = Gtk.CssProvider()
        errors: list[tuple[int, str]] = []
        provider.connect(
            "parsing-error",
            lambda _p, sec, err: errors.append(
                (sec.get_start_location().lines, err.message)
            ),
        )
        provider.load_from_string(dialog_mod.GNOME_MODAL_CSS)
        self.assertEqual(errors, [])

    def test_dialog_tooltip_and_context_fallback(self) -> None:
        dialog_mod = _load_script_module("fido2_pin_dialog_mod2", "fido2-pin-dialog")
        ctx = dialog_mod._load_dialog_context()
        self.assertIn("title", ctx)
        self.assertIn("username", ctx)
        strings = info.DialogStrings.for_locale("zh_TW.UTF-8")
        tip = dialog_mod._build_process_tooltip(
            {
                "app_name": "GParted",
                "process_label": "GParted (gparted · PID 25340)",
                "caller_chain": "gnome-shell",
                "raw_command": "pkexec --disable-internal-agent /usr/sbin/gparted",
                "action_id": "org.gnome.gparted",
                "target_user": "root",
            },
            strings,
        )
        self.assertIn("GParted", tip)
        self.assertIn("org.gnome.gparted", tip)

    def test_pam_gate_pipe_helpers_and_imports(self) -> None:
        gate_mod = _load_script_module("fido2_pam_gate_mod", "fido2-pam-gate")
        self.assertTrue(callable(gate_mod.authenticate_via_gui))
        self.assertTrue(callable(gate_mod.probe_fido_pcsc_state))
        r_fd, w_fd = os.pipe()
        try:
            os.write(w_fd, b'{"pin": "1234"}\n{"pin": "5678"}\n')
            buf = bytearray()
            self.assertEqual(gate_mod._read_pipe_line(r_fd, buf, 1.0), b'{"pin": "1234"}')
            self.assertEqual(gate_mod._read_pipe_line(r_fd, buf, 1.0), b'{"pin": "5678"}')
        finally:
            os.close(r_fd)
            os.close(w_fd)

    def test_pam_gate_probe_three_states_and_wait_phase(self) -> None:
        from unittest import mock

        gate_mod = _load_script_module("fido2_pam_gate_states_mod", "fido2-pam-gate")

        # 1. No readers (and no physical USB-HID FIDO key) -> "no_reader"
        with (
            mock.patch.object(gate_mod, "DEFAULT_HIDRAW_SYSFS", "/nonexistent-hidraw-sysfs"),
            mock.patch.object(gate_mod, "SCardEstablishContext", return_value=(gate_mod.SCARD_S_SUCCESS, 1)),
            mock.patch.object(gate_mod, "SCardListReaders", return_value=(gate_mod.SCARD_S_SUCCESS, [])),
            mock.patch.object(gate_mod, "SCardReleaseContext"),
        ):
            self.assertEqual(gate_mod.probe_fido_pcsc_state(), "no_reader")

        # 2. Reader present, empty slot -> "waiting_card"
        with (
            mock.patch.object(gate_mod, "DEFAULT_HIDRAW_SYSFS", "/nonexistent-hidraw-sysfs"),
            mock.patch.object(gate_mod, "SCardEstablishContext", return_value=(gate_mod.SCARD_S_SUCCESS, 1)),
            mock.patch.object(gate_mod, "SCardListReaders", return_value=(gate_mod.SCARD_S_SUCCESS, ["Reader A"])),
            mock.patch.object(
                gate_mod,
                "SCardGetStatusChange",
                return_value=(gate_mod.SCARD_S_SUCCESS, [("Reader A", 0, [])]),
            ),
            mock.patch.object(gate_mod, "SCardReleaseContext"),
        ):
            self.assertEqual(gate_mod.probe_fido_pcsc_state(), "waiting_card")

        # 3. Reader present with FIDO2 card (SW=9000) -> "card_ready"
        with (
            mock.patch.object(gate_mod, "DEFAULT_HIDRAW_SYSFS", "/nonexistent-hidraw-sysfs"),
            mock.patch.object(gate_mod, "SCardEstablishContext", return_value=(gate_mod.SCARD_S_SUCCESS, 1)),
            mock.patch.object(gate_mod, "SCardListReaders", return_value=(gate_mod.SCARD_S_SUCCESS, ["Reader A"])),
            mock.patch.object(
                gate_mod,
                "SCardGetStatusChange",
                return_value=(gate_mod.SCARD_S_SUCCESS, [("Reader A", gate_mod.SCARD_STATE_PRESENT, [])]),
            ),
            mock.patch.object(
                gate_mod,
                "SCardConnect",
                return_value=(gate_mod.SCARD_S_SUCCESS, 99, gate_mod.SCARD_PROTOCOL_T1),
            ),
            mock.patch.object(
                gate_mod,
                "SCardTransmit",
                return_value=(gate_mod.SCARD_S_SUCCESS, [0x46, 0x49, 0x90, 0x00]),
            ),
            mock.patch.object(gate_mod, "SCardDisconnect"),
            mock.patch.object(gate_mod, "SCardReleaseContext"),
        ):
            self.assertEqual(gate_mod.probe_fido_pcsc_state(), "card_ready")

        # 3b. Post-verify present_is_ready=True returns "card_ready" even when SCardConnect
        #     would fail with SCARD_W_UNPOWERED_CARD (pyscard disconnect after wrong PIN),
        #     but still returns "waiting_card" if SCARD_STATE_PRESENT is actually cleared.
        with (
            mock.patch.object(gate_mod, "DEFAULT_HIDRAW_SYSFS", "/nonexistent-hidraw-sysfs"),
            mock.patch.object(gate_mod, "SCardEstablishContext", return_value=(gate_mod.SCARD_S_SUCCESS, 1)),
            mock.patch.object(gate_mod, "SCardListReaders", return_value=(gate_mod.SCARD_S_SUCCESS, ["Reader A"])),
            mock.patch.object(
                gate_mod,
                "SCardGetStatusChange",
                return_value=(gate_mod.SCARD_S_SUCCESS, [("Reader A", gate_mod.SCARD_STATE_PRESENT, [])]),
            ),
            mock.patch.object(
                gate_mod,
                "SCardConnect",
                return_value=(gate_mod.SCARD_W_UNPOWERED_CARD, 0, 0),
            ),
            mock.patch.object(gate_mod, "SCardReleaseContext"),
        ):
            self.assertEqual(
                gate_mod.probe_fido_pcsc_state(retry_powerup=True, present_is_ready=True),
                "card_ready",
            )

        with (
            mock.patch.object(gate_mod, "DEFAULT_HIDRAW_SYSFS", "/nonexistent-hidraw-sysfs"),
            mock.patch.object(gate_mod, "SCardEstablishContext", return_value=(gate_mod.SCARD_S_SUCCESS, 1)),
            mock.patch.object(gate_mod, "SCardListReaders", return_value=(gate_mod.SCARD_S_SUCCESS, ["Reader A"])),
            mock.patch.object(
                gate_mod,
                "SCardGetStatusChange",
                return_value=(gate_mod.SCARD_S_SUCCESS, [("Reader A", 0, [])]),
            ),
            mock.patch.object(gate_mod, "SCardReleaseContext"),
        ):
            self.assertEqual(
                gate_mod.probe_fido_pcsc_state(retry_powerup=True, present_is_ready=True),
                "waiting_card",
            )

        # 4. _wait_card_phase transitions cleanly when card inserted
        sent_cmds: list[dict[str, object]] = []
        r_fd, w_fd = os.pipe()
        try:
            class FakeProc:
                stdin = None

            def fake_watch(_stop_ev, notify_w_fd):
                time.sleep(0.05)
                os.write(notify_w_fd, b"card_ready\n")

            with (
                mock.patch.object(gate_mod, "_watch_for_fido_card", side_effect=fake_watch),
                mock.patch.object(
                    gate_mod,
                    "_send_dialog_cmd",
                    side_effect=lambda _p, payload: (sent_cmds.append(payload), True)[1],
                ),
            ):
                ok = gate_mod._wait_card_phase(FakeProc(), r_fd, bytearray(), timeout_secs=2.0)
            self.assertTrue(ok)
            self.assertEqual(
                sent_cmds,
                [{"status": "card_ready", "pin_timeout": gate_mod.DIALOG_TIMEOUT_SECS}],
            )
        finally:
            os.close(r_fd)
            os.close(w_fd)

        # 5. _wait_card_phase returns False immediately on user cancel
        r_fd2, w_fd2 = os.pipe()
        try:
            class FakeProc2:
                stdin = None

            def slow_watch(stop_ev, _notify_w_fd):
                stop_ev.wait(timeout=2.0)

            os.write(w_fd2, b'{"action": "cancel"}\n')
            with mock.patch.object(gate_mod, "_watch_for_fido_card", side_effect=slow_watch):
                ok = gate_mod._wait_card_phase(FakeProc2(), r_fd2, bytearray(), timeout_secs=2.0)
            self.assertFalse(ok)
        finally:
            os.close(r_fd2)
            os.close(w_fd2)

    def test_watch_for_card_removal_events_and_no_interference(self) -> None:
        import threading
        from unittest import mock

        gate_mod = _load_script_module("fido2_pam_gate_watch_rm_mod", "fido2-pam-gate")

        # 1. Tracked FIDO card stays present (only INUSE/CHANGED toggles), then removed.
        #    Must NOT call _reader_has_fido_card again while SCARD_STATE_PRESENT remains set,
        #    and MUST call SCardReleaseContext BEFORE writing "card_removed\n".
        events_order: list[str] = []
        status_calls = 0

        def fake_get_status(_hctx, _timeout, states):
            nonlocal status_calls
            status_calls += 1
            if status_calls == 1:
                return (
                    gate_mod.SCARD_S_SUCCESS,
                    [
                        ("Reader A", gate_mod.SCARD_STATE_PRESENT, []),
                        (gate_mod.PNP_READER_NAME, 0, []),
                    ],
                )
            if status_calls == 2:
                # Simulate SCARD_STATE_INUSE toggling while card is STILL present
                return (
                    gate_mod.SCARD_S_SUCCESS,
                    [
                        ("Reader A", gate_mod.SCARD_STATE_PRESENT | gate_mod.SCARD_STATE_CHANGED | 0x0100, []),
                        (gate_mod.PNP_READER_NAME, 0, []),
                    ],
                )
            # Card removed while reader stays attached
            return (
                gate_mod.SCARD_S_SUCCESS,
                [
                    ("Reader A", gate_mod.SCARD_STATE_CHANGED, []),
                    (gate_mod.PNP_READER_NAME, 0, []),
                ],
            )

        r_fd, w_fd = os.pipe()
        real_write = os.write
        try:
            def tracked_write(fd, data):
                if fd == w_fd:
                    events_order.append(f"write:{data.decode().strip()}")
                return real_write(fd, data)

            with (
                mock.patch.object(gate_mod, "DEFAULT_HIDRAW_SYSFS", "/nonexistent-hidraw-sysfs"),
                mock.patch.object(gate_mod, "SCardEstablishContext", return_value=(gate_mod.SCARD_S_SUCCESS, 77)),
                mock.patch.object(gate_mod, "SCardListReaders", return_value=(gate_mod.SCARD_S_SUCCESS, ["Reader A"])),
                mock.patch.object(gate_mod, "SCardGetStatusChange", side_effect=fake_get_status),
                mock.patch.object(gate_mod, "_reader_has_fido_card", return_value=True) as mock_has_fido,
                mock.patch.object(
                    gate_mod,
                    "SCardReleaseContext",
                    side_effect=lambda _h: events_order.append("release"),
                ),
                mock.patch.object(gate_mod.os, "write", side_effect=tracked_write),
            ):
                gate_mod._watch_for_card_removal(threading.Event(), w_fd)

            self.assertEqual(os.read(r_fd, 64), b"card_removed\n")
            self.assertEqual(events_order, ["release", "write:card_removed"])
            # Initial check once; never called again while SCARD_STATE_PRESENT remained set
            self.assertEqual(mock_has_fido.call_count, 1)
        finally:
            os.close(r_fd)
            os.close(w_fd)

        # 2. Reader unplugged -> "no_reader\n" after release
        r_fd2, w_fd2 = os.pipe()
        try:
            with (
                mock.patch.object(gate_mod, "DEFAULT_HIDRAW_SYSFS", "/nonexistent-hidraw-sysfs"),
                mock.patch.object(gate_mod, "SCardEstablishContext", return_value=(gate_mod.SCARD_S_SUCCESS, 78)),
                mock.patch.object(gate_mod, "SCardListReaders", return_value=(gate_mod.SCARD_S_SUCCESS, [])),
                mock.patch.object(gate_mod, "SCardReleaseContext") as mock_rel,
            ):
                gate_mod._watch_for_card_removal(threading.Event(), w_fd2)
            self.assertEqual(os.read(r_fd2, 64), b"no_reader\n")
            mock_rel.assert_called_once_with(78)
        finally:
            os.close(r_fd2)
            os.close(w_fd2)

    def test_read_pin_or_card_removal_cases(self) -> None:
        from unittest import mock

        gate_mod = _load_script_module("fido2_pam_gate_read_pin_mod", "fido2-pam-gate")

        class DummyProc:
            stdin = None

        # 1. Card removed event
        r_fd, w_fd = os.pipe()
        try:
            def emit_card_removed(_stop_ev, notify_w_fd):
                time.sleep(0.03)
                os.write(notify_w_fd, b"card_removed\n")

            with mock.patch.object(gate_mod, "_watch_for_card_removal", side_effect=emit_card_removed):
                res = gate_mod._read_pin_or_card_removal(DummyProc(), r_fd, bytearray(), 2.0)
            self.assertEqual(res, ("card_removed", None))
        finally:
            os.close(r_fd)
            os.close(w_fd)

        # 2. Reader unplugged event
        r_fd, w_fd = os.pipe()
        try:
            def emit_no_reader(_stop_ev, notify_w_fd):
                time.sleep(0.03)
                os.write(notify_w_fd, b"no_reader\n")

            with mock.patch.object(gate_mod, "_watch_for_card_removal", side_effect=emit_no_reader):
                res = gate_mod._read_pin_or_card_removal(DummyProc(), r_fd, bytearray(), 2.0)
            self.assertEqual(res, ("no_reader", None))
        finally:
            os.close(r_fd)
            os.close(w_fd)

        # 3. PIN submitted (and buffered line handled first)
        r_fd, w_fd = os.pipe()
        try:
            def slow_watch(stop_ev, _notify_w_fd):
                stop_ev.wait(timeout=2.0)

            os.write(w_fd, b'{"pin": "123456"}\n')
            with mock.patch.object(gate_mod, "_watch_for_card_removal", side_effect=slow_watch):
                res = gate_mod._read_pin_or_card_removal(DummyProc(), r_fd, bytearray(), 2.0)
            self.assertEqual(res, ("pin", "123456"))

            # Already buffered in buf
            buf = bytearray(b'{"pin": "654321"}\n')
            with mock.patch.object(gate_mod, "_watch_for_card_removal", side_effect=AssertionError("should not start")):
                res_buf = gate_mod._read_pin_or_card_removal(DummyProc(), r_fd, buf, 2.0)
            self.assertEqual(res_buf, ("pin", "654321"))
        finally:
            os.close(r_fd)
            os.close(w_fd)

        # 4. Cancel action
        r_fd, w_fd = os.pipe()
        try:
            def slow_watch2(stop_ev, _notify_w_fd):
                stop_ev.wait(timeout=2.0)

            os.write(w_fd, b'{"action": "cancel"}\n')
            with mock.patch.object(gate_mod, "_watch_for_card_removal", side_effect=slow_watch2):
                res = gate_mod._read_pin_or_card_removal(DummyProc(), r_fd, bytearray(), 2.0)
            self.assertEqual(res, ("cancel", None))
        finally:
            os.close(r_fd)
            os.close(w_fd)

    def test_authenticate_via_gui_card_removal_and_reader_unplug_flows(self) -> None:
        from unittest import mock

        gate_mod = _load_script_module("fido2_pam_gate_auth_flows_mod", "fido2-pam-gate")
        pw = pwd.getpwuid(os.getuid())

        class FakeProc:
            def __init__(self, r_fd: int) -> None:
                self._r_fd = r_fd
                self.stdin = None
                self.stdout = self
                self._rc: int | None = None

            def fileno(self) -> int:
                return self._r_fd

            def close(self) -> None:
                pass

            def wait(self, timeout: float | None = None) -> int:
                self._rc = 0
                return 0

            def poll(self) -> int | None:
                return self._rc

            def terminate(self) -> None:
                self._rc = 0

            def kill(self) -> None:
                self._rc = 0

        # Case 1: Card removed while on PIN prompt -> transitions to wait_card -> reinserted -> PIN succeeds
        r_fd, w_fd = os.pipe()
        try:
            sent_cmds: list[dict[str, object]] = []
            read_events = iter([("card_removed", None), ("pin", "123456")])
            fake_proc = FakeProc(r_fd)
            with (
                mock.patch.object(gate_mod, "find_gui_session", return_value=("/run/user/1000", "wayland-0", {"LANG": "en_US.UTF-8"})),
                mock.patch.object(gate_mod, "_launch_pin_session", return_value=fake_proc),
                mock.patch.object(gate_mod, "_read_pin_or_card_removal", side_effect=lambda *_a: next(read_events)),
                mock.patch.object(gate_mod, "_wait_card_phase", return_value=True) as mock_wait,
                mock.patch.object(gate_mod, "probe_fido_pcsc_state", return_value="card_ready"),
                mock.patch.object(gate_mod, "verify_pin_with_pam", return_value=True) as mock_pam,
                mock.patch.object(gate_mod, "_send_dialog_cmd", side_effect=lambda _p, payload: (sent_cmds.append(payload), True)[1]),
            ):
                ok = gate_mod.authenticate_via_gui(pw, "sudo", initial_state="pin")
            self.assertTrue(ok)
            mock_wait.assert_called_once()
            mock_pam.assert_called_once_with(pw.pw_name, b"123456")
            self.assertEqual(sent_cmds[0]["status"], "wait_card")
            self.assertIn("removed", str(sent_cmds[0]["message"]).lower())
            self.assertEqual(sent_cmds[0]["wait_timeout"], gate_mod.WAIT_CARD_TIMEOUT_SECS)
            self.assertEqual(sent_cmds[1], {"status": "ok"})
        finally:
            os.close(r_fd)
            os.close(w_fd)

        # Case 2: Card removed mid-verification -> does NOT count as wrong PIN, sends wait_card, recovers
        r_fd, w_fd = os.pipe()
        try:
            sent_cmds = []
            # 1st PIN: card removed mid-verify (should NOT consume attempt!)
            # 2nd PIN: genuine wrong PIN (attempt 1 of 2 -> "error")
            # 3rd PIN: correct PIN (attempt 2 of 2 -> "ok")
            read_events = iter([("pin", "111111"), ("pin", "222222"), ("pin", "333333")])
            probe_states = iter([
                "card_ready",    # pre-flight 1
                "waiting_card",  # post-verify 1 (card removed mid-verify!)
                "card_ready",    # pre-flight 2
                "card_ready",    # post-verify 2 (real wrong PIN)
                "card_ready",    # pre-flight 3
            ])
            pam_results = iter([False, False, True])
            fake_proc = FakeProc(r_fd)
            with (
                mock.patch.object(gate_mod, "find_gui_session", return_value=("/run/user/1000", "wayland-0", {"LANG": "en_US.UTF-8"})),
                mock.patch.object(gate_mod, "_launch_pin_session", return_value=fake_proc),
                mock.patch.object(gate_mod, "_read_pin_or_card_removal", side_effect=lambda *_a: next(read_events)),
                mock.patch.object(gate_mod, "_wait_card_phase", return_value=True) as mock_wait,
                mock.patch.object(gate_mod, "probe_fido_pcsc_state", side_effect=lambda *_a, **_kw: next(probe_states)),
                mock.patch.object(gate_mod, "verify_pin_with_pam", side_effect=lambda *_a: next(pam_results)),
                mock.patch.object(gate_mod, "_send_dialog_cmd", side_effect=lambda _p, payload: (sent_cmds.append(payload), True)[1]),
            ):
                ok = gate_mod.authenticate_via_gui(pw, "sudo", initial_state="pin")
            self.assertTrue(ok)
            mock_wait.assert_called_once()
            self.assertEqual([c["status"] for c in sent_cmds], ["wait_card", "error", "ok"])
        finally:
            os.close(r_fd)
            os.close(w_fd)

        # Case 3: Reader unplugged mid-verification -> sends abort & returns False without "Wrong PIN"
        r_fd, w_fd = os.pipe()
        try:
            sent_cmds = []
            read_events = iter([("pin", "111111")])
            probe_states = iter(["card_ready", "no_reader"])
            fake_proc = FakeProc(r_fd)
            with (
                mock.patch.object(gate_mod, "find_gui_session", return_value=("/run/user/1000", "wayland-0", {"LANG": "en_US.UTF-8"})),
                mock.patch.object(gate_mod, "_launch_pin_session", return_value=fake_proc),
                mock.patch.object(gate_mod, "_read_pin_or_card_removal", side_effect=lambda *_a: next(read_events)),
                mock.patch.object(gate_mod, "probe_fido_pcsc_state", side_effect=lambda *_a, **_kw: next(probe_states)),
                mock.patch.object(gate_mod, "verify_pin_with_pam", return_value=False),
                mock.patch.object(gate_mod, "_send_dialog_cmd", side_effect=lambda _p, payload: (sent_cmds.append(payload), True)[1]),
            ):
                ok = gate_mod.authenticate_via_gui(pw, "sudo", initial_state="pin")
            self.assertFalse(ok)
            self.assertEqual(sent_cmds, [{"status": "abort"}])
        finally:
            os.close(r_fd)
            os.close(w_fd)

    def test_usb_hid_report_descriptor_and_virtual_bridge_filtering(self) -> None:
        import shutil
        import threading
        from unittest import mock

        gate_mod = _load_script_module("fido2_pam_gate_hid_mod", "fido2-pam-gate")

        # Standard CTAPHID report descriptor: Usage Page 0xF1D0, Usage 0x01, Collection Application...
        fido_desc = bytes(
            [
                0x06, 0xD0, 0xF1,  # Usage Page (FIDO Alliance 0xF1D0)
                0x09, 0x01,        # Usage (U2F Authenticator Device 0x01)
                0xA1, 0x01,        # Collection (Application)
                0x09, 0x20,        #   Usage (Input Report Data)
                0x15, 0x00,        #   Logical Minimum (0)
                0x26, 0xFF, 0x00,  #   Logical Maximum (255)
                0x75, 0x08,        #   Report Size (8)
                0x95, 0x40,        #   Report Count (64)
                0x81, 0x02,        #   Input (Data, Var, Abs)
                0xC0,              # End Collection
            ]
        )
        # Descriptor with a preceding long item (0xFE) + keyboard collection + FIDO collection
        composite_fido_desc = (
            bytes([0xFE, 0x03, 0x55, 0xAA, 0xBB, 0xCC])
            + bytes([0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0xC0])
            + fido_desc
        )
        keyboard_only_desc = bytes([0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0xC0])

        self.assertTrue(gate_mod.parse_fido_hid_report_descriptor(fido_desc))
        self.assertTrue(gate_mod.parse_fido_hid_report_descriptor(composite_fido_desc))
        self.assertFalse(gate_mod.parse_fido_hid_report_descriptor(keyboard_only_desc))
        self.assertFalse(gate_mod.parse_fido_hid_report_descriptor(b""))
        self.assertFalse(gate_mod.parse_fido_hid_report_descriptor(b"\x06\xd0"))  # truncated

        with tempfile.TemporaryDirectory() as sysfs_root:
            def add_hidraw(name: str, vid: int, pid: int, hid_name: str, desc: bytes) -> str:
                dev_dir = os.path.join(sysfs_root, name, "device")
                os.makedirs(dev_dir, exist_ok=True)
                with open(os.path.join(dev_dir, "uevent"), "w", encoding="utf-8") as f:
                    f.write(
                        f"DRIVER=hid-generic\n"
                        f"HID_ID=0003:{vid:08X}:{pid:08X}\n"
                        f"HID_NAME={hid_name}\n"
                    )
                with open(os.path.join(dev_dir, "report_descriptor"), "wb") as f:
                    f.write(desc)
                return os.path.join(sysfs_root, name)

            # 1. Virtual fido2-hid-bridge (0x9999:0x9999) + keyboard MUST be ignored!
            add_hidraw("hidraw0", 0x046D, 0xC52B, "USB Keyboard", keyboard_only_desc)
            add_hidraw("hidraw1", 0x9999, 0x9999, "FIDO2 Virtual USB Device", fido_desc)

            self.assertEqual(gate_mod.list_physical_fido_hid_devices(sysfs_root), [])
            with mock.patch.object(
                gate_mod, "SCardEstablishContext", return_value=(gate_mod.SCARD_E_NO_SERVICE, 0)
            ):
                self.assertEqual(gate_mod.probe_fido_pcsc_state(hidraw_sysfs=sysfs_root), "no_reader")

            # 2. Plug in physical YubiKey (0x1050:0x0407) -> detected immediately even with pcscd stopped!
            yk_dir = add_hidraw("hidraw2", 0x1050, 0x0407, "Yubico YubiKey OTP+FIDO+CCID", fido_desc)
            devs = gate_mod.list_physical_fido_hid_devices(sysfs_root)
            self.assertEqual(len(devs), 1)
            self.assertEqual(devs[0]["hidraw"], "hidraw2")
            self.assertEqual(devs[0]["vid"], 0x1050)
            self.assertEqual(devs[0]["pid"], 0x0407)
            self.assertEqual(devs[0]["name"], "Yubico YubiKey OTP+FIDO+CCID")

            with mock.patch.object(
                gate_mod, "SCardEstablishContext", return_value=(gate_mod.SCARD_E_NO_SERVICE, 0)
            ):
                self.assertEqual(gate_mod.probe_fido_pcsc_state(hidraw_sysfs=sysfs_root), "card_ready")

            # 3. _watch_for_card_removal emits "no_reader\n" when physical USB key is unplugged (and no PC/SC reader)
            r_fd, w_fd = os.pipe()
            try:
                stop_ev = threading.Event()

                def unplug_soon() -> None:
                    time.sleep(0.08)
                    shutil.rmtree(yk_dir)

                t_unplug = threading.Thread(target=unplug_soon, daemon=True)
                t_unplug.start()
                with mock.patch.object(
                    gate_mod, "SCardEstablishContext", return_value=(gate_mod.SCARD_E_NO_SERVICE, 0)
                ):
                    gate_mod._watch_for_card_removal(stop_ev, w_fd, hidraw_sysfs=sysfs_root)
                t_unplug.join(timeout=1.0)
                self.assertEqual(os.read(r_fd, 64), b"no_reader\n")
            finally:
                os.close(r_fd)
                os.close(w_fd)

    def test_get_user_enrolled_modes_variants(self) -> None:
        gate_mod = _load_script_module("fido2_pam_gate_modes_mod", "fido2-pam-gate")
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
            tf.write(
                "# u2f_keys test\n"
                "pin_user:credA,pkA,es256,+presence+pin\n"
                "bio_user:credB,pkB,es256,+presence+verification\n"
                "touch_user:credC,pkC,es256,+presence\n"
                "legacy_user:credD,pkD\n"
                "multi_user:cred1,pk1,es256,+presence+verification:cred2,pk2,es256,+presence+pin\n"
            )
            auth_path = tf.name
        try:
            self.assertEqual(gate_mod.get_user_enrolled_modes("pin_user", auth_path), {"pin"})
            self.assertEqual(gate_mod.get_user_enrolled_modes("bio_user", auth_path), {"biometric"})
            self.assertEqual(gate_mod.get_user_enrolled_modes("touch_user", auth_path), {"touch"})
            self.assertEqual(gate_mod.get_user_enrolled_modes("legacy_user", auth_path), {"touch"})
            self.assertEqual(
                gate_mod.get_user_enrolled_modes("multi_user", auth_path),
                {"biometric", "pin"},
            )
            self.assertEqual(gate_mod.get_user_enrolled_modes("unknown_user", auth_path), set())
        finally:
            os.unlink(auth_path)

    def test_authenticate_via_gui_touch_and_biometric_flows(self) -> None:
        from unittest import mock

        gate_mod = _load_script_module("fido2_pam_gate_touch_flows_mod", "fido2-pam-gate")
        pw = pwd.getpwuid(os.getuid())

        for loc, expected_title in (
            ("zh_TW.UTF-8", "請觸碰實體通行密鑰"),
            ("zh_CN.UTF-8", "请触碰实体通行密钥"),
            ("en_US.UTF-8", "Touch your physical passkey"),
        ):
            ds = info.DialogStrings.for_locale(loc)
            self.assertEqual(ds.touch_label, expected_title)
            self.assertTrue(len(ds.touch_hint) > 10)

        class FakeProc:
            def __init__(self, r_fd: int) -> None:
                self._r_fd = r_fd
                self.stdin = None
                self.stdout = self
                self._rc: int | None = None

            def fileno(self) -> int:
                return self._r_fd

            def close(self) -> None:
                pass

            def wait(self, timeout: float | None = None) -> int:
                self._rc = 0
                return 0

            def poll(self) -> int | None:
                return self._rc

            def terminate(self) -> None:
                self._rc = 0

            def kill(self) -> None:
                self._rc = 0

        # 1. Direct biometric/touch success -> sends {"status": "ok"} and returns True without PIN prompt
        r_fd, w_fd = os.pipe()
        try:
            sent_cmds: list[dict[str, object]] = []
            launched_ctx: dict[str, object] = {}
            fake_proc = FakeProc(r_fd)

            def capture_launch(**kwargs):
                launched_ctx.update(kwargs["context"])
                return fake_proc

            with (
                mock.patch.object(
                    gate_mod,
                    "find_gui_session",
                    return_value=("/run/user/1000", "wayland-0", {"LANG": "zh_TW.UTF-8"}),
                ),
                mock.patch.object(gate_mod, "_launch_pin_session", side_effect=capture_launch),
                mock.patch.object(gate_mod, "verify_touch_or_uv_with_pam", return_value=True) as mock_uv,
                mock.patch.object(gate_mod, "_watch_for_card_removal", side_effect=lambda ev, *_a: ev.wait(2.0)),
                mock.patch.object(gate_mod, "verify_pin_with_pam") as mock_pin,
                mock.patch.object(
                    gate_mod,
                    "_send_dialog_cmd",
                    side_effect=lambda _p, payload: (sent_cmds.append(payload), True)[1],
                ),
            ):
                ok = gate_mod.authenticate_via_gui(
                    pw, "sudo", initial_state="touch_auth", enrolled_modes={"biometric"}
                )
            self.assertTrue(ok)
            self.assertEqual(launched_ctx.get("initial_state"), "touch_auth")
            self.assertEqual(launched_ctx.get("touch_label"), "請觸碰實體通行密鑰")
            mock_uv.assert_called_once_with(pw.pw_name, require_uv=True)
            mock_pin.assert_not_called()
            self.assertEqual(sent_cmds, [{"status": "ok"}])
        finally:
            os.close(r_fd)
            os.close(w_fd)

        # 2. Biometric/touch fails -> smoothly transitions in-place via {"status": "card_ready"} to PIN entry -> PIN succeeds!
        r_fd2, w_fd2 = os.pipe()
        try:
            sent_cmds2: list[dict[str, object]] = []
            fake_proc2 = FakeProc(r_fd2)
            with (
                mock.patch.object(
                    gate_mod,
                    "find_gui_session",
                    return_value=("/run/user/1000", "wayland-0", {"LANG": "en_US.UTF-8"}),
                ),
                mock.patch.object(gate_mod, "_launch_pin_session", return_value=fake_proc2),
                mock.patch.object(gate_mod, "verify_touch_or_uv_with_pam", return_value=False) as mock_uv2,
                mock.patch.object(gate_mod, "_watch_for_card_removal", side_effect=lambda ev, *_a: ev.wait(2.0)),
                mock.patch.object(gate_mod, "probe_fido_pcsc_state", return_value="card_ready"),
                mock.patch.object(gate_mod, "_read_pin_or_card_removal", return_value=("pin", "654321")),
                mock.patch.object(gate_mod, "verify_pin_with_pam", return_value=True) as mock_pin2,
                mock.patch.object(
                    gate_mod,
                    "_send_dialog_cmd",
                    side_effect=lambda _p, payload: (sent_cmds2.append(payload), True)[1],
                ),
            ):
                ok2 = gate_mod.authenticate_via_gui(
                    pw, "sudo", initial_state="touch_auth", enrolled_modes={"touch", "pin"}
                )
            self.assertTrue(ok2)
            mock_uv2.assert_called_once_with(pw.pw_name, require_uv=False)
            mock_pin2.assert_called_once_with(pw.pw_name, b"654321")
            self.assertEqual(
                sent_cmds2,
                [
                    {"status": "card_ready", "pin_timeout": gate_mod.DIALOG_TIMEOUT_SECS},
                    {"status": "ok"},
                ],
            )
        finally:
            os.close(r_fd2)
            os.close(w_fd2)


class TestGnomeShellExtensionAndDBusClient(unittest.TestCase):
    EXT_DIR = os.path.abspath(
        os.path.join(
            os.path.dirname(__file__),
            "..",
            "gnome-shell-extension",
            "fido2-auth-dialog@ilikepopcorn.local",
        )
    )

    def test_extension_metadata_and_esm_syntax(self) -> None:
        meta_path = os.path.join(self.EXT_DIR, "metadata.json")
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        self.assertEqual(meta["uuid"], "fido2-auth-dialog@ilikepopcorn.local")
        self.assertIn("48", meta["shell-version"])

        ext_js = os.path.join(self.EXT_DIR, "extension.js")
        proc = subprocess.run(
            [
                "gjs",
                "-c",
                (
                    f"const src = imports.gi.GLib.file_get_contents({json.dumps(ext_js)})[1];"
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

    def test_pin_dialog_in_place_retry_with_gjs_server(self) -> None:
        dialog_bin = os.path.join(LIBEXEC_DIR, "fido2-pin-dialog")
        dialog_mod = _load_script_module("fido2_pin_dialog_mod3", "fido2-pin-dialog")

        with tempfile.TemporaryDirectory() as tmpdir:
            bus_sock = os.path.join(tmpdir, "bus")
            events_log = os.path.join(tmpdir, "events.json")
            bus_proc = subprocess.Popen(
                [
                    "dbus-daemon",
                    "--session",
                    f"--address=unix:path={bus_sock}",
                    "--nopidfile",
                    "--nofork",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            gjs_proc = None
            try:
                for _ in range(40):
                    if os.path.exists(bus_sock):
                        break
                    time.sleep(0.05)
                addr = f"unix:path={bus_sock}"

                # 1. No Shell owner -> returns None so GTK4 fallback triggers
                self.assertIsNone(
                    dialog_mod.run_shell_session({"message": "hi"}, 10, session_mode=True, bus_address=addr)
                )

                # 2. Start GJS DBusExportedObject mock matching extension.js IFACE_XML
                js_server = os.path.join(tmpdir, "server.js")
                with open(js_server, "w", encoding="utf-8") as f:
                    f.write(
                        f"""
import Gio from 'gi://Gio';
import GioUnix from 'gi://GioUnix';
import GLib from 'gi://GLib';

const EVENTS_LOG = {json.dumps(events_log)};
const IFACE_XML = `
<node>
  <interface name="org.fido2.PamPrompt">
    <method name="Ping">
      <arg type="b" name="ok" direction="out"/>
    </method>
    <method name="StartPrompt">
      <arg type="s" name="context_json" direction="in"/>
      <arg type="u" name="timeout_secs" direction="in"/>
      <arg type="s" name="prompt_id" direction="out"/>
    </method>
    <method name="AwaitPin">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="accepted" direction="out"/>
      <arg type="s" name="pin" direction="out"/>
    </method>
    <method name="FinishAttempt">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="ok" direction="in"/>
      <arg type="s" name="error_msg" direction="in"/>
      <arg type="b" name="done" direction="out"/>
    </method>
    <method name="CancelPrompt">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
  </interface>
</node>`;

class Server {{
    constructor() {{
        this.starts = 0;
        this.attempts = 0;
        this.errorsShown = [];
        this.finished = [];
    }}
    _save() {{
        const data = JSON.stringify({{
            starts: this.starts,
            attempts: this.attempts,
            errorsShown: this.errorsShown,
            finished: this.finished,
        }});
        GLib.file_set_contents(EVENTS_LOG, data);
    }}
    PingAsync(_p, inv) {{
        inv.return_value(new GLib.Variant('(b)', [true]));
    }}
    StartPromptAsync([ctxJson, _timeout], inv) {{
        this.starts += 1;
        this.attempts = 0;
        this.ctx = JSON.parse(ctxJson);
        this._save();
        inv.return_value(new GLib.Variant('(s)', [`prompt-${{this.starts}}`]));
    }}
    AwaitPinAsync([promptId], inv) {{
        this.attempts += 1;
        this._save();
        if (this.ctx.mode === 'cancel') {{
            inv.return_value(new GLib.Variant('(bs)', [false, '']));
            return;
        }}
        const pin = this.attempts === 1 ? '1111' : '654321';
        inv.return_value(new GLib.Variant('(bs)', [true, pin]));
    }}
    FinishAttemptAsync([promptId, ok, errMsg], inv) {{
        this.finished.push([promptId, ok, errMsg]);
        if (!ok && errMsg) {{
            this.errorsShown.push(errMsg);
            this._save();
            inv.return_value(new GLib.Variant('(b)', [false]));
            return;
        }}
        this._save();
        inv.return_value(new GLib.Variant('(b)', [true]));
    }}
    CancelPromptAsync([_promptId], inv) {{
        inv.return_value(new GLib.Variant('(b)', [true]));
    }}
}}

const loop = new GLib.MainLoop(null, false);
const srv = new Server();
const impl = Gio.DBusExportedObject.wrapJSObject(IFACE_XML, srv);
impl.export(Gio.DBus.session, '/org/fido2/PamPrompt');
Gio.bus_own_name(
    Gio.BusType.SESSION,
    'org.fido2.PamPrompt',
    Gio.BusNameOwnerFlags.REPLACE,
    null,
    null,
    null
);
loop.run();
"""
                    )

                env = os.environ.copy()
                env["DBUS_SESSION_BUS_ADDRESS"] = addr
                gjs_proc = subprocess.Popen(
                    ["gjs", "-m", js_server],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )

                from gi.repository import Gio, GLib

                conn = Gio.DBusConnection.new_for_address_sync(
                    addr,
                    Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
                    | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
                    None,
                    None,
                )
                owned = False
                for _ in range(40):
                    owned = conn.call_sync(
                        "org.freedesktop.DBus",
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus",
                        "NameHasOwner",
                        GLib.Variant("(s)", ("org.fido2.PamPrompt",)),
                        GLib.VariantType("(b)"),
                        Gio.DBusCallFlags.NONE,
                        300,
                        None,
                    ).unpack()[0]
                    if owned:
                        break
                    time.sleep(0.05)
                self.assertTrue(owned)

                # Test persistent --session retry: 1st PIN wrong -> stays on same prompt_id -> 2nd PIN ok
                proc_env = env.copy()
                proc_env["FIDO2_DIALOG_CONTEXT"] = json.dumps({"mode": "retry", "message": "test"})
                proc = subprocess.Popen(
                    [dialog_bin, "--session"],
                    env=proc_env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    assert proc.stdout is not None and proc.stdin is not None
                    msg1 = json.loads(proc.stdout.readline())
                    self.assertEqual(msg1, {"pin": "1111"})
                    proc.stdin.write(json.dumps({"status": "error", "message": "Wrong PIN"}) + "\n")
                    proc.stdin.flush()

                    msg2 = json.loads(proc.stdout.readline())
                    self.assertEqual(msg2, {"pin": "654321"})
                    proc.stdin.write(json.dumps({"status": "ok"}) + "\n")
                    proc.stdin.flush()

                    rc = proc.wait(timeout=5)
                    self.assertEqual(rc, 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    for stream in (proc.stdin, proc.stdout, proc.stderr):
                        if stream is not None:
                            stream.close()

                with open(events_log, "r", encoding="utf-8") as f:
                    ev = json.load(f)
                self.assertEqual(ev["starts"], 1)  # Never closed/respawned!
                self.assertEqual(ev["attempts"], 2)
                self.assertEqual(ev["errorsShown"], ["Wrong PIN"])
                self.assertEqual(ev["finished"], [["prompt-1", False, "Wrong PIN"], ["prompt-1", True, ""]])

                # Test cancel mode
                proc_env["FIDO2_DIALOG_CONTEXT"] = json.dumps({"mode": "cancel", "message": "test"})
                proc_cancel = subprocess.run(
                    [dialog_bin, "--session"],
                    env=proc_env,
                    input="",
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(proc_cancel.returncode, 1)
                self.assertEqual(json.loads(proc_cancel.stdout.strip()), {"action": "cancel"})

                # Old server without SetCardReady -> wait_card mode must return None (GTK4 fallback)
                self.assertIsNone(
                    dialog_mod.run_shell_session(
                        {"initial_state": "wait_card", "message": "test"},
                        10,
                        session_mode=True,
                        bus_address=addr,
                    )
                )
            finally:
                if gjs_proc is not None:
                    gjs_proc.terminate()
                    gjs_proc.wait(timeout=5)
                    if gjs_proc.stderr is not None:
                        gjs_proc.stderr.close()
                bus_proc.terminate()
                bus_proc.wait(timeout=5)

    def test_pin_dialog_wait_card_to_pin_transition_with_gjs_server(self) -> None:
        dialog_bin = os.path.join(LIBEXEC_DIR, "fido2-pin-dialog")

        with tempfile.TemporaryDirectory() as tmpdir:
            bus_sock = os.path.join(tmpdir, "bus")
            events_log = os.path.join(tmpdir, "events.json")
            bus_proc = subprocess.Popen(
                [
                    "dbus-daemon",
                    "--session",
                    f"--address=unix:path={bus_sock}",
                    "--nopidfile",
                    "--nofork",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            gjs_proc = None
            try:
                for _ in range(40):
                    if os.path.exists(bus_sock):
                        break
                    time.sleep(0.05)
                addr = f"unix:path={bus_sock}"

                js_server = os.path.join(tmpdir, "server_wait.js")
                with open(js_server, "w", encoding="utf-8") as f:
                    f.write(
                        f"""
import Gio from 'gi://Gio';
import GioUnix from 'gi://GioUnix';
import GLib from 'gi://GLib';

const EVENTS_LOG = {json.dumps(events_log)};
const IFACE_XML = `
<node>
  <interface name="org.fido2.PamPrompt">
    <method name="Ping">
      <arg type="b" name="ok" direction="out"/>
    </method>
    <method name="StartPrompt">
      <arg type="s" name="context_json" direction="in"/>
      <arg type="u" name="timeout_secs" direction="in"/>
      <arg type="s" name="prompt_id" direction="out"/>
    </method>
    <method name="AwaitPin">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="accepted" direction="out"/>
      <arg type="s" name="pin" direction="out"/>
    </method>
    <method name="FinishAttempt">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="ok" direction="in"/>
      <arg type="s" name="error_msg" direction="in"/>
      <arg type="b" name="done" direction="out"/>
    </method>
    <method name="SetCardReady">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="u" name="pin_timeout_secs" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
    <method name="SetWaitingCard">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="s" name="notice_msg" direction="in"/>
      <arg type="u" name="wait_timeout_secs" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
    <method name="CancelPrompt">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
  </interface>
</node>`;

class Server {{
    constructor() {{
        this.cardReadyCalls = [];
        this.waitingCardCalls = [];
        this.awaitCalls = 0;
        this.pendingAwait = null;
        this.finished = [];
        this.cancelled = [];
    }}
    _save() {{
        GLib.file_set_contents(EVENTS_LOG, JSON.stringify({{
            cardReadyCalls: this.cardReadyCalls,
            waitingCardCalls: this.waitingCardCalls,
            awaitCalls: this.awaitCalls,
            finished: this.finished,
            cancelled: this.cancelled,
        }}));
    }}
    PingAsync(_p, inv) {{
        inv.return_value(new GLib.Variant('(b)', [true]));
    }}
    StartPromptAsync([ctxJson, _timeout], inv) {{
        this.ctx = JSON.parse(ctxJson);
        this.pendingAwait = null;
        this.cardReadyCalls = [];
        this.waitingCardCalls = [];
        this.awaitCalls = 0;
        this.finished = [];
        this.cancelled = [];
        this._save();
        inv.return_value(new GLib.Variant('(s)', ['prompt-wait-1']));
    }}
    AwaitPinAsync([_promptId], inv) {{
        this.awaitCalls += 1;
        this._save();
        if (this.ctx.mode === 'cancel_while_waiting') {{
            GLib.timeout_add(GLib.PRIORITY_DEFAULT, 80, () => {{
                inv.return_value(new GLib.Variant('(bs)', [false, '']));
                return GLib.SOURCE_REMOVE;
            }});
            return;
        }}
        if (this.ctx.mode === 'mid_verify_remove' && this.awaitCalls === 1) {{
            GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {{
                inv.return_value(new GLib.Variant('(bs)', [true, '111111']));
                return GLib.SOURCE_REMOVE;
            }});
            return;
        }}
        this.pendingAwait = inv;
    }}
    SetWaitingCardAsync([promptId, noticeMsg, waitTimeout], inv) {{
        this.waitingCardCalls.push([promptId, noticeMsg, waitTimeout]);
        this._save();
        inv.return_value(new GLib.Variant('(b)', [true]));
    }}
    SetCardReadyAsync([promptId, pinTimeout], inv) {{
        this.cardReadyCalls.push([promptId, pinTimeout]);
        this._save();
        inv.return_value(new GLib.Variant('(b)', [true]));
        const replyPin = this.ctx.mode === 'mid_verify_remove' ? '999999' : '246810';
        if (this.pendingAwait) {{
            const a = this.pendingAwait;
            this.pendingAwait = null;
            GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {{
                a.return_value(new GLib.Variant('(bs)', [true, replyPin]));
                return GLib.SOURCE_REMOVE;
            }});
        }}
    }}
    FinishAttemptAsync([promptId, ok, errMsg], inv) {{
        this.finished.push([promptId, ok, errMsg]);
        this._save();
        inv.return_value(new GLib.Variant('(b)', [true]));
    }}
    CancelPromptAsync([promptId], inv) {{
        this.cancelled.push(promptId);
        this._save();
        inv.return_value(new GLib.Variant('(b)', [true]));
    }}
}}

const loop = new GLib.MainLoop(null, false);
const srv = new Server();
const impl = Gio.DBusExportedObject.wrapJSObject(IFACE_XML, srv);
impl.export(Gio.DBus.session, '/org/fido2/PamPrompt');
Gio.bus_own_name(
    Gio.BusType.SESSION,
    'org.fido2.PamPrompt',
    Gio.BusNameOwnerFlags.REPLACE,
    null,
    null,
    null
);
loop.run();
"""
                    )

                env = os.environ.copy()
                env["DBUS_SESSION_BUS_ADDRESS"] = addr
                gjs_proc = subprocess.Popen(
                    ["gjs", "-m", js_server],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )

                from gi.repository import Gio, GLib

                conn = Gio.DBusConnection.new_for_address_sync(
                    addr,
                    Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
                    | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
                    None,
                    None,
                )
                for _ in range(40):
                    owned = conn.call_sync(
                        "org.freedesktop.DBus",
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus",
                        "NameHasOwner",
                        GLib.Variant("(s)", ("org.fido2.PamPrompt",)),
                        GLib.VariantType("(b)"),
                        Gio.DBusCallFlags.NONE,
                        300,
                        None,
                    ).unpack()[0]
                    if owned:
                        break
                    time.sleep(0.05)

                # 1. Start in wait_card -> send card_ready -> receive PIN -> send ok
                proc_env = env.copy()
                proc_env["FIDO2_DIALOG_CONTEXT"] = json.dumps(
                    {"initial_state": "wait_card", "wait_timeout": 60, "message": "test"}
                )
                proc = subprocess.Popen(
                    [dialog_bin, "--session"],
                    env=proc_env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    assert proc.stdin is not None and proc.stdout is not None
                    time.sleep(0.1)
                    proc.stdin.write(json.dumps({"status": "card_ready", "pin_timeout": 30}) + "\n")
                    proc.stdin.flush()

                    pin_msg = json.loads(proc.stdout.readline())
                    self.assertEqual(pin_msg, {"pin": "246810"})
                    proc.stdin.write(json.dumps({"status": "ok"}) + "\n")
                    proc.stdin.flush()
                    self.assertEqual(proc.wait(timeout=5), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    for s in (proc.stdin, proc.stdout, proc.stderr):
                        if s is not None:
                            s.close()

                with open(events_log, "r", encoding="utf-8") as f:
                    ev = json.load(f)
                self.assertEqual(ev["cardReadyCalls"], [["prompt-wait-1", 30]])
                self.assertEqual(ev["finished"], [["prompt-wait-1", True, ""]])

                # 2. User cancels while waiting for card -> outputs {"action": "cancel"} and exits 1
                proc_env["FIDO2_DIALOG_CONTEXT"] = json.dumps(
                    {
                        "initial_state": "wait_card",
                        "mode": "cancel_while_waiting",
                        "wait_timeout": 60,
                        "message": "test",
                    }
                )
                proc2 = subprocess.Popen(
                    [dialog_bin, "--session"],
                    env=proc_env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    assert proc2.stdout is not None
                    cancel_msg = json.loads(proc2.stdout.readline())
                    self.assertEqual(cancel_msg, {"action": "cancel"})
                    self.assertEqual(proc2.wait(timeout=5), 1)
                finally:
                    if proc2.poll() is None:
                        proc2.kill()
                        proc2.wait()
                    for s in (proc2.stdin, proc2.stdout, proc2.stderr):
                        if s is not None:
                            s.close()

                # 3. PIN mode -> card removed (wait_card) -> card reinserted (card_ready) -> PIN succeeds
                proc_env["FIDO2_DIALOG_CONTEXT"] = json.dumps(
                    {"initial_state": "pin", "wait_timeout": 60, "message": "test"}
                )
                proc3 = subprocess.Popen(
                    [dialog_bin, "--session"],
                    env=proc_env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    assert proc3.stdin is not None and proc3.stdout is not None
                    time.sleep(0.1)
                    proc3.stdin.write(
                        json.dumps(
                            {
                                "status": "wait_card",
                                "message": "FIDO2 card removed.",
                                "wait_timeout": 45,
                            }
                        )
                        + "\n"
                    )
                    proc3.stdin.flush()
                    time.sleep(0.1)
                    proc3.stdin.write(
                        json.dumps({"status": "card_ready", "pin_timeout": 30}) + "\n"
                    )
                    proc3.stdin.flush()

                    pin_msg3 = json.loads(proc3.stdout.readline())
                    self.assertEqual(pin_msg3, {"pin": "246810"})
                    proc3.stdin.write(json.dumps({"status": "ok"}) + "\n")
                    proc3.stdin.flush()
                    self.assertEqual(proc3.wait(timeout=5), 0)
                finally:
                    if proc3.poll() is None:
                        proc3.kill()
                        proc3.wait()
                    for s in (proc3.stdin, proc3.stdout, proc3.stderr):
                        if s is not None:
                            s.close()

                with open(events_log, "r", encoding="utf-8") as f:
                    ev3 = json.load(f)
                self.assertEqual(ev3["waitingCardCalls"], [["prompt-wait-1", "FIDO2 card removed.", 45]])
                self.assertEqual(ev3["cardReadyCalls"], [["prompt-wait-1", 30]])
                # AwaitPin stayed in flight (never duplicated)
                self.assertEqual(ev3["awaitCalls"], 1)
                self.assertEqual(ev3["finished"], [["prompt-wait-1", True, ""]])

                # 4. Mid-verify card removal -> wait_card re-arms AwaitPin -> card_ready -> PIN succeeds
                proc_env["FIDO2_DIALOG_CONTEXT"] = json.dumps(
                    {
                        "initial_state": "pin",
                        "mode": "mid_verify_remove",
                        "wait_timeout": 60,
                        "message": "test",
                    }
                )
                proc4 = subprocess.Popen(
                    [dialog_bin, "--session"],
                    env=proc_env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    assert proc4.stdin is not None and proc4.stdout is not None
                    first_pin = json.loads(proc4.stdout.readline())
                    self.assertEqual(first_pin, {"pin": "111111"})

                    proc4.stdin.write(
                        json.dumps(
                            {
                                "status": "wait_card",
                                "message": "Card pulled mid-verify",
                                "wait_timeout": 50,
                            }
                        )
                        + "\n"
                    )
                    proc4.stdin.flush()
                    time.sleep(0.1)
                    proc4.stdin.write(
                        json.dumps({"status": "card_ready", "pin_timeout": 30}) + "\n"
                    )
                    proc4.stdin.flush()

                    second_pin = json.loads(proc4.stdout.readline())
                    self.assertEqual(second_pin, {"pin": "999999"})
                    proc4.stdin.write(json.dumps({"status": "ok"}) + "\n")
                    proc4.stdin.flush()
                    self.assertEqual(proc4.wait(timeout=5), 0)
                finally:
                    if proc4.poll() is None:
                        proc4.kill()
                        proc4.wait()
                    for s in (proc4.stdin, proc4.stdout, proc4.stderr):
                        if s is not None:
                            s.close()

                with open(events_log, "r", encoding="utf-8") as f:
                    ev4 = json.load(f)
                self.assertEqual(ev4["waitingCardCalls"], [["prompt-wait-1", "Card pulled mid-verify", 50]])
                self.assertEqual(ev4["cardReadyCalls"], [["prompt-wait-1", 30]])
                # AwaitPin was called twice (initial + re-armed after mid-verify wait_card)
                self.assertEqual(ev4["awaitCalls"], 2)
                self.assertEqual(ev4["finished"], [["prompt-wait-1", True, ""]])
            finally:
                if gjs_proc is not None:
                    gjs_proc.terminate()
                    gjs_proc.wait(timeout=5)
                    if gjs_proc.stderr is not None:
                        gjs_proc.stderr.close()
                bus_proc.terminate()
                bus_proc.wait(timeout=5)

    def test_blue_team_await_pin_fd_out_of_band_and_session_locked_abort(self) -> None:
        dialog_bin = os.path.join(LIBEXEC_DIR, "fido2-pin-dialog")
        with tempfile.TemporaryDirectory() as tmpdir:
            bus_sock = os.path.join(tmpdir, "bus")
            events_log = os.path.join(tmpdir, "fd_events.json")
            bus_proc = subprocess.Popen(
                [
                    "dbus-daemon",
                    "--session",
                    f"--address=unix:path={bus_sock}",
                    "--nopidfile",
                    "--nofork",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            gjs_proc = None
            try:
                for _ in range(40):
                    if os.path.exists(bus_sock):
                        break
                    time.sleep(0.05)
                addr = f"unix:path={bus_sock}"

                js_server = os.path.join(tmpdir, "server_fd.js")
                with open(js_server, "w", encoding="utf-8") as f:
                    f.write(
                        f"""
import Gio from 'gi://Gio';
import GioUnix from 'gi://GioUnix';
import GLib from 'gi://GLib';

const EVENTS_LOG = {json.dumps(events_log)};
const IFACE_XML = `
<node>
  <interface name="org.fido2.PamPrompt">
    <method name="StartPrompt">
      <arg type="s" name="context_json" direction="in"/>
      <arg type="u" name="timeout_secs" direction="in"/>
      <arg type="s" name="prompt_id" direction="out"/>
    </method>
    <method name="AwaitPin">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="accepted" direction="out"/>
      <arg type="s" name="pin" direction="out"/>
    </method>
    <method name="AwaitPinFd">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="h" name="write_fd" direction="in"/>
      <arg type="b" name="accepted" direction="out"/>
    </method>
    <method name="FinishAttempt">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="ok" direction="in"/>
      <arg type="s" name="error_msg" direction="in"/>
      <arg type="b" name="done" direction="out"/>
    </method>
    <method name="CancelPrompt">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
  </interface>
</node>`;

class Server {{
    constructor() {{
        this.legacyAwaitCalls = 0;
        this.fdAwaitCalls = 0;
    }}
    _save() {{
        GLib.file_set_contents(EVENTS_LOG, JSON.stringify({{
            legacyAwaitCalls: this.legacyAwaitCalls,
            fdAwaitCalls: this.fdAwaitCalls,
        }}));
    }}
    StartPromptAsync([ctxJson, _timeout], inv) {{
        const ctx = JSON.parse(ctxJson);
        if (ctx.locked) {{
            inv.return_value(new GLib.Variant('(s)', ['__SESSION_LOCKED__']));
            return;
        }}
        inv.return_value(new GLib.Variant('(s)', [GLib.uuid_string_random()]));
    }}
    AwaitPinAsync([_promptId], inv) {{
        this.legacyAwaitCalls += 1;
        this._save();
        inv.return_value(new GLib.Variant('(bs)', [false, '']));
    }}
    AwaitPinFdAsync([_promptId, fdIdx], inv) {{
        this.fdAwaitCalls += 1;
        this._save();
        const fdList = inv.get_message().get_unix_fd_list();
        const stolen = fdList.steal_fds();
        const fd = stolen[fdIdx];
        const StreamCls = GioUnix?.OutputStream ?? Gio.UnixOutputStream;
        const stream = StreamCls.new(fd, true);
        const bytes = new TextEncoder().encode('739182');
        stream.write_all(bytes, null);
        stream.close(null);
        inv.return_value(new GLib.Variant('(b)', [true]));
    }}
    FinishAttemptAsync([_id, _ok, _err], inv) {{
        inv.return_value(new GLib.Variant('(b)', [true]));
    }}
    CancelPromptAsync([_id], inv) {{
        inv.return_value(new GLib.Variant('(b)', [true]));
    }}
}}

const loop = new GLib.MainLoop(null, false);
const impl = Gio.DBusExportedObject.wrapJSObject(IFACE_XML, new Server());
impl.export(Gio.DBus.session, '/org/fido2/PamPrompt');
Gio.bus_own_name(Gio.BusType.SESSION, 'org.fido2.PamPrompt', Gio.BusNameOwnerFlags.REPLACE, null, null, null);
loop.run();
"""
                    )

                env = os.environ.copy()
                env["DBUS_SESSION_BUS_ADDRESS"] = addr
                gjs_proc = subprocess.Popen(
                    ["gjs", "-m", js_server],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )

                from gi.repository import Gio, GLib

                conn = Gio.DBusConnection.new_for_address_sync(
                    addr,
                    Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
                    | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
                    None,
                    None,
                )
                for _ in range(40):
                    if conn.call_sync(
                        "org.freedesktop.DBus",
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus",
                        "NameHasOwner",
                        GLib.Variant("(s)", ("org.fido2.PamPrompt",)),
                        GLib.VariantType("(b)"),
                        Gio.DBusCallFlags.NONE,
                        300,
                        None,
                    ).unpack()[0]:
                        break
                    time.sleep(0.05)

                # 1. Locked session MUST immediately cancel & exit 1 without falling back to GTK4
                locked_env = env.copy()
                locked_env["FIDO2_DIALOG_CONTEXT"] = json.dumps({"locked": True, "message": "test"})
                locked_res = subprocess.run(
                    [dialog_bin, "--session"],
                    env=locked_env,
                    input="",
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(locked_res.returncode, 1)
                self.assertEqual(json.loads(locked_res.stdout.strip()), {"action": "cancel"})

                # 2. AwaitPinFd delivers PIN over kernel pipe without calling legacy AwaitPin (and < 2s, no GC hang)
                t_fd_start = time.monotonic()
                ok_env = env.copy()
                ok_env["FIDO2_DIALOG_CONTEXT"] = json.dumps({"locked": False, "message": "test"})
                proc = subprocess.Popen(
                    [dialog_bin, "--session"],
                    env=ok_env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    assert proc.stdin is not None and proc.stdout is not None
                    msg = json.loads(proc.stdout.readline())
                    self.assertEqual(msg, {"pin": "739182"})
                    proc.stdin.write(json.dumps({"status": "ok"}) + "\n")
                    proc.stdin.flush()
                    self.assertEqual(proc.wait(timeout=5), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    for s in (proc.stdin, proc.stdout, proc.stderr):
                        if s is not None:
                            s.close()
                self.assertLess(time.monotonic() - t_fd_start, 2.0)

                with open(events_log, "r", encoding="utf-8") as f:
                    ev = json.load(f)
                self.assertEqual(ev["legacyAwaitCalls"], 0)
                self.assertEqual(ev["fdAwaitCalls"], 1)
            finally:
                if gjs_proc is not None:
                    gjs_proc.terminate()
                    gjs_proc.wait(timeout=5)
                    if gjs_proc.stderr is not None:
                        gjs_proc.stderr.close()
                bus_proc.terminate()
                bus_proc.wait(timeout=5)

    def test_blue_team_logind_session_lock_ssh_affinity_and_polkit_pid_spoof(self) -> None:
        from unittest import mock

        gate_mod = _load_script_module("fido2_pam_gate_bt_mod", "fido2-pam-gate")
        watch_mod = _load_script_module("fido2_polkit_watch_bt_mod", "fido2-polkit-watch")

        with tempfile.TemporaryDirectory() as tmpdir:
            sess_dir = os.path.join(tmpdir, "sessions")
            proc_dir = os.path.join(tmpdir, "proc")
            os.makedirs(sess_dir)
            os.makedirs(os.path.join(proc_dir, "4242"))
            os.makedirs(os.path.join(proc_dir, "9999"))

            with open(os.path.join(sess_dir, "2"), "w", encoding="utf-8") as f:
                f.write("UID=1000\nTYPE=wayland\nACTIVE=1\nSTATE=active\nLOCKED_HINT=0\n")
            with open(os.path.join(sess_dir, "55"), "w", encoding="utf-8") as f:
                f.write("UID=1000\nTYPE=tty\nACTIVE=1\nSTATE=active\nREMOTE=1\n")
            with open(os.path.join(proc_dir, "4242", "cgroup"), "w", encoding="utf-8") as f:
                f.write("0::/user.slice/user-1000.slice/session-2.scope\n")
            with open(os.path.join(proc_dir, "9999", "cgroup"), "w", encoding="utf-8") as f:
                f.write("0::/user.slice/user-1000.slice/session-55.scope\n")

            # Local graphical unlocked sudo allowed; remote SSH sudo rejected
            self.assertTrue(
                gate_mod.verify_local_unlocked_graphical_caller(
                    1000, "sudo", 4242, sessions_dir=sess_dir, proc_root=proc_dir
                )
            )
            self.assertFalse(
                gate_mod.verify_local_unlocked_graphical_caller(
                    1000, "sudo", 9999, sessions_dir=sess_dir, proc_root=proc_dir
                )
            )

            # Lock the graphical session -> both sudo and polkit-1 rejected
            with open(os.path.join(sess_dir, "2"), "w", encoding="utf-8") as f:
                f.write("UID=1000\nTYPE=wayland\nACTIVE=1\nSTATE=active\nLOCKED_HINT=1\n")
            self.assertFalse(
                gate_mod.verify_local_unlocked_graphical_caller(
                    1000, "sudo", 4242, sessions_dir=sess_dir, proc_root=proc_dir
                )
            )
            self.assertFalse(
                gate_mod.verify_local_unlocked_graphical_caller(
                    1000, "polkit-1", 4242, sessions_dir=sess_dir, proc_root=proc_dir
                )
            )

        # Polkit CheckAuthorization PID spoofing: non-root sender (pid=2222) claims pid=1 -> records 2222
        fake_watcher = watch_mod.PolkitDBusWatcher.__new__(watch_mod.PolkitDBusWatcher)
        fake_watcher.recent_checks = []
        fake_watcher._get_bus_pid = lambda _name: 2222
        with (
            mock.patch.object(watch_mod, "read_proc_ruid", return_value=1000),
            mock.patch.object(
                watch_mod,
                "snapshot_process_for_context",
                side_effect=lambda pid: {"pid": pid, "ruid": 1000},
            ),
        ):
            fake_watcher._handle_check_auth(
                ":1.99",
                (("unix-process", {"pid": 1}), "org.gnome.gparted", {}, 1, "c1"),
            )
        self.assertEqual(len(fake_watcher.recent_checks), 1)
        self.assertEqual(fake_watcher.recent_checks[0]["snap"]["pid"], 2222)


if __name__ == "__main__":
    unittest.main()
