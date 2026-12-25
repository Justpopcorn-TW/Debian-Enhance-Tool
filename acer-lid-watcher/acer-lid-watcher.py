#!/usr/bin/env python3
"""Lid state watcher for Acer Aspire AM16-52P.

1. On lid open (SW_LID == 0), re-initializes the PNP0C50:00 36B6:C001 I2C-HID
   touchpad into Precision Touchpad mode ([7, 3] Input Mode, [5, 3] Switches),
   since HandleLidSwitch=lock does not trigger kernel hid_multitouch mt_resume().
2. While lid is physically closed (SW_LID == 1) and no external monitor is
   attached (HasExternalMonitor == False), enforces Mutter DisplayConfig
   PowerSaveMode = 1 so the panel backlight turns off even with the GNOME
   'unblank' extension active; restores PowerSaveMode = 0 on lid open.
3. Automatically switches to power-saver profile on lid close (undocked) and
   restores the previously selected power profile on lid open.
"""

from __future__ import annotations

import fcntl
import glob
import logging
import os
import pwd
import re
import signal
import subprocess
import sys
import time
from typing import Optional

import libevdev
from gi.repository import Gio, GLib

# Touchpad I2C-HID identifier and feature ioctl
TARGET_HID_ID = "0018:000036B6:0000C001"
# HIDIOCSFEATURE(len=2) = _IOC(_IOC_WRITE|_IOC_READ, 'H', 0x06, 2)
HIDIOCSFEATURE_2 = (3 << 30) | (2 << 16) | (ord("H") << 8) | 0x06
TOUCHPAD_FEATURE_REPORTS = (bytes((7, 3)), bytes((5, 3)))

# EVIOCGSW(len=4) = _IOC(_IOC_READ, 'E', 0x1b, 4)
EVIOCGSW_4 = (2 << 30) | (4 << 16) | (ord("E") << 8) | 0x1B

# Timings (milliseconds)
LID_DEBOUNCE_MS = 120
LID_DEVICE_RETRY_MS = 2000
OPEN_VERIFY_DELAYS_MS = (400, 1200)
CLOSE_VERIFY_DELAYS_MS = (250, 600, 1500, 3000)
UPOWER_VERIFY_DELAYS_MS = (250, 1000)
CLOSE_SAFETY_POLL_MS = 10000

DISPLAY_BUS_NAME = "org.gnome.Mutter.DisplayConfig"
DISPLAY_OBJECT_PATH = "/org/gnome/Mutter/DisplayConfig"
DBUS_PROPS_IFACE = "org.freedesktop.DBus.Properties"
PREV_PROFILE_FILE = "/run/acer-lid-watcher-prev-profile"

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("acer-lid-watcher")


def read_sw_lid(fd: int) -> int:
    """Read authoritative SW_LID state (bit 0) via EVIOCGSW ioctl."""
    buf = bytearray(4)
    fcntl.ioctl(fd, EVIOCGSW_4, buf, True)
    return buf[0] & 1


def find_lid_device() -> Optional[tuple[str, object, libevdev.Device]]:
    """Find and open the EV_SW/SW_LID evdev node in non-blocking mode."""
    candidates: list[tuple[int, str]] = []
    for path in sorted(glob.glob("/dev/input/event*")):
        f = None
        try:
            f = open(path, "rb", buffering=0)
            dev = libevdev.Device(f)
            if dev.has(libevdev.EV_SW) and dev.has(libevdev.EV_SW.SW_LID):
                priority = 0 if "lid" in (dev.name or "").lower() else 1
                candidates.append((priority, path))
        except OSError:
            pass
        finally:
            if f is not None:
                f.close()

    for _, path in sorted(candidates):
        f = None
        try:
            f = open(path, "rb", buffering=0)
            os.set_blocking(f.fileno(), False)
            dev = libevdev.Device(f)
            return path, f, dev
        except OSError as exc:
            log.warning("Failed to open %s: %s", path, exc)
            if f is not None:
                f.close()
    return None


def find_touchpad_hidraw_paths() -> list[str]:
    """Locate /dev/hidraw* nodes matching TARGET_HID_ID via sysfs uevent."""
    paths: list[str] = []
    for uevent_path in sorted(glob.glob("/sys/class/hidraw/hidraw*/device/uevent")):
        try:
            with open(uevent_path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            continue

        matched = False
        for line in content.splitlines():
            if line.startswith("HID_ID="):
                hid_id = line.split("=", 1)[1].strip().upper()
                if hid_id == TARGET_HID_ID:
                    matched = True
                    break
        if matched:
            hidraw_name = os.path.basename(
                os.path.dirname(os.path.dirname(uevent_path))
            )
            dev_path = f"/dev/{hidraw_name}"
            if os.path.exists(dev_path):
                paths.append(dev_path)
    return paths


def reinit_touchpad(reason: str) -> bool:
    """Send PTP Feature Reports ([7, 3] and [5, 3]) to the touchpad hidraw node."""
    hidraw_paths = find_touchpad_hidraw_paths()
    if not hidraw_paths:
        log.warning("No hidraw device found for %s (%s)", TARGET_HID_ID, reason)
        return False

    all_ok = True
    for dev_path in hidraw_paths:
        fd: Optional[int] = None
        try:
            fd = os.open(dev_path, os.O_RDWR | os.O_CLOEXEC)
            for payload in TOUCHPAD_FEATURE_REPORTS:
                buf = bytearray(payload)
                res = fcntl.ioctl(fd, HIDIOCSFEATURE_2, buf, True)
                if res < len(payload):
                    raise OSError(
                        f"HIDIOCSFEATURE returned {res} (expected >= {len(payload)})"
                    )
            log.info("Re-initialized touchpad PTP mode on %s (%s)", dev_path, reason)
        except OSError as exc:
            log.warning(
                "Failed to re-initialize touchpad on %s (%s): %s",
                dev_path,
                reason,
                exc,
            )
            all_ok = False
        finally:
            if fd is not None:
                os.close(fd)
    return all_ok


def get_active_graphical_sessions() -> list[tuple[str, int, int, str]]:
    """Return active graphical sessions on seat0 as (sid, uid, gid, bus_addr)."""
    try:
        res = subprocess.run(
            ["loginctl", "list-sessions", "--no-legend"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception as exc:
        log.warning("Failed to list logind sessions: %s", exc)
        return []

    if res.returncode != 0:
        log.warning("loginctl list-sessions exited %d: %s", res.returncode, res.stderr.strip())
        return []

    sessions: list[tuple[str, int, int, str]] = []
    for line in res.stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        sid = parts[0]
        try:
            info = subprocess.run(
                [
                    "loginctl",
                    "show-session",
                    sid,
                    "-p", "Id",
                    "-p", "User",
                    "-p", "Seat",
                    "-p", "Type",
                    "-p", "Class",
                    "-p", "Active",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except Exception as exc:
            log.warning("Failed to inspect session %s: %s", sid, exc)
            continue

        if info.returncode != 0:
            continue

        props: dict[str, str] = {}
        for kv in info.stdout.splitlines():
            if "=" in kv:
                k, v = kv.split("=", 1)
                props[k.strip()] = v.strip()

        if props.get("Class") not in ("user", "greeter"):
            continue
        if props.get("Type") not in ("wayland", "x11"):
            continue
        if props.get("Seat") != "seat0":
            continue
        if props.get("Active") != "yes":
            continue

        try:
            uid = int(props["User"])
            gid = pwd.getpwuid(uid).pw_gid
        except (KeyError, ValueError):
            continue

        bus_socket = f"/run/user/{uid}/bus"
        if not os.path.exists(bus_socket):
            continue

        sessions.append((sid, uid, gid, f"unix:path={bus_socket}"))
    return sessions


def get_display_config(uid: int, gid: int, bus_addr: str) -> tuple[Optional[bool], Optional[int]]:
    """Query (HasExternalMonitor, PowerSaveMode) from org.gnome.Mutter.DisplayConfig."""
    try:
        res = subprocess.run(
            [
                "gdbus",
                "call",
                "--session",
                "--dest", DISPLAY_BUS_NAME,
                "--object-path", DISPLAY_OBJECT_PATH,
                "--method", f"{DBUS_PROPS_IFACE}.GetAll",
                DISPLAY_BUS_NAME,
            ],
            user=uid,
            group=gid,
            env={"DBUS_SESSION_BUS_ADDRESS": bus_addr, "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception as exc:
        log.warning("Failed to query DisplayConfig for uid=%d: %s", uid, exc)
        return None, None

    if res.returncode != 0:
        return None, None

    raw = res.stdout.strip()
    try:
        parsed = GLib.Variant.parse(GLib.VariantType.new("(a{sv})"), raw, None, None)
        props = parsed.unpack()[0]
        has_ext = props.get("HasExternalMonitor")
        psm = props.get("PowerSaveMode")
        return (
            bool(has_ext) if has_ext is not None else None,
            int(psm) if psm is not None else None,
        )
    except Exception:
        has_ext: Optional[bool] = None
        psm: Optional[int] = None
        m_ext = re.search(r"'HasExternalMonitor':\s*<(true|false)>", raw)
        if m_ext:
            has_ext = m_ext.group(1) == "true"
        m_psm = re.search(r"'PowerSaveMode':\s*<(?:int32\s+)?(-?\d+)>", raw)
        if m_psm:
            psm = int(m_psm.group(1))
        return has_ext, psm


def set_power_save_mode(uid: int, gid: int, bus_addr: str, mode: int) -> bool:
    """Set org.gnome.Mutter.DisplayConfig PowerSaveMode via user session DBus."""
    try:
        res = subprocess.run(
            [
                "gdbus",
                "call",
                "--session",
                "--dest", DISPLAY_BUS_NAME,
                "--object-path", DISPLAY_OBJECT_PATH,
                "--method", f"{DBUS_PROPS_IFACE}.Set",
                DISPLAY_BUS_NAME,
                "PowerSaveMode",
                f"<int32 {mode}>",
            ],
            user=uid,
            group=gid,
            env={"DBUS_SESSION_BUS_ADDRESS": bus_addr, "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception as exc:
        log.warning("Failed to set PowerSaveMode=%d for uid=%d: %s", mode, uid, exc)
        return False

    if res.returncode != 0:
        log.warning(
            "gdbus Set PowerSaveMode=%d exited %d for uid=%d: %s",
            mode,
            res.returncode,
            uid,
            res.stderr.strip(),
        )
        return False
    return True


def read_acpi_lid_state() -> Optional[int]:
    """Read live ACPI _LID state from /proc/acpi/button/lid/*/state (1=closed, 0=open)."""
    for path in sorted(glob.glob("/proc/acpi/button/lid/*/state")):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read().lower()
            if "closed" in text:
                return 1
            if "open" in text:
                return 0
        except OSError:
            continue
    return None


def ensure_backlight_unblanked(reason: str) -> None:
    """Ensure backlight sysfs bl_power is unblanked (0) when waking panel."""
    for bl_power_path in sorted(glob.glob("/sys/class/backlight/*/bl_power")):
        try:
            with open(bl_power_path, "r", encoding="utf-8", errors="replace") as fh:
                val = fh.read().strip()
            if val and val != "0":
                log.warning(
                    "Backlight %s had bl_power=%s on %s; resetting to 0",
                    bl_power_path,
                    val,
                    reason,
                )
                with open(bl_power_path, "w", encoding="utf-8") as fh:
                    fh.write("0\n")
        except OSError as exc:
            log.warning("Failed checking/resetting %s: %s", bl_power_path, exc)


def get_edp_panel_off_reasons() -> list[str]:
    """Return hardware indicators showing connected eDP panel/backlight is still off."""
    reasons: list[str] = []
    for status_path in sorted(glob.glob("/sys/class/drm/card*-eDP-*/status")):
        conn_dir = os.path.dirname(status_path)
        conn_name = os.path.basename(conn_dir)
        try:
            with open(status_path, "r", encoding="utf-8", errors="replace") as fh:
                status = fh.read().strip().lower()
            if status != "connected":
                continue
            dpms_path = os.path.join(conn_dir, "dpms")
            with open(dpms_path, "r", encoding="utf-8", errors="replace") as fh:
                dpms = fh.read().strip()
            if dpms.lower() != "on":
                reasons.append(f"{conn_name}:dpms={dpms}")
        except OSError:
            continue

    for bl_power_path in sorted(glob.glob("/sys/class/backlight/*/bl_power")):
        bl_name = os.path.basename(os.path.dirname(bl_power_path))
        try:
            with open(bl_power_path, "r", encoding="utf-8", errors="replace") as fh:
                val = fh.read().strip()
            if val and val != "0":
                reasons.append(f"{bl_name}:bl_power={val}")
        except OSError:
            continue
    return reasons


def enforce_display_closed(reason: str, log_skip: bool = False) -> None:
    """Set PowerSaveMode=1 on active seat0 graphical sessions if undocked."""
    if read_acpi_lid_state() == 0:
        log.info("Skipping PowerSaveMode=1 (%s): ACPI lid state is open", reason)
        return
    for sid, uid, gid, bus_addr in get_active_graphical_sessions():
        has_ext, psm = get_display_config(uid, gid, bus_addr)
        if has_ext is True:
            if log_skip:
                log.info(
                    "External monitor active on session %s (uid=%d); leaving PowerSaveMode untouched (%s)",
                    sid,
                    uid,
                    reason,
                )
            continue
        if has_ext is False and psm != 1:
            log.info(
                "Setting PowerSaveMode=1 for session %s (uid=%d, prev=%s, reason=%s)",
                sid,
                uid,
                psm,
                reason,
            )
            set_power_save_mode(uid, gid, bus_addr, 1)


def restore_display_open(reason: str, force_pulse_if_off: bool = False) -> None:
    """Ensure PowerSaveMode=0 and active eDP backlight on seat0 graphical sessions."""
    ensure_backlight_unblanked(reason)
    off_reasons = get_edp_panel_off_reasons()
    for sid, uid, gid, bus_addr in get_active_graphical_sessions():
        has_ext, psm = get_display_config(uid, gid, bus_addr)
        if psm != 0:
            log.info(
                "Restoring PowerSaveMode=0 for session %s (uid=%d, prev=%s, reason=%s)",
                sid,
                uid,
                psm,
                reason,
            )
            set_power_save_mode(uid, gid, bus_addr, 0)
        elif force_pulse_if_off and has_ext is False and off_reasons:
            log.warning(
                "Session %s (uid=%d) reports PowerSaveMode=0 while panel still off (%s); toggling 1->0 (%s)",
                sid,
                uid,
                ", ".join(off_reasons),
                reason,
            )
            set_power_save_mode(uid, gid, bus_addr, 1)
            time.sleep(0.15)
            set_power_save_mode(uid, gid, bus_addr, 0)
            ensure_backlight_unblanked(f"{reason}-post-pulse")


def get_power_profile() -> Optional[str]:
    """Query current active power profile via powerprofilesctl."""
    try:
        res = subprocess.run(
            ["/usr/bin/powerprofilesctl", "get"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0:
            profile = res.stdout.strip()
            if profile:
                return profile
    except Exception as exc:
        log.warning("Failed to query power profile: %s", exc)
    return None


def set_power_profile(profile: str) -> bool:
    """Set active power profile via powerprofilesctl."""
    try:
        res = subprocess.run(
            ["/usr/bin/powerprofilesctl", "set", profile],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0:
            log.info("Power profile set to '%s'", profile)
            return True
        log.warning("powerprofilesctl set %s failed: %s", profile, res.stderr.strip())
    except Exception as exc:
        log.warning("Failed to set power profile to %s: %s", profile, exc)
    return False


def any_external_monitor_connected() -> bool:
    """Return True if any active graphical session reports an external monitor."""
    for _, uid, gid, bus_addr in get_active_graphical_sessions():
        has_ext, _ = get_display_config(uid, gid, bus_addr)
        if has_ext is True:
            return True
    return False


class LidWatcher:
    def __init__(self) -> None:
        self.loop = GLib.MainLoop()
        self.lid_path: Optional[str] = None
        self.lid_file = None
        self.lid_dev: Optional[libevdev.Device] = None
        self.lid_watch_id: int = 0
        self.retry_attach_id: int = 0

        self.saved_power_profile: Optional[str] = None
        if os.path.exists(PREV_PROFILE_FILE):
            try:
                with open(PREV_PROFILE_FILE, "r", encoding="utf-8") as fh:
                    self.saved_power_profile = fh.read().strip() or None
            except OSError:
                pass

        self.stable_lid_state: Optional[int] = None
        self.debounce_id: int = 0
        self.action_timers: set[int] = set()
        self.upower_timers: set[int] = set()
        self.safety_poll_id: int = 0

        self.system_bus: Optional[Gio.DBusConnection] = None
        self.upower_sub_id: int = 0

    def start(self) -> None:
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, self._on_signal, "SIGTERM")
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGINT, self._on_signal, "SIGINT")

        self._subscribe_upower()
        self._attach_lid_device()

        self.loop.run()

    def _on_signal(self, sig_name: str) -> bool:
        log.info("Received %s, shutting down cleanly", sig_name)
        self.cleanup()
        self.loop.quit()
        return GLib.SOURCE_REMOVE

    def cleanup(self) -> None:
        self._cancel_source("debounce_id")
        self._cancel_source("retry_attach_id")
        self._cancel_source("safety_poll_id")
        self._cancel_timers(self.action_timers)
        self._cancel_timers(self.upower_timers)
        self._detach_lid_device()
        if self.system_bus is not None and self.upower_sub_id:
            self.system_bus.signal_unsubscribe(self.upower_sub_id)
            self.upower_sub_id = 0

    def _cancel_source(self, attr: str) -> None:
        sid = getattr(self, attr)
        if sid:
            GLib.source_remove(sid)
            setattr(self, attr, 0)

    @staticmethod
    def _cancel_timers(timers: set[int]) -> None:
        while timers:
            GLib.source_remove(timers.pop())

    @staticmethod
    def _schedule_oneshot(timers: set[int], delay_ms: int, callback) -> None:
        holder: list[int] = []

        def _wrapper() -> bool:
            if holder:
                timers.discard(holder[0])
            callback()
            return GLib.SOURCE_REMOVE

        tid = GLib.timeout_add(delay_ms, _wrapper)
        holder.append(tid)
        timers.add(tid)

    def _subscribe_upower(self) -> None:
        try:
            self.system_bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
            self.upower_sub_id = self.system_bus.signal_subscribe(
                None,
                DBUS_PROPS_IFACE,
                "PropertiesChanged",
                "/org/freedesktop/UPower",
                None,
                Gio.DBusSignalFlags.NONE,
                self._on_upower_properties_changed,
            )
            log.info("Subscribed to UPower PropertiesChanged on system bus")
        except Exception as exc:
            log.warning("Failed to subscribe to UPower DBus signals: %s", exc)

    def _on_upower_properties_changed(
        self,
        _connection: Gio.DBusConnection,
        _sender: Optional[str],
        _object_path: str,
        _iface: str,
        _signal: str,
        _params: GLib.Variant,
    ) -> None:
        # GNOME's unblank extension calls _turnOnMonitor() in _onPowerChanged()
        # whenever UPower fires PropertiesChanged while locked. If the lid is
        # physically closed, re-enforce PowerSaveMode=1 shortly after.
        if self.stable_lid_state != 1:
            return
        self._cancel_timers(self.upower_timers)
        for delay_ms in UPOWER_VERIFY_DELAYS_MS:
            self._schedule_oneshot(
                self.upower_timers,
                delay_ms,
                self._on_upower_verify_timer,
            )

    def _sync_lid_if_actually_open(self, source: str) -> bool:
        """Recover if SW_LID or ACPI reports lid open while stable_lid_state==1."""
        if self.stable_lid_state != 1:
            return False
        sw_state: Optional[int] = None
        if self.lid_file is not None:
            try:
                sw_state = read_sw_lid(self.lid_file.fileno())
            except OSError:
                sw_state = None
        acpi_state = read_acpi_lid_state()
        if sw_state == 0 or acpi_state == 0:
            log.warning(
                "Detected open lid during %s (SW_LID=%s, ACPI=%s); running lid-open recovery",
                source,
                sw_state,
                acpi_state,
            )
            self.stable_lid_state = 0
            self._cancel_timers(self.action_timers)
            self._cancel_timers(self.upower_timers)
            self._cancel_source("safety_poll_id")
            self._on_lid_opened()
            return True
        return False

    def _on_upower_verify_timer(self) -> None:
        if self._sync_lid_if_actually_open("upower-verify"):
            return
        if self.stable_lid_state == 1:
            enforce_display_closed("upower-properties-changed", log_skip=False)

    def _detach_lid_device(self) -> None:
        self._cancel_source("lid_watch_id")
        self.lid_dev = None
        if self.lid_file is not None:
            try:
                self.lid_file.close()
            except OSError:
                pass
            self.lid_file = None
        self.lid_path = None

    def _attach_lid_device(self) -> bool:
        self.retry_attach_id = 0
        found = find_lid_device()
        if found is None:
            log.warning("SW_LID input device not ready; retrying in %dms", LID_DEVICE_RETRY_MS)
            self.retry_attach_id = GLib.timeout_add(LID_DEVICE_RETRY_MS, self._attach_lid_device)
            return GLib.SOURCE_REMOVE

        path, fh, dev = found
        self.lid_path = path
        self.lid_file = fh
        self.lid_dev = dev
        fd = fh.fileno()

        self.lid_watch_id = GLib.unix_fd_add_full(
            GLib.PRIORITY_DEFAULT,
            fd,
            GLib.IOCondition.IN | GLib.IOCondition.ERR | GLib.IOCondition.HUP,
            self._on_lid_fd_ready,
        )

        initial_state = read_sw_lid(fd)
        acpi_state = read_acpi_lid_state()
        if initial_state == 1 and acpi_state == 0:
            log.warning("SW_LID=1 at startup while ACPI reports open; treating initial state as open")
            initial_state = 0
        self.stable_lid_state = initial_state
        log.info(
            "Watching %s (%s), initial SW_LID=%d (%s)",
            path,
            dev.name,
            initial_state,
            "closed" if initial_state == 1 else "open",
        )

        if initial_state == 1:
            self._on_lid_closed()
        else:
            restore_display_open("startup")
            reinit_touchpad("startup")
        return GLib.SOURCE_REMOVE

    def _on_lid_fd_ready(self, _fd: int, condition: GLib.IOCondition) -> bool:
        if condition & (GLib.IOCondition.ERR | GLib.IOCondition.HUP):
            log.warning("Lid device %s disconnected; re-attaching", self.lid_path)
            self._detach_lid_device()
            self.retry_attach_id = GLib.timeout_add(LID_DEVICE_RETRY_MS, self._attach_lid_device)
            return GLib.SOURCE_REMOVE

        assert self.lid_dev is not None
        saw_lid_event = False
        try:
            while True:
                try:
                    for ev in self.lid_dev.events():
                        if ev.matches(libevdev.EV_SW.SW_LID):
                            saw_lid_event = True
                    break
                except libevdev.EventsDroppedException:
                    saw_lid_event = True
                    for ev in self.lid_dev.sync():
                        if ev.matches(libevdev.EV_SW.SW_LID):
                            saw_lid_event = True
        except OSError as exc:
            log.warning("Error reading %s: %s; re-attaching", self.lid_path, exc)
            self._detach_lid_device()
            self.retry_attach_id = GLib.timeout_add(LID_DEVICE_RETRY_MS, self._attach_lid_device)
            return GLib.SOURCE_REMOVE

        if saw_lid_event:
            self._cancel_source("debounce_id")
            self.debounce_id = GLib.timeout_add(LID_DEBOUNCE_MS, self._on_debounced_lid)

        return GLib.SOURCE_CONTINUE

    def _on_debounced_lid(self) -> bool:
        self.debounce_id = 0
        if self.lid_file is None:
            return GLib.SOURCE_REMOVE

        try:
            current_state = read_sw_lid(self.lid_file.fileno())
        except OSError as exc:
            log.warning("Failed to query SW_LID state: %s", exc)
            return GLib.SOURCE_REMOVE

        acpi_state = read_acpi_lid_state()
        if current_state == 1 and acpi_state == 0:
            log.info("Debounced SW_LID=1 overridden by live ACPI open state")
            current_state = 0

        if current_state == self.stable_lid_state:
            log.debug(
                "Ignoring transient SW_LID pulse; state remains %d",
                self.stable_lid_state,
            )
            return GLib.SOURCE_REMOVE

        self.stable_lid_state = current_state
        self._cancel_timers(self.action_timers)
        self._cancel_timers(self.upower_timers)
        self._cancel_source("safety_poll_id")

        if current_state == 1:
            self._on_lid_closed()
        else:
            self._on_lid_opened()

        return GLib.SOURCE_REMOVE

    def _on_lid_closed(self) -> None:
        log.info("Lid closed (SW_LID=1)")
        enforce_display_closed("lid-close", log_skip=True)

        # Power profile management
        if any_external_monitor_connected():
            log.info("External monitor detected while lid closed; leaving power profile untouched")
        else:
            current_profile = get_power_profile()
            if current_profile:
                if current_profile != "power-saver":
                    self.saved_power_profile = current_profile
                    try:
                        with open(PREV_PROFILE_FILE, "w", encoding="utf-8") as fh:
                            fh.write(current_profile)
                    except OSError as exc:
                        log.warning("Failed to save previous profile to %s: %s", PREV_PROFILE_FILE, exc)
                    set_power_profile("power-saver")
                else:
                    log.info("Power profile already 'power-saver' (saved previous=%s)", self.saved_power_profile)

        for delay_ms in CLOSE_VERIFY_DELAYS_MS:
            self._schedule_oneshot(
                self.action_timers,
                delay_ms,
                lambda d=delay_ms: self._on_close_verify_timer(d),
            )

        self.safety_poll_id = GLib.timeout_add(
            CLOSE_SAFETY_POLL_MS,
            self._on_close_safety_poll,
        )

    def _on_close_verify_timer(self, delay_ms: int) -> None:
        if self._sync_lid_if_actually_open(f"close-verify-{delay_ms}ms"):
            return
        if self.stable_lid_state == 1:
            enforce_display_closed(f"close-verify-{delay_ms}ms", log_skip=False)

    def _on_close_safety_poll(self) -> bool:
        saved_sid = self.safety_poll_id
        self.safety_poll_id = 0
        if self._sync_lid_if_actually_open("closed-safety-poll"):
            return GLib.SOURCE_REMOVE
        if self.stable_lid_state != 1:
            return GLib.SOURCE_REMOVE
        self.safety_poll_id = saved_sid
        enforce_display_closed("closed-safety-poll", log_skip=False)
        return GLib.SOURCE_CONTINUE

    def _on_lid_opened(self) -> None:
        log.info("Lid opened (SW_LID=0)")
        restore_display_open("lid-open", force_pulse_if_off=False)
        reinit_touchpad("lid-open")

        # Power profile restoration
        saved = self.saved_power_profile
        if not saved and os.path.exists(PREV_PROFILE_FILE):
            try:
                with open(PREV_PROFILE_FILE, "r", encoding="utf-8") as fh:
                    saved = fh.read().strip() or None
            except OSError:
                pass

        if saved and saved != "power-saver":
            current_profile = get_power_profile()
            if current_profile == "power-saver":
                log.info("Restoring power profile to '%s' (previous selection before lid close)", saved)
                set_power_profile(saved)
            else:
                log.info("Current profile is '%s' (not 'power-saver'); leaving as-is", current_profile)

        self.saved_power_profile = None
        try:
            if os.path.exists(PREV_PROFILE_FILE):
                os.unlink(PREV_PROFILE_FILE)
        except OSError:
            pass

        for delay_ms in OPEN_VERIFY_DELAYS_MS:
            self._schedule_oneshot(
                self.action_timers,
                delay_ms,
                lambda d=delay_ms: self._on_open_retry_timer(d),
            )

    def _on_open_retry_timer(self, delay_ms: int) -> None:
        if self.stable_lid_state == 0:
            reinit_touchpad(f"lid-open-retry-{delay_ms}ms")
            restore_display_open(f"lid-open-verify-{delay_ms}ms", force_pulse_if_off=True)


def main() -> int:
    watcher = LidWatcher()
    watcher.start()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
