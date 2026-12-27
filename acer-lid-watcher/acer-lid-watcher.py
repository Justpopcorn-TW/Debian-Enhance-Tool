#!/usr/bin/env python3
"""Lid state watcher for Acer Aspire AM16-52P.

1. On lid open (SW_LID == 0), re-initializes the PNP0C50:00 36B6:C001 I2C-HID
   touchpad into Precision Touchpad mode ([7, 3] Input Mode, [5, 3] Switches),
   since HandleLidSwitch=lock does not trigger kernel hid_multitouch mt_resume().
2. While lid is physically closed (SW_LID == 1) and no external monitor is
   attached (HasExternalMonitor == False), enforces Mutter DisplayConfig
   PowerSaveMode = 1 so the panel backlight turns off even with the GNOME
   'unblank' extension active. On lid open, restores PowerSaveMode = 0 and
   waits until eDP DPMS is On and DPCD confirms link training is complete
   before ever checking/resetting sysfs bl_power (leaving user brightness
   untouched so the panel wakes straight to the configured brightness).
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
LID_OPEN_DEBOUNCE_MS = 30
LID_CLOSE_DEBOUNCE_MS = 150
LID_DEVICE_RETRY_MS = 2000
OPEN_VERIFY_DELAYS_MS = (600, 1200)
CLOSE_VERIFY_DELAYS_MS = (250, 600, 1500, 3000)
CLOSE_PROFILE_DELAY_MS = 600
UPOWER_VERIFY_DELAYS_MS = (250, 1000)
CLOSE_SAFETY_POLL_MS = 10000
EDP_MIN_OFF_TIME_MS = 500
EDP_DPMS_POLL_MS = 40
EDP_POST_DPMS_QUIET_MS = 350
EDP_DPCD_RETRY_MS = 100
EDP_TRAIN_WAIT_TIMEOUT_MS = 2000

# DisplayPort DPCD registers for post-DPMS eDP link-training verification
DPCD_LANE_COUNT_SET = 0x00101
DPCD_LANE0_1_STATUS = 0x00202
DPCD_PSR_STATUS = 0x02008
DP_LANE_TRAINED_MASK = 0x07  # CR_DONE | CHANNEL_EQ_DONE | SYMBOL_LOCKED
DP_INTERLANE_ALIGN_DONE = 0x01

DISPLAY_BUS_NAME = "org.gnome.Mutter.DisplayConfig"
DISPLAY_OBJECT_PATH = "/org/gnome/Mutter/DisplayConfig"
DBUS_PROPS_IFACE = "org.freedesktop.DBus.Properties"
PREV_PROFILE_FILE = "/run/acer-lid-watcher-prev-profile"
LEGACY_PREV_BRIGHTNESS_FILE = "/run/acer-lid-watcher-prev-brightness"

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


def get_primary_backlight_dir() -> Optional[str]:
    """Return the preferred sysfs backlight directory (intel_backlight first)."""
    preferred = "/sys/class/backlight/intel_backlight"
    if os.path.isdir(preferred):
        return preferred
    dirs = sorted(glob.glob("/sys/class/backlight/*"))
    for path in dirs:
        if os.path.isdir(path):
            return path
    return None


def read_backlight_brightness(bl_dir: str) -> Optional[int]:
    """Read integer brightness from sysfs backlight directory."""
    try:
        with open(os.path.join(bl_dir, "brightness"), "r", encoding="utf-8") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError) as exc:
        log.warning("Failed reading brightness from %s: %s", bl_dir, exc)
        return None


def write_backlight_brightness(bl_dir: str, value: int) -> bool:
    """Write integer brightness to sysfs backlight directory."""
    try:
        with open(os.path.join(bl_dir, "brightness"), "w", encoding="utf-8") as fh:
            fh.write(f"{value}\n")
        return True
    except OSError as exc:
        log.warning("Failed writing brightness=%d to %s: %s", value, bl_dir, exc)
        return False


def recover_legacy_parked_brightness() -> None:
    """One-time cleanup if an older daemon left brightness parked at 1."""
    if not os.path.exists(LEGACY_PREV_BRIGHTNESS_FILE):
        return
    try:
        with open(LEGACY_PREV_BRIGHTNESS_FILE, "r", encoding="utf-8") as fh:
            saved = int(fh.read().strip())
        bl_dir = get_primary_backlight_dir()
        if bl_dir and saved > 1:
            current = read_backlight_brightness(bl_dir)
            if current is not None and current <= 1:
                if write_backlight_brightness(bl_dir, saved):
                    log.info("Recovered previously parked brightness -> %d", saved)
    except (OSError, ValueError):
        pass
    finally:
        try:
            os.unlink(LEGACY_PREV_BRIGHTNESS_FILE)
        except OSError:
            pass


def get_connected_edp_dirs() -> list[str]:
    """Return sysfs connector directories for all connected eDP panels."""
    dirs: list[str] = []
    for status_path in sorted(glob.glob("/sys/class/drm/card*-eDP-*/status")):
        try:
            with open(status_path, "r", encoding="utf-8", errors="replace") as fh:
                if fh.read().strip().lower() == "connected":
                    dirs.append(os.path.dirname(status_path))
        except OSError:
            continue
    return dirs


def is_edp_dpms_on() -> bool:
    """Return True if all connected eDP connectors report dpms=On and enabled."""
    edp_dirs = get_connected_edp_dirs()
    if not edp_dirs:
        return False
    for conn_dir in edp_dirs:
        try:
            with open(os.path.join(conn_dir, "dpms"), "r", encoding="utf-8", errors="replace") as fh:
                dpms = fh.read().strip().lower()
            with open(os.path.join(conn_dir, "enabled"), "r", encoding="utf-8", errors="replace") as fh:
                enabled = fh.read().strip().lower()
            if dpms != "on" or enabled != "enabled":
                return False
        except OSError:
            return False
    return True


def check_edp_link_trained() -> tuple[bool, str]:
    """Verify eDP DPMS is On and DPCD reports link training complete (or PSR RFB active).

    Never touches /dev/drm_dp_aux* while DPMS is Off so we do not contend with
    in-flight kernel link training on the AUX channel.
    """
    if not is_edp_dpms_on():
        return False, "dpms-not-on"

    checked_aux = False
    details: list[str] = []
    for conn_dir in get_connected_edp_dirs():
        aux_dirs = sorted(glob.glob(os.path.join(conn_dir, "drm_dp_aux*")))
        if not aux_dirs:
            continue
        aux_name = os.path.basename(aux_dirs[0])
        aux_dev = f"/dev/{aux_name}"
        if not os.path.exists(aux_dev):
            continue

        fd: Optional[int] = None
        try:
            fd = os.open(aux_dev, os.O_RDONLY | os.O_CLOEXEC)
            lane_count_raw = os.pread(fd, 1, DPCD_LANE_COUNT_SET)
            status_raw = os.pread(fd, 3, DPCD_LANE0_1_STATUS)
            if len(lane_count_raw) < 1 or len(status_raw) < 3:
                return False, f"{aux_name}:short-dpcd-read"

            psr_state = 0
            try:
                psr_raw = os.pread(fd, 1, DPCD_PSR_STATUS)
                if len(psr_raw) >= 1:
                    psr_state = psr_raw[0] & 0x07
            except OSError:
                psr_state = 0

            checked_aux = True
            # PSR state 4 = resyncing out of PSR, 7 = sink internal error
            if psr_state in (4, 7):
                return False, f"{aux_name}:psr={psr_state}"
            # PSR state 2 (active RFB display) or 3 (capture+display) means
            # the sink already locked onto valid frames even if main link slept.
            if psr_state in (2, 3):
                details.append(f"{aux_name}:psr-rfb={psr_state}")
                continue

            lane_count = lane_count_raw[0] & 0x1F
            lane0_1, lane2_3, align = status_raw[0], status_raw[1], status_raw[2]
            if lane_count not in (1, 2, 4):
                return False, f"{aux_name}:lane_count={lane_count}"

            for lane in range(lane_count):
                reg = lane0_1 if lane < 2 else lane2_3
                nibble = (reg >> (4 * (lane % 2))) & 0x0F
                if (nibble & DP_LANE_TRAINED_MASK) != DP_LANE_TRAINED_MASK:
                    return (
                        False,
                        f"{aux_name}:lane{lane}={nibble:#x}(lanes={lane_count},align={align:#x},psr={psr_state})",
                    )

            if lane_count > 1 and (align & DP_INTERLANE_ALIGN_DONE) == 0:
                return (
                    False,
                    f"{aux_name}:unaligned(lanes={lane_count},align={align:#x},psr={psr_state})",
                )

            details.append(f"{aux_name}:trained({lane_count}L)")
        except (PermissionError, FileNotFoundError):
            continue
        except OSError as exc:
            # Transient AUX busy/I/O error while panel finishes powering up
            return False, f"{aux_name}:aux-err={exc.errno}"
        finally:
            if fd is not None:
                os.close(fd)

    if checked_aux:
        return True, ",".join(details)
    return True, "dpms-on"


def ensure_backlight_unblanked(reason: str) -> None:
    """Ensure backlight sysfs bl_power is unblanked (0) only when eDP DPMS is On."""
    if not is_edp_dpms_on():
        log.debug("Skipping bl_power unblank (%s): eDP DPMS is not On yet", reason)
        return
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


def get_edp_dpms_off_reasons() -> list[str]:
    """Return hardware indicators showing a connected eDP panel has DPMS off."""
    reasons: list[str] = []
    for conn_dir in get_connected_edp_dirs():
        conn_name = os.path.basename(conn_dir)
        try:
            with open(os.path.join(conn_dir, "dpms"), "r", encoding="utf-8", errors="replace") as fh:
                dpms = fh.read().strip()
            if dpms.lower() != "on":
                reasons.append(f"{conn_name}:dpms={dpms}")
        except OSError:
            continue
    return reasons


def enforce_display_closed(reason: str, log_skip: bool = False) -> bool:
    """Set PowerSaveMode=1 on active seat0 graphical sessions if undocked.

    Returns True if PowerSaveMode=1 was actively issued.
    """
    if read_acpi_lid_state() == 0:
        log.info("Skipping PowerSaveMode=1 (%s): ACPI lid state is open", reason)
        return False
    changed = False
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
            if set_power_save_mode(uid, gid, bus_addr, 1):
                changed = True
    return changed


def restore_display_open(reason: str, force_pulse_if_off: bool = False) -> bool:
    """Ensure PowerSaveMode=0 on seat0 graphical sessions without touching bl_power early.

    Returns True if a PowerSaveMode change or recovery pulse was issued.
    """
    if is_edp_dpms_on() and not force_pulse_if_off:
        return False
    dpms_off_reasons = get_edp_dpms_off_reasons()
    triggered = False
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
            triggered = True
        elif force_pulse_if_off and has_ext is False and dpms_off_reasons:
            log.warning(
                "Session %s (uid=%d) reports PowerSaveMode=0 while panel DPMS still off (%s); toggling 1->0 (%s)",
                sid,
                uid,
                ", ".join(dpms_off_reasons),
                reason,
            )
            set_power_save_mode(uid, gid, bus_addr, 1)
            time.sleep(0.5)
            set_power_save_mode(uid, gid, bus_addr, 0)
            triggered = True
    return triggered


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
        self.close_profile_id: int = 0
        self.open_t12_delay_id: int = 0
        self.dpms_poll_id: int = 0
        self.post_quiet_id: int = 0
        self.train_wait_deadline: float = 0.0
        self.last_display_off_time: float = 0.0
        self.post_wake_done: bool = False

        self.system_bus: Optional[Gio.DBusConnection] = None
        self.upower_sub_id: int = 0

    def start(self) -> None:
        recover_legacy_parked_brightness()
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
        self._cancel_source("close_profile_id")
        self._cancel_source("open_t12_delay_id")
        self._cancel_source("dpms_poll_id")
        self._cancel_source("post_quiet_id")
        self._cancel_timers(self.action_timers)
        self._cancel_timers(self.upower_timers)
        self._detach_lid_device()
        if self.system_bus is not None and self.upower_sub_id:
            self.system_bus.signal_unsubscribe(self.upower_sub_id)
            self.upower_sub_id = 0

    def _cancel_close_activity(self) -> None:
        """Immediately disarm all lid-close timers so none can race with lid open."""
        self._cancel_timers(self.action_timers)
        self._cancel_timers(self.upower_timers)
        self._cancel_source("safety_poll_id")
        self._cancel_source("close_profile_id")

    def _cancel_open_activity(self) -> None:
        """Disarm all lid-open wake/verify timers."""
        self._cancel_source("open_t12_delay_id")
        self._cancel_source("dpms_poll_id")
        self._cancel_source("post_quiet_id")

    def _start_wait_for_edp_wake(self, reason: str) -> None:
        """Phase 1: poll sysfs DPMS only (no AUX reads!) until eDP reports On."""
        self._cancel_source("dpms_poll_id")
        self._cancel_source("post_quiet_id")
        self.train_wait_deadline = time.monotonic() + (EDP_TRAIN_WAIT_TIMEOUT_MS / 1000.0)
        if is_edp_dpms_on():
            self._schedule_post_dpms_quiet(reason)
            return
        self.dpms_poll_id = GLib.timeout_add(
            EDP_DPMS_POLL_MS,
            self._on_edp_dpms_poll,
            reason,
        )

    def _on_edp_dpms_poll(self, reason: str) -> bool:
        if self.stable_lid_state != 0:
            self.dpms_poll_id = 0
            return GLib.SOURCE_REMOVE

        if is_edp_dpms_on():
            self.dpms_poll_id = 0
            self._schedule_post_dpms_quiet(reason)
            return GLib.SOURCE_REMOVE

        if time.monotonic() >= self.train_wait_deadline:
            self.dpms_poll_id = 0
            log.warning("Timed out waiting for eDP DPMS On (%s)", reason)
            self._finish_lid_open_post_wake(f"{reason}-dpms-timeout")
            return GLib.SOURCE_REMOVE

        return GLib.SOURCE_CONTINUE

    def _schedule_post_dpms_quiet(self, reason: str) -> None:
        """Phase 2: stay completely quiet while i915 finishes AUX/PSR bringup."""
        self._cancel_source("post_quiet_id")
        self.post_quiet_id = GLib.timeout_add(
            EDP_POST_DPMS_QUIET_MS,
            self._on_edp_post_quiet_verify,
            reason,
        )

    def _on_edp_post_quiet_verify(self, reason: str) -> bool:
        self.post_quiet_id = 0
        if self.stable_lid_state != 0:
            return GLib.SOURCE_REMOVE

        trained, detail = check_edp_link_trained()
        if trained:
            log.info("eDP link settled (%s, %s); running post-wake tasks", reason, detail)
            self._finish_lid_open_post_wake(f"{reason}-{detail}")
            return GLib.SOURCE_REMOVE

        if time.monotonic() >= self.train_wait_deadline:
            log.warning(
                "Timed out waiting for eDP DPCD settle (%s, last=%s); running post-wake tasks",
                reason,
                detail,
            )
            self._finish_lid_open_post_wake(f"{reason}-timeout")
            return GLib.SOURCE_REMOVE

        self.post_quiet_id = GLib.timeout_add(
            EDP_DPCD_RETRY_MS,
            self._on_edp_post_quiet_verify,
            reason,
        )
        return GLib.SOURCE_REMOVE

    def _restore_saved_power_profile(self) -> None:
        """Restore pre-close power profile after eDP wake has settled."""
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

    def _finish_lid_open_post_wake(self, reason: str) -> None:
        """Run non-urgent wake tasks only after eDP link training & PSR settle."""
        if self.stable_lid_state != 0:
            return
        self.post_wake_done = True
        ensure_backlight_unblanked(reason)
        reinit_touchpad(reason)
        self._restore_saved_power_profile()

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
        if read_acpi_lid_state() == 0:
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
            self._cancel_close_activity()
            self._on_lid_opened()
            return True
        return False

    def _on_upower_verify_timer(self) -> None:
        if self._sync_lid_if_actually_open("upower-verify"):
            return
        if self.stable_lid_state == 1:
            if enforce_display_closed("upower-properties-changed", log_skip=False):
                self.last_display_off_time = time.monotonic()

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
            restore_display_open("startup", force_pulse_if_off=False)
            self._start_wait_for_edp_wake("startup")
        return GLib.SOURCE_REMOVE

    def _on_lid_fd_ready(self, _fd: int, condition: GLib.IOCondition) -> bool:
        if condition & (GLib.IOCondition.ERR | GLib.IOCondition.HUP):
            log.warning("Lid device %s disconnected; re-attaching", self.lid_path)
            self._detach_lid_device()
            self.retry_attach_id = GLib.timeout_add(LID_DEVICE_RETRY_MS, self._attach_lid_device)
            return GLib.SOURCE_REMOVE

        assert self.lid_dev is not None
        saw_lid_event = False
        last_lid_value: Optional[int] = None
        try:
            while True:
                try:
                    for ev in self.lid_dev.events():
                        if ev.matches(libevdev.EV_SW.SW_LID):
                            saw_lid_event = True
                            last_lid_value = int(ev.value)
                    break
                except libevdev.EventsDroppedException:
                    saw_lid_event = True
                    for ev in self.lid_dev.sync():
                        if ev.matches(libevdev.EV_SW.SW_LID):
                            saw_lid_event = True
                            last_lid_value = int(ev.value)
        except OSError as exc:
            log.warning("Error reading %s: %s; re-attaching", self.lid_path, exc)
            self._detach_lid_device()
            self.retry_attach_id = GLib.timeout_add(LID_DEVICE_RETRY_MS, self._attach_lid_device)
            return GLib.SOURCE_REMOVE

        if saw_lid_event:
            # On lid-open edge, disarm all close timers immediately so no
            # stray close-verify or UPower timer can send PowerSaveMode=1 mid-wake.
            if last_lid_value == 0:
                self._cancel_close_activity()
                delay_ms = LID_OPEN_DEBOUNCE_MS
            else:
                delay_ms = LID_CLOSE_DEBOUNCE_MS
            self._cancel_source("debounce_id")
            self.debounce_id = GLib.timeout_add(delay_ms, self._on_debounced_lid)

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
        self._cancel_close_activity()
        self._cancel_open_activity()

        if current_state == 1:
            self._on_lid_closed()
        else:
            self._on_lid_opened()

        return GLib.SOURCE_REMOVE

    def _on_lid_closed(self) -> None:
        log.info("Lid closed (SW_LID=1)")
        self._cancel_open_activity()
        if enforce_display_closed("lid-close", log_skip=True) or not is_edp_dpms_on():
            self.last_display_off_time = time.monotonic()

        # Defer power-saver switch until eDP has finished powering down (and skip
        # thrashing the Acer ACPI EC on brief <600ms lid close/reopen bounces).
        self._cancel_source("close_profile_id")
        self.close_profile_id = GLib.timeout_add(
            CLOSE_PROFILE_DELAY_MS,
            self._on_close_power_profile_timer,
        )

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

    def _on_close_power_profile_timer(self) -> bool:
        self.close_profile_id = 0
        if self._sync_lid_if_actually_open("close-power-profile"):
            return GLib.SOURCE_REMOVE
        if self.stable_lid_state != 1:
            return GLib.SOURCE_REMOVE
        if any_external_monitor_connected():
            log.info("External monitor detected while lid closed; leaving power profile untouched")
            return GLib.SOURCE_REMOVE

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
        return GLib.SOURCE_REMOVE

    def _on_close_verify_timer(self, delay_ms: int) -> None:
        if self._sync_lid_if_actually_open(f"close-verify-{delay_ms}ms"):
            return
        if self.stable_lid_state == 1:
            if enforce_display_closed(f"close-verify-{delay_ms}ms", log_skip=False):
                self.last_display_off_time = time.monotonic()

    def _on_close_safety_poll(self) -> bool:
        saved_sid = self.safety_poll_id
        self.safety_poll_id = 0
        if self._sync_lid_if_actually_open("closed-safety-poll"):
            return GLib.SOURCE_REMOVE
        if self.stable_lid_state != 1:
            return GLib.SOURCE_REMOVE
        self.safety_poll_id = saved_sid
        if enforce_display_closed("closed-safety-poll", log_skip=False):
            self.last_display_off_time = time.monotonic()
        return GLib.SOURCE_CONTINUE

    def _issue_display_open(self, reason: str) -> bool:
        self.open_t12_delay_id = 0
        if self.stable_lid_state != 0:
            return GLib.SOURCE_REMOVE
        restore_display_open(reason, force_pulse_if_off=False)
        self._start_wait_for_edp_wake(reason)
        return GLib.SOURCE_REMOVE

    def _on_lid_opened(self) -> None:
        log.info("Lid opened (SW_LID=0)")
        self._cancel_close_activity()
        self._cancel_open_activity()
        self.post_wake_done = False

        # Respect eDP T12 minimum off-to-on power-cycle interval if panel was
        # just turned off moments ago and isn't already waking.
        elapsed_ms = (time.monotonic() - self.last_display_off_time) * 1000.0
        if not is_edp_dpms_on() and self.last_display_off_time > 0.0 and elapsed_ms < EDP_MIN_OFF_TIME_MS:
            wait_ms = max(20, int(EDP_MIN_OFF_TIME_MS - elapsed_ms))
            log.info("Delaying PowerSaveMode=0 by %dms to respect eDP T12 off interval", wait_ms)
            self.open_t12_delay_id = GLib.timeout_add(
                wait_ms,
                self._issue_display_open,
                "lid-open-t12",
            )
        else:
            self._issue_display_open("lid-open")

        for delay_ms in OPEN_VERIFY_DELAYS_MS:
            self._schedule_oneshot(
                self.action_timers,
                delay_ms,
                lambda d=delay_ms: self._on_open_retry_timer(d),
            )

    def _on_open_retry_timer(self, delay_ms: int) -> None:
        if self.stable_lid_state != 0:
            return
        if delay_ms >= 1200:
            reinit_touchpad(f"lid-open-retry-{delay_ms}ms")
        if not is_edp_dpms_on():
            pulsed = restore_display_open(
                f"lid-open-verify-{delay_ms}ms",
                force_pulse_if_off=(delay_ms >= 1200),
            )
            if pulsed:
                self._start_wait_for_edp_wake(f"lid-open-verify-{delay_ms}ms")
        elif not self.post_wake_done and self.dpms_poll_id == 0 and self.post_quiet_id == 0:
            self._finish_lid_open_post_wake(f"lid-open-verify-{delay_ms}ms")


def main() -> int:
    watcher = LidWatcher()
    watcher.start()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
