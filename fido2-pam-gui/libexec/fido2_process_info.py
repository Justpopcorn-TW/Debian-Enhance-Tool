#!/usr/bin/python3 -sP
"""Shared process, Polkit policy, desktop app, and localization helpers."""

from __future__ import annotations

import gettext
import json
import os
import pwd
import shlex
import shutil
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Optional

POLKIT_CONTEXT_PATH = "/run/fido2-pam-gate/polkit-context.json"
POLKIT_ACTION_DIRS = (
    "/usr/share/polkit-1/actions",
    "/usr/local/share/polkit-1/actions",
)
MAX_DISPLAY_LEN = 220
POLKIT_CONTEXT_MAX_AGE_SECS = 120.0

_TERMINAL_ALIASES = {
    "gnome-terminal-server": ("org.gnome.Terminal.desktop", "終端機", "org.gnome.Terminal"),
    "gnome-terminal-": ("org.gnome.Terminal.desktop", "終端機", "org.gnome.Terminal"),
    "gnome-terminal": ("org.gnome.Terminal.desktop", "終端機", "org.gnome.Terminal"),
    "ptyxis": ("org.gnome.Ptyxis.desktop", "Ptyxis", "org.gnome.Ptyxis"),
    "ptyxis-agent": ("org.gnome.Ptyxis.desktop", "Ptyxis", "org.gnome.Ptyxis"),
    "kgx": ("org.gnome.Console.desktop", "Console", "org.gnome.Console"),
    "tilix": ("com.gexperts.Tilix.desktop", "Tilix", "com.gexperts.Tilix"),
    "alacritty": ("Alacritty.desktop", "Alacritty", "Alacritty"),
    "kitty": ("kitty.desktop", "kitty", "kitty"),
    "wezterm-gui": ("org.wezfurlong.wezterm.desktop", "WezTerm", "org.wezfurlong.wezterm"),
    "xfce4-terminal": ("xfce4-terminal.desktop", "Xfce Terminal", "org.xfce.terminal"),
    "konsole": ("org.kde.konsole.desktop", "Konsole", "utilities-terminal"),
    "xterm": ("xterm.desktop", "XTerm", "utilities-terminal"),
}

_APP_ALIASES = {
    "gnome-control-center": ("org.gnome.Settings.desktop", "Settings", "org.gnome.Settings"),
    "gnome-disks": ("org.gnome.DiskUtility.desktop", "Disks", "org.gnome.DiskUtility"),
    "gparted": ("gparted.desktop", "GParted", "gparted"),
    "gpartedbin": ("gparted.desktop", "GParted", "gparted"),
    "grub-customizer": ("grub-customizer.desktop", "Grub Customizer", "grub-customizer"),
    "gnome-software": ("org.gnome.Software.desktop", "Software", "org.gnome.Software"),
    "blueman-manager": ("blueman-manager.desktop", "Bluetooth Manager", "blueman-device"),
    "synaptic": ("synaptic.desktop", "Synaptic Package Manager", "synaptic"),
    "synaptic-pkexec": ("synaptic.desktop", "Synaptic Package Manager", "synaptic"),
    "antigravity": ("antigravity.desktop", "Antigravity", "antigravity"),
    "code": ("code.desktop", "Visual Studio Code", "vscode"),
}

_SHELL_COMMS = {"sh", "bash", "zsh", "fish", "dash", "ksh", "ash", "tcsh", "csh"}
_IGNORED_ANCESTORS = {
    "systemd",
    "init",
    "(sd-pam)",
    "polkit-agent-helper-1",
    "polkit-agent-he",
    "gnome-session-binary",
    "gnome-session-b",
    "dbus-daemon",
}
_KNOWN_POLKIT_CLI_TOOLS = {
    "systemctl",
    "timedatectl",
    "hostnamectl",
    "localectl",
    "loginctl",
    "bootctl",
    "coredumpctl",
    "nmcli",
    "flatpak",
    "udisksctl",
    "pkcon",
    "fwupdmgr",
    "apt",
    "apt-get",
    "dpkg",
    "grub-customizer",
    "gpartedbin",
    "gnome-disks",
    "gnome-control-center",
    "gnome-software",
    "blueman-manager",
    "synaptic",
}

_SUDO_VALUE_FLAGS = {
    "-C", "--close-from",
    "-D", "--chdir",
    "-g", "--group",
    "-h", "--host",
    "-p", "--prompt",
    "-R", "--chroot",
    "-r", "--role",
    "-T", "--command-timeout",
    "-t", "--type",
    "-U", "--other-user",
    "-u", "--user",
}


@dataclass(slots=True)
class ProcNode:
    pid: int
    ppid: Optional[int]
    ruid: Optional[int]
    comm: str
    exe: str
    argv: list[str]

    @property
    def cmdline(self) -> str:
        return " ".join(self.argv) if self.argv else self.comm

    @property
    def base_name(self) -> str:
        if self.exe:
            return os.path.basename(self.exe)
        if self.argv:
            return os.path.basename(self.argv[0])
        return self.comm


def truncate_text(text: str, limit: int = MAX_DISPLAY_LEN) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3] + "..."


def read_proc_argv(pid: int) -> list[str]:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
        return [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
    except OSError:
        return []


def read_proc_comm(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as f:
            return truncate_text(f.read().strip(), 64) or "unknown"
    except OSError:
        return "unknown"


def read_proc_ppid(pid: int) -> Optional[int]:
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
            data = f.read()
        rest = data.rsplit(")", 1)[1].split()
        return int(rest[1])
    except (OSError, IndexError, ValueError):
        return None


def read_proc_ruid(pid: int) -> Optional[int]:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("Uid:"):
                    return int(line.split()[1])
    except (OSError, IndexError, ValueError):
        return None
    return None


def read_proc_exe(pid: int) -> str:
    try:
        target = os.readlink(f"/proc/{pid}/exe")
        if target.endswith(" (deleted)"):
            target = target[:-10]
        return target
    except OSError:
        return ""


def read_proc_node(pid: int) -> Optional[ProcNode]:
    if pid <= 0 or not os.path.isdir(f"/proc/{pid}"):
        return None
    comm = read_proc_comm(pid)
    argv = read_proc_argv(pid)
    exe = read_proc_exe(pid)
    if not exe and argv:
        candidate = argv[0]
        if os.path.isabs(candidate):
            exe = candidate
        else:
            exe = shutil.which(candidate) or ""
    return ProcNode(
        pid=pid,
        ppid=read_proc_ppid(pid),
        ruid=read_proc_ruid(pid),
        comm=comm,
        exe=exe,
        argv=argv,
    )


def walk_ancestors(start_pid: Optional[int], max_depth: int = 12) -> list[ProcNode]:
    """Return process chain starting at start_pid up towards session root."""
    chain: list[ProcNode] = []
    seen: set[int] = set()
    pid = start_pid
    for _ in range(max_depth):
        if pid is None or pid <= 1 or pid in seen:
            break
        seen.add(pid)
        node = read_proc_node(pid)
        if node is None:
            break
        chain.append(node)
        pid = node.ppid
    return chain


def snapshot_process_for_context(pid: int) -> dict[str, Any]:
    """Capture proc node + ancestor chain into a JSON-serializable dict."""
    chain = walk_ancestors(pid, max_depth=10)
    if not chain:
        return {}
    head = chain[0]
    return {
        "pid": head.pid,
        "ruid": head.ruid,
        "comm": head.comm,
        "exe": head.exe,
        "argv": head.argv,
        "cmdline": head.cmdline,
        "ancestors": [
            {
                "pid": n.pid,
                "comm": n.comm,
                "exe": n.exe,
                "argv": n.argv,
                "cmdline": n.cmdline,
            }
            for n in chain[1:]
        ],
    }


def _nodes_from_snapshot(snap: dict[str, Any]) -> list[ProcNode]:
    nodes: list[ProcNode] = []
    raw_pid = snap.get("caller_pid") or snap.get("pid")
    if not snap or not raw_pid:
        return nodes
    nodes.append(
        ProcNode(
            pid=int(raw_pid),
            ppid=None,
            ruid=snap.get("caller_uid") if snap.get("caller_uid") is not None else snap.get("ruid"),
            comm=str(snap.get("comm") or "unknown"),
            exe=str(snap.get("exe") or ""),
            argv=[str(a) for a in snap.get("argv") or []],
        )
    )
    for anc in snap.get("ancestors") or []:
        if not anc.get("pid"):
            continue
        nodes.append(
            ProcNode(
                pid=int(anc["pid"]),
                ppid=None,
                ruid=None,
                comm=str(anc.get("comm") or "unknown"),
                exe=str(anc.get("exe") or ""),
                argv=[str(a) for a in anc.get("argv") or []],
            )
        )
    return nodes


def parse_sudo_argv(argv: list[str]) -> tuple[str, bool, list[str]]:
    """Extract (target_user, is_shell, target_argv) from sudo argv."""
    target_user = "root"
    is_shell = False
    i = 1 if argv else 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            i += 1
            break
        if not arg.startswith("-") or arg == "-":
            break
        if arg in ("-i", "--login", "-s", "--shell"):
            is_shell = True
            i += 1
            continue
        if arg in _SUDO_VALUE_FLAGS:
            if arg in ("-u", "--user") and i + 1 < len(argv):
                target_user = argv[i + 1]
            i += 2
            continue
        if "=" in arg:
            flag, val = arg.split("=", 1)
            if flag in ("--user", "-u"):
                target_user = val
            i += 1
            continue
        # Handle bundled short flags like -ik or -ufoo
        if len(arg) > 2 and not arg.startswith("--"):
            if "i" in arg[1:] or "s" in arg[1:]:
                is_shell = True
            if "u" in arg[1:]:
                idx = arg.index("u")
                rest = arg[idx + 1 :]
                if rest:
                    target_user = rest
                elif i + 1 < len(argv):
                    target_user = argv[i + 1]
                    i += 1
        i += 1

    target_argv = argv[i:]
    return target_user, is_shell, target_argv


def parse_pkexec_argv(argv: list[str]) -> tuple[str, list[str]]:
    """Extract (target_user, target_argv) from pkexec argv."""
    target_user = "root"
    i = 1 if argv else 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            i += 1
            break
        if not arg.startswith("-") or arg == "-":
            break
        if arg == "--user" and i + 1 < len(argv):
            target_user = argv[i + 1]
            i += 2
            continue
        if arg.startswith("--user="):
            target_user = arg.split("=", 1)[1] or "root"
            i += 1
            continue
        if arg in ("--disable-internal-agent", "--keep-cwd"):
            i += 1
            continue
        i += 1

    return target_user, argv[i:]


def detect_system_locale(env_lang: str = "") -> str:
    """Return active locale string like zh_TW.UTF-8."""
    if env_lang:
        return env_lang
    for env_key in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    for path in ("/etc/locale.conf", "/etc/default/locale"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    stripped = line.strip()
                    if stripped.startswith("LANG="):
                        return stripped.split("=", 1)[1].strip().strip("\"'")
        except OSError:
            continue
    return "C.UTF-8"


def _lang_candidates(locale_str: str) -> list[str]:
    base = locale_str.split(".", 1)[0].split("@", 1)[0]
    if not base or base in ("C", "POSIX"):
        return []
    candidates: list[str] = []
    lower = base.lower().replace("-", "_")
    if lower == "zh_tw":
        candidates.extend(["zh_tw", "zh-tw", "zh-hant-tw", "zh_hant_tw", "zh-hant", "zh_hant", "zh_hk", "zh"])
    elif lower == "zh_hk":
        candidates.extend(["zh_hk", "zh-hk", "zh-hant-hk", "zh-hant", "zh_tw", "zh"])
    elif lower == "zh_cn":
        candidates.extend(["zh_cn", "zh-cn", "zh-hans-cn", "zh-hans", "zh"])
    else:
        candidates.append(lower)
        candidates.append(lower.replace("_", "-"))
        if "_" in lower:
            candidates.append(lower.split("_", 1)[0])
    # Deduplicate preserving order
    seen: set[str] = set()
    out: list[str] = []
    for item in candidates:
        norm = item.lower().replace("_", "-")
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _pick_xml_localized(
    parent: ET.Element,
    tag: str,
    lang_prefs: list[str],
) -> tuple[str, str]:
    """Return (best_localized_text, default_english_text) for XML tag."""
    xml_lang_attr = "{http://www.w3.org/XML/1998/namespace}lang"
    default_text = ""
    by_lang: dict[str, str] = {}
    for elem in parent.findall(tag):
        text = " ".join((elem.text or "").split())
        if not text:
            continue
        raw_lang = elem.attrib.get(xml_lang_attr) or elem.attrib.get("lang") or ""
        if not raw_lang:
            if not default_text:
                default_text = text
        else:
            norm = raw_lang.strip().lower().replace("_", "-")
            by_lang[norm] = text

    for pref in lang_prefs:
        if pref in by_lang:
            return by_lang[pref], default_text
    return default_text, default_text


@dataclass(slots=True)
class PolkitPolicyInfo:
    action_id: str
    description: str
    message: str
    default_message: str
    icon_name: str
    exec_path: str


def _iter_policy_actions(lang: str) -> list[PolkitPolicyInfo]:
    lang_prefs = _lang_candidates(lang)
    results: list[PolkitPolicyInfo] = []
    for directory in POLKIT_ACTION_DIRS:
        if not os.path.isdir(directory):
            continue
        try:
            names = sorted(n for n in os.listdir(directory) if n.endswith(".policy"))
        except OSError:
            continue
        for name in names:
            path = os.path.join(directory, name)
            try:
                tree = ET.parse(path)
            except (ET.ParseError, OSError):
                continue
            root = tree.getroot()
            root_icon = (root.findtext("icon_name") or "").strip()
            for action in root.findall("action"):
                aid = action.attrib.get("id", "").strip()
                if not aid:
                    continue
                icon_name = (action.findtext("icon_name") or root_icon).strip()
                exec_path = ""
                for ann in action.findall("annotate"):
                    if ann.attrib.get("key") == "org.freedesktop.policykit.exec.path":
                        exec_path = (ann.text or "").strip()
                        break
                desc, _ = _pick_xml_localized(action, "description", lang_prefs)
                msg, default_msg = _pick_xml_localized(action, "message", lang_prefs)
                results.append(
                    PolkitPolicyInfo(
                        action_id=aid,
                        description=desc,
                        message=msg,
                        default_message=default_msg,
                        icon_name=icon_name,
                        exec_path=exec_path,
                    )
                )
    return results


def resolve_polkit_policy(
    action_id: str = "",
    exec_path: str = "",
    lang: str = "C.UTF-8",
) -> Optional[PolkitPolicyInfo]:
    """Match a Polkit .policy entry by action_id or exec_path."""
    actions = _iter_policy_actions(lang)
    if action_id:
        for item in actions:
            if item.action_id == action_id:
                return item
    if exec_path:
        real_target = os.path.realpath(exec_path) if os.path.exists(exec_path) else exec_path
        for item in actions:
            if not item.exec_path:
                continue
            if item.exec_path == exec_path:
                return item
            if os.path.exists(item.exec_path) and os.path.realpath(item.exec_path) == real_target:
                return item
    return None


class DesktopResolver:
    """Resolve executable names/paths to friendly application names and icons."""

    def __init__(self) -> None:
        self._by_id: dict[str, tuple[str, str]] = {}
        self._by_exec: dict[str, tuple[str, str]] = {}
        self._loaded = False

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        try:
            import gi

            gi.require_version("GioUnix", "2.0")
            from gi.repository import GioUnix

            apps = GioUnix.DesktopAppInfo.get_all()
        except Exception:
            apps = []

        visible_exec: dict[str, tuple[str, str]] = {}
        hidden_exec: dict[str, tuple[str, str]] = {}

        for app in apps:
            try:
                app_id = (app.get_id() or "").strip()
                name = (app.get_name() or app.get_display_name() or "").strip()
                icon_obj = app.get_icon()
                icon = icon_obj.to_string() if icon_obj else ""
                if not name:
                    continue
                entry = (name, icon)
                if app_id:
                    self._by_id[app_id] = entry

                target_map = visible_exec if app.should_show() else hidden_exec
                exe = (app.get_executable() or "").strip()
                if exe and exe not in ("pkexec", "env", "sh", "bash"):
                    target_map.setdefault(exe, entry)
                    target_map.setdefault(os.path.basename(exe), entry)
                cmdline = (app.get_commandline() or "").strip()
                if cmdline:
                    try:
                        parts = shlex.split(cmdline)
                    except ValueError:
                        parts = cmdline.split()
                    for tok in parts:
                        base = os.path.basename(tok)
                        if base in ("env", "pkexec", "sh", "bash") or "=" in tok:
                            continue
                        target_map.setdefault(base, entry)
                        if tok.startswith("/"):
                            target_map.setdefault(tok, entry)
                        break
            except Exception:
                continue

        self._by_exec = {**hidden_exec, **visible_exec}

    def lookup(self, exe: str = "", comm: str = "") -> Optional[tuple[str, str]]:
        """Return (app_name, icon_name) for an executable path or comm."""
        self._ensure_loaded()
        candidates: list[str] = []
        if exe:
            candidates.append(exe)
            candidates.append(os.path.basename(exe))
            if os.path.exists(exe):
                real = os.path.realpath(exe)
                candidates.append(real)
                candidates.append(os.path.basename(real))
        if comm:
            candidates.append(comm)

        for key in candidates:
            if not key:
                continue
            alias = _TERMINAL_ALIASES.get(key) or _APP_ALIASES.get(key)
            if alias:
                desktop_id, fallback_name, fallback_icon = alias
                if desktop_id in self._by_id:
                    name, icon = self._by_id[desktop_id]
                    return name, (icon or fallback_icon)
                return fallback_name, fallback_icon
            if key in self._by_exec:
                return self._by_exec[key]
        return None


@dataclass(slots=True)
class DialogStrings:
    is_zh_hant: bool
    title: str
    authenticate: str
    use_password: str
    pin_placeholder: str
    wrong_pin: str
    caps_lock: str
    shell_target: str
    via_prefix: str
    wait_card_label: str
    wait_card_hint: str
    card_removed: str
    touch_label: str = "Touch your physical passkey"
    touch_hint: str = "Touch the sensor or fingerprint reader on your physical passkey to authenticate."

    @classmethod
    def for_locale(cls, locale_str: str) -> "DialogStrings":
        lang = locale_str.split(".", 1)[0].lower().replace("-", "_")
        is_zh_hant = lang.startswith(("zh_tw", "zh_hk", "zh_hant"))
        is_zh_hans = lang.startswith(("zh_cn", "zh_sg", "zh_hans"))

        try:
            trans = gettext.translation(
                "gnome-shell",
                "/usr/share/locale",
                languages=[locale_str.split(".", 1)[0]],
                fallback=True,
            )
            title = trans.gettext("Authentication Required")
            authenticate = trans.gettext("Authenticate")
        except Exception:
            title = "Authentication Required"
            authenticate = "Authenticate"

        if is_zh_hant:
            return cls(
                is_zh_hant=True,
                title=title if title != "Authentication Required" else "需要核對身分",
                authenticate=authenticate if authenticate != "Authenticate" else "驗證",
                use_password="改用密碼",
                pin_placeholder="通行密鑰 PIN 碼",
                wrong_pin="通行密鑰 PIN 碼錯誤，請再試一次或改用密碼。",
                caps_lock="Caps Lock 已開啟。",
                shell_target="互動式 Shell",
                via_prefix="來源",
                wait_card_label="請插入實體通行密鑰",
                wait_card_hint="偵測到讀卡機，插入實體通行密鑰後將自動切換至 PIN 碼輸入。",
                card_removed="已移除實體通行密鑰，請重新插入或改用密碼。",
                touch_label="請觸碰實體通行密鑰",
                touch_hint="請觸碰通行密鑰上的感應區或指紋辨識器以完成驗證。",
            )
        if is_zh_hans:
            return cls(
                is_zh_hant=False,
                title=title if title != "Authentication Required" else "需要认证",
                authenticate=authenticate if authenticate != "Authenticate" else "认证",
                use_password="改用密码",
                pin_placeholder="通行密钥 PIN 码",
                wrong_pin="通行密钥 PIN 码错误，请重试或改用密码。",
                caps_lock="Caps Lock 已开启。",
                shell_target="交互式 Shell",
                via_prefix="来源",
                wait_card_label="请插入实体通行密钥",
                wait_card_hint="检测到读卡器，插入实体通行密钥后将自动切换至 PIN 码输入。",
                card_removed="已移除实体通行密钥，请重新插入或改用密码。",
                touch_label="请触碰实体通行密钥",
                touch_hint="请触碰通行密钥上的感应区或指纹识别器以完成验证。",
            )
        return cls(
            is_zh_hant=False,
            title=title,
            authenticate=authenticate,
            use_password="Use Password",
            pin_placeholder="Passkey PIN",
            wrong_pin="Incorrect passkey PIN. Try again or use password.",
            caps_lock="Caps Lock is on.",
            shell_target="interactive shell",
            via_prefix="via",
            wait_card_label="Insert your physical passkey",
            wait_card_hint="Smartcard reader detected. Insert your physical passkey to continue.",
            card_removed="Physical passkey removed. Reinsert or use password.",
            touch_label="Touch your physical passkey",
            touch_hint="Touch the sensor or fingerprint reader on your physical passkey to authenticate.",
        )

    def format_run_message(self, cmd_display: str, target_user: str, is_shell: bool = False) -> str:
        if self.is_zh_hant:
            if is_shell:
                return f"需要核對身分才能以 {target_user} 開啟管理員 Shell"
            return f"需要核對身分才能以 {target_user} 執行「{cmd_display}」"
        if is_shell:
            return f"Authentication is required to start a {target_user} shell"
        return f"Authentication is required to run ‘{cmd_display}’ as {target_user}"


def resolve_user_profile(pw: pwd.struct_passwd) -> tuple[str, str]:
    """Return (display_name, avatar_path) for target user."""
    display_name = pw.pw_name
    gecos = (pw.pw_gecos or "").split(",", 1)[0].strip()
    if gecos:
        display_name = gecos

    accounts_user_file = f"/var/lib/AccountsService/users/{pw.pw_name}"
    try:
        with open(accounts_user_file, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("RealName="):
                    val = line.split("=", 1)[1].strip()
                    if val:
                        display_name = val
                    break
    except OSError:
        pass

    avatar_candidates = [
        f"/var/lib/AccountsService/icons/{pw.pw_name}",
        os.path.join(pw.pw_dir, ".face"),
        os.path.join(pw.pw_dir, ".face.icon"),
    ]
    avatar_path = ""
    for candidate in avatar_candidates:
        if os.path.isfile(candidate) and os.path.getsize(candidate) > 0:
            avatar_path = candidate
            break
    return display_name, avatar_path


def _read_live_polkit_entry(uid: int, path: str = POLKIT_CONTEXT_PATH) -> Optional[dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None

    requests = data.get("requests")
    if not isinstance(requests, list):
        return None

    now = time.time()
    best: Optional[dict[str, Any]] = None
    for req in reversed(requests):
        if not isinstance(req, dict):
            continue
        ts = float(req.get("ts") or 0.0)
        if now - ts > POLKIT_CONTEXT_MAX_AGE_SECS:
            continue
        uids = req.get("uids") or []
        caller_uid = req.get("caller_uid")
        if uids and uid not in uids and caller_uid != uid:
            continue
        # Prefer entry whose caller PID is still alive if multiple exist
        pid = req.get("caller_pid")
        if isinstance(pid, int) and pid > 0 and os.path.exists(f"/proc/{pid}"):
            return req
        if best is None:
            best = req
    return best


def _find_pending_pkexec_chain(uid: int) -> Optional[list[ProcNode]]:
    try:
        pids = sorted(
            (int(name) for name in os.listdir("/proc") if name.isdigit()),
            reverse=True,
        )
    except OSError:
        return None

    for pid in pids:
        if read_proc_ruid(pid) != uid:
            continue
        if read_proc_comm(pid) != "pkexec":
            continue
        chain = walk_ancestors(pid, max_depth=10)
        if chain:
            return chain
    return None


def _find_fallback_polkit_client(uid: int) -> Optional[list[ProcNode]]:
    """Best-effort scan for a known Polkit-using process owned by uid."""
    try:
        pids = sorted(
            (int(name) for name in os.listdir("/proc") if name.isdigit()),
            reverse=True,
        )
    except OSError:
        return None

    for pid in pids:
        if read_proc_ruid(pid) != uid:
            continue
        comm = read_proc_comm(pid)
        if comm in _KNOWN_POLKIT_CLI_TOOLS:
            chain = walk_ancestors(pid, max_depth=10)
            if chain:
                return chain
    return None


def _summarize_ancestors(
    nodes: list[ProcNode],
    desktop: DesktopResolver,
    skip_pids: Optional[set[int]] = None,
) -> tuple[Optional[tuple[str, str]], Optional[ProcNode], list[str]]:
    """Return (desktop_app_match, primary_caller_node, readable_chain_names)."""
    skip = skip_pids or set()
    readable: list[str] = []
    app_match: Optional[tuple[str, str]] = None
    primary: Optional[ProcNode] = None

    for node in nodes:
        if node.pid in skip or node.comm in _IGNORED_ANCESTORS:
            continue
        if primary is None:
            primary = node
        matched = desktop.lookup(node.exe, node.comm)
        if matched and app_match is None:
            app_match = matched
        label = matched[0] if matched else node.base_name
        if not readable or readable[-1] != label:
            readable.append(label)

    # Return in top-down order (Terminal -> Shell -> Script)
    readable.reverse()
    return app_match, primary, readable


def _strip_pkexec_wrapper_from_chain(
    nodes: list[ProcNode],
    target_argv: list[str],
) -> list[ProcNode]:
    """Skip redundant wrapper scripts (e.g. /bin/sh /usr/sbin/gparted) when naming caller."""
    if not nodes:
        return []
    target_base = os.path.basename(target_argv[0]) if target_argv else ""
    filtered: list[ProcNode] = []
    for idx, node in enumerate(nodes):
        if idx == 0 and node.comm == "pkexec":
            continue
        if (
            target_base
            and node.comm in _SHELL_COMMS
            and len(node.argv) >= 2
            and os.path.basename(node.argv[1]) == target_base
        ):
            # Keep shell wrapper node only if there are no better GUI callers above it
            continue
        filtered.append(node)
    return filtered


def _clean_pkexec_command(target_argv: list[str], raw_cmdline: str) -> str:
    if target_argv:
        return truncate_text(" ".join(target_argv))
    return truncate_text(raw_cmdline)


def _short_cmd_label(argv: list[str], fallback: str = "") -> str:
    if not argv:
        return fallback
    first = " ".join(argv[0].split())
    cmd_head = os.path.basename(first) if (first and " " not in first) else first
    if not cmd_head:
        cmd_head = first or fallback
    if len(argv) == 1:
        return truncate_text(cmd_head, 64)
    rest = " ".join(" ".join(a.split()) for a in argv[1:])
    combined = f"{cmd_head} {rest}" if rest else cmd_head
    return truncate_text(combined, 64)


def _resolve_polkit_context(
    pw: pwd.struct_passwd,
    lang: str,
    strings: DialogStrings,
    desktop: DesktopResolver,
    polkit_context_path: str,
) -> dict[str, Any]:
    live = _read_live_polkit_entry(pw.pw_uid, polkit_context_path)
    action_id = ""
    raw_message = ""
    icon_name = ""
    details: dict[str, str] = {}
    nodes: list[ProcNode] = []

    if live:
        action_id = str(live.get("action_id") or "")
        raw_message = str(live.get("message") or "")
        icon_name = str(live.get("icon_name") or "")
        raw_details = live.get("details")
        if isinstance(raw_details, dict):
            details = {str(k): str(v) for k, v in raw_details.items()}
        pid = live.get("caller_pid")
        if isinstance(pid, int) and pid > 0 and os.path.exists(f"/proc/{pid}"):
            nodes = walk_ancestors(pid, max_depth=10)
        else:
            nodes = _nodes_from_snapshot(live)

    if not nodes:
        pk_nodes = _find_pending_pkexec_chain(pw.pw_uid)
        if pk_nodes:
            nodes = pk_nodes
        else:
            fb_nodes = _find_fallback_polkit_client(pw.pw_uid)
            if fb_nodes:
                nodes = fb_nodes

    head = nodes[0] if nodes else None
    is_pkexec = bool(head and (head.comm == "pkexec" or head.base_name == "pkexec"))
    target_user = details.get("user") or "root"
    target_argv: list[str] = []

    if is_pkexec and head is not None:
        parsed_user, parsed_argv = parse_pkexec_argv(head.argv)
        if parsed_user:
            target_user = parsed_user
        target_argv = parsed_argv
    elif details.get("command_line"):
        try:
            target_argv = shlex.split(details["command_line"])
        except ValueError:
            target_argv = details["command_line"].split()
    elif details.get("program"):
        target_argv = [details["program"]]

    target_exec = target_argv[0] if target_argv else (details.get("program") or "")
    policy = resolve_polkit_policy(
        action_id=action_id,
        exec_path=target_exec if is_pkexec else "",
        lang=lang,
    )
    if policy:
        if not action_id:
            action_id = policy.action_id
        if not icon_name:
            icon_name = policy.icon_name

    # Resolve target app desktop entry (for pkexec target like gparted / grub-customizer)
    target_desktop = desktop.lookup(target_exec, os.path.basename(target_exec)) if target_exec else None

    if is_pkexec:
        caller_nodes = _strip_pkexec_wrapper_from_chain(nodes, target_argv)
        caller_app, primary_caller, chain_labels = _summarize_ancestors(caller_nodes, desktop)
        # If wrapper script (e.g. /bin/sh /usr/sbin/gparted) was the actual app launcher
        wrapper_node = nodes[1] if len(nodes) > 1 else None
        if target_desktop:
            app_name, desktop_icon = target_desktop
        elif caller_app:
            app_name, desktop_icon = caller_app
        else:
            app_name = os.path.basename(target_exec) or "pkexec"
            desktop_icon = ""

        if desktop_icon:
            icon_name = desktop_icon
        elif not icon_name and caller_app:
            icon_name = caller_app[1]

        # Determine informative process label
        if primary_caller and primary_caller.comm in _SHELL_COMMS and caller_app:
            process_label = f"{caller_app[0]} · {primary_caller.base_name} (PID {primary_caller.pid})"
        elif primary_caller and primary_caller.comm != "gnome-shell":
            process_label = f"{primary_caller.base_name} (PID {primary_caller.pid})"
        elif wrapper_node and wrapper_node.comm in _SHELL_COMMS and len(wrapper_node.argv) >= 2:
            process_label = f"{app_name} ({os.path.basename(wrapper_node.argv[1])} · PID {wrapper_node.pid})"
        elif head is not None:
            process_label = f"{app_name} (PID {head.pid})"
        else:
            process_label = app_name

        command_display = _clean_pkexec_command(target_argv, head.cmdline if head else "")
        caller_chain = " → ".join(chain_labels)
    elif head is not None:
        head_desktop = desktop.lookup(head.exe, head.comm)
        caller_app, primary_caller, chain_labels = _summarize_ancestors(nodes, desktop)
        if head_desktop:
            app_name, desktop_icon = head_desktop
            process_label = f"{app_name} ({head.base_name} · PID {head.pid})"
        elif caller_app:
            app_name = head.base_name
            desktop_icon = caller_app[1]
            process_label = f"{head.base_name} (PID {head.pid}) · {caller_app[0]}"
        else:
            app_name = head.base_name
            desktop_icon = ""
            process_label = f"{head.base_name} (PID {head.pid})"

        if desktop_icon:
            icon_name = desktop_icon
        command_display = (
            truncate_text(head.cmdline)
            if head.cmdline and head.cmdline != head.base_name
            else (action_id or head.base_name)
        )
        caller_chain = " → ".join(chain_labels[:-1]) if len(chain_labels) > 1 else ""
    else:
        app_name = "Polkit"
        process_label = "Polkit (polkit-1)"
        command_display = action_id or "org.freedesktop.PolicyKit1"
        caller_chain = ""

    # Decide best human-readable Polkit message
    message = raw_message
    if policy:
        if not message:
            message = policy.message or policy.description
        elif (
            policy.message
            and policy.default_message
            and " ".join(message.split()) == policy.default_message
            and policy.message != policy.default_message
        ):
            # Prefer localized message (e.g. zh-Hant-TW in org.gnome.gparted.policy)
            # when polkitd fell back to the exact untranslated English template.
            message = policy.message

    if (not message or action_id == "org.freedesktop.policykit.exec") and target_argv:
        if not (policy and policy.action_id != "org.freedesktop.policykit.exec" and message):
            message = strings.format_run_message(
                _short_cmd_label(target_argv), target_user, is_shell=False
            )

    if not message:
        if strings.is_zh_hant:
            message = f"「{app_name}」需要核對身分以取得管理員權限"
        else:
            message = f"Authentication is required by {app_name} for administrator privileges"

    if not icon_name:
        icon_name = "dialog-password"

    return {
        "app_name": app_name,
        "icon_name": icon_name,
        "message": message,
        "process_label": process_label,
        "caller_chain": caller_chain,
        "command": command_display,
        "raw_command": head.cmdline if head else command_display,
        "action_id": action_id or "polkit-1",
        "target_user": target_user,
    }


def _resolve_sudo_context(
    service: str,
    strings: DialogStrings,
    desktop: DesktopResolver,
    sudo_pid: Optional[int] = None,
) -> dict[str, Any]:
    target_sudo_pid = sudo_pid if sudo_pid is not None else os.getppid()
    sudo_node = read_proc_node(target_sudo_pid)
    raw_argv = sudo_node.argv if sudo_node else []
    target_user, is_shell, target_argv = parse_sudo_argv(raw_argv)

    ancestors = walk_ancestors(sudo_node.ppid if sudo_node else None, max_depth=10)
    caller_app, primary_caller, chain_labels = _summarize_ancestors(ancestors, desktop)

    target_exec = target_argv[0] if target_argv else ""
    target_desktop = desktop.lookup(target_exec, os.path.basename(target_exec)) if target_exec else None

    if primary_caller:
        if caller_app and caller_app[0].lower() != primary_caller.base_name.lower():
            if primary_caller.comm in _SHELL_COMMS:
                process_label = f"{caller_app[0]} · {primary_caller.base_name} (PID {primary_caller.pid})"
            else:
                process_label = f"{primary_caller.base_name} (PID {primary_caller.pid}) · {caller_app[0]}"
        else:
            process_label = f"{primary_caller.base_name} (PID {primary_caller.pid})"
    elif sudo_node:
        process_label = f"{sudo_node.base_name} (PID {sudo_node.pid})"
    else:
        process_label = service

    if target_desktop:
        app_name, icon_name = target_desktop
    elif caller_app:
        app_name, icon_name = caller_app
    elif primary_caller:
        app_name = primary_caller.base_name
        icon_name = "utilities-terminal"
    else:
        app_name = service
        icon_name = "utilities-terminal"

    if not icon_name:
        icon_name = "utilities-terminal"

    cmd_short = _short_cmd_label(target_argv, strings.shell_target)
    message = strings.format_run_message(
        cmd_short,
        target_user,
        is_shell=(is_shell and not target_argv),
    )

    raw_cmd = sudo_node.cmdline if sudo_node else service
    command_display = truncate_text(raw_cmd)
    caller_chain = " → ".join(chain_labels)

    return {
        "app_name": app_name,
        "icon_name": icon_name,
        "message": message,
        "process_label": process_label,
        "caller_chain": caller_chain,
        "command": command_display,
        "raw_command": raw_cmd,
        "action_id": service,
        "target_user": target_user,
    }


def build_dialog_context(
    service: str,
    pw: pwd.struct_passwd,
    lang: str = "",
    polkit_context_path: str = POLKIT_CONTEXT_PATH,
    error_msg: str = "",
    sudo_pid: Optional[int] = None,
) -> dict[str, Any]:
    """Build complete UI context payload for fido2-pin-dialog."""
    effective_lang = detect_system_locale(lang)
    strings = DialogStrings.for_locale(effective_lang)
    desktop = DesktopResolver()
    display_name, avatar_path = resolve_user_profile(pw)

    if service == "polkit-1":
        info = _resolve_polkit_context(
            pw=pw,
            lang=effective_lang,
            strings=strings,
            desktop=desktop,
            polkit_context_path=polkit_context_path,
        )
    else:
        info = _resolve_sudo_context(
            service=service,
            strings=strings,
            desktop=desktop,
            sudo_pid=sudo_pid,
        )

    return {
        "service": service,
        "lang": effective_lang,
        "username": pw.pw_name,
        "real_name": display_name,
        "avatar_path": avatar_path,
        "title": strings.title,
        "message": info["message"],
        "app_name": info["app_name"],
        "icon_name": info["icon_name"],
        "process_label": info["process_label"],
        "caller_chain": info["caller_chain"],
        "command": info["command"],
        "raw_command": info["raw_command"],
        "action_id": info["action_id"],
        "target_user": info["target_user"],
        "error": error_msg,
        "wait_card_label": strings.wait_card_label,
        "wait_card_hint": strings.wait_card_hint,
        "touch_label": strings.touch_label,
        "touch_hint": strings.touch_hint,
        "card_removed": strings.card_removed,
        "initial_state": "pin",
    }
