#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Please run as root: sudo bash $0 [--with-pam]" >&2
    exit 1
fi

WITH_PAM=0
DO_ENROLL=0
for arg in "$@"; do
    case "${arg}" in
        --with-pam)
            WITH_PAM=1
            ;;
        --enroll)
            DO_ENROLL=1
            ;;
        -h|--help)
            echo "Usage: sudo bash $0 [--enroll] [--with-pam]"
            echo "  --enroll     Launch fido2-keyring-ctl enroll --gui after installing binaries"
            echo "  --with-pam   Also back up and install /etc/pam.d/{gdm-password,login}"
            exit 0
            ;;
        *)
            echo "Unknown option: ${arg}" >&2
            exit 1
            ;;
    esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MULTIARCH="$(dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || true)"
if [[ -n "${MULTIARCH}" && -d "/usr/lib/${MULTIARCH}/security" ]]; then
    PAM_MOD_DIR="/usr/lib/${MULTIARCH}/security"
elif [[ -d "/usr/lib/x86_64-linux-gnu/security" ]]; then
    PAM_MOD_DIR="/usr/lib/x86_64-linux-gnu/security"
elif [[ -d "/usr/lib64/security" ]]; then
    PAM_MOD_DIR="/usr/lib64/security"
else
    PAM_MOD_DIR="/usr/lib/security"
fi
LIBEXEC_DIR="/usr/local/libexec"
SBIN_DIR="/usr/local/sbin"
STATE_DIR="/etc/fido2-keyring"
EXT_UUID="fido2-login-prompt@ilikepopcorn.local"
EXT_SRC_DIR="${SCRIPT_DIR}/gnome-shell-extension/${EXT_UUID}"
EXT_DST_DIR="/usr/share/gnome-shell/extensions/${EXT_UUID}"
if [[ -f "/etc/gdm3/greeter.dconf-defaults" ]]; then
    GDM_DCONF_DEFAULTS="/etc/gdm3/greeter.dconf-defaults"
elif [[ -f "/etc/gdm/greeter.dconf-defaults" ]]; then
    GDM_DCONF_DEFAULTS="/etc/gdm/greeter.dconf-defaults"
else
    GDM_DCONF_DEFAULTS="/etc/gdm3/greeter.dconf-defaults"
fi

make -C "${SCRIPT_DIR}" all

install -d -m 0755 -o root -g root "${PAM_MOD_DIR}"
install -d -m 0755 -o root -g root "${LIBEXEC_DIR}"
install -d -m 0755 -o root -g root "${SBIN_DIR}"
install -d -m 0700 -o root -g root "${STATE_DIR}"

install -m 0644 -o root -g root "${SCRIPT_DIR}/pam_fido2_keyring.so" "${PAM_MOD_DIR}/pam_fido2_keyring.so"
install -m 0755 -o root -g root "${SCRIPT_DIR}/fido2-card-wait" "${LIBEXEC_DIR}/fido2-card-wait"
install -m 0644 -o root -g root "${SCRIPT_DIR}/libexec/fido2_keyring_lib.py" "${LIBEXEC_DIR}/fido2_keyring_lib.py"
install -m 0755 -o root -g root "${SCRIPT_DIR}/libexec/fido2-keyring-helper" "${LIBEXEC_DIR}/fido2-keyring-helper"
install -m 0755 -o root -g root "${SCRIPT_DIR}/bin/fido2-keyring-ctl" "${SBIN_DIR}/fido2-keyring-ctl"

python3 -m py_compile \
    "${LIBEXEC_DIR}/fido2_keyring_lib.py" \
    "${LIBEXEC_DIR}/fido2-keyring-helper" \
    "${SBIN_DIR}/fido2-keyring-ctl"

echo "Installed pam_fido2_keyring.so, fido2-card-wait, fido2-keyring-helper, and fido2-keyring-ctl."

if [[ -d "${EXT_SRC_DIR}" ]]; then
    install -d -m 0755 -o root -g root "${EXT_DST_DIR}"
    install -m 0644 -o root -g root "${EXT_SRC_DIR}/metadata.json" "${EXT_DST_DIR}/metadata.json"
    install -m 0644 -o root -g root "${EXT_SRC_DIR}/extension.js" "${EXT_DST_DIR}/extension.js"
    install -m 0644 -o root -g root "${EXT_SRC_DIR}/stylesheet.css" "${EXT_DST_DIR}/stylesheet.css"

    if [[ -f "${GDM_DCONF_DEFAULTS}" ]]; then
        python3 - "${GDM_DCONF_DEFAULTS}" "${EXT_UUID}" <<'PY'
import ast
import re
import sys

path, uuid = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as f:
    lines = f.read().splitlines()

in_shell = False
found_shell = False
updated = False
out = []
for line in lines:
    stripped = line.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        if in_shell and not updated:
            out.append(f"enabled-extensions=['{uuid}']")
            updated = True
        in_shell = (stripped == "[org/gnome/shell]")
        if in_shell:
            found_shell = True
        out.append(line)
        continue

    if in_shell and re.match(r"^enabled-extensions\s*=", stripped):
        rhs = stripped.split("=", 1)[1].strip()
        try:
            arr = list(ast.literal_eval(rhs))
        except Exception:
            arr = []
        if uuid not in arr:
            arr.append(uuid)
        rendered = "[" + ", ".join(repr(str(x)) for x in arr) + "]"
        out.append(f"enabled-extensions={rendered}")
        updated = True
    else:
        out.append(line)

if not found_shell:
    out.extend(["", "[org/gnome/shell]", f"enabled-extensions=['{uuid}']"])
elif in_shell and not updated:
    out.append(f"enabled-extensions=['{uuid}']")

with open(path, "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
PY
        if [[ -x "/usr/share/gdm/generate-config" ]]; then
            /usr/share/gdm/generate-config
        fi
    fi

    # Also update the GDM greeter user's per-user dconf DB, because dconf profiles
    # place user-db:user ahead of file-db:/var/lib/gdm3/greeter-dconf-defaults.
    GDM_USER=""
    for cand_gdm in Debian-gdm gdm; do
        if id -u "${cand_gdm}" >/dev/null 2>&1; then
            GDM_USER="${cand_gdm}"
            break
        fi
    done
    if [[ -n "${GDM_USER}" ]]; then
        GDM_HOME="$(getent passwd "${GDM_USER}" | cut -d: -f6)"
        GDM_PROFILE="${GDM_USER}"
        if [[ ! -f "/usr/share/dconf/profile/${GDM_PROFILE}" && -f "/usr/share/dconf/profile/gdm" ]]; then
            GDM_PROFILE="gdm"
        fi
        if [[ -n "${GDM_HOME}" && -d "${GDM_HOME}" ]] && command -v dbus-run-session >/dev/null 2>&1; then
            install -d -m 0700 -o "${GDM_USER}" -g "${GDM_USER}" "${GDM_HOME}/.config" "${GDM_HOME}/.config/dconf"
            runuser -u "${GDM_USER}" -- env -i \
                PATH=/usr/bin:/bin \
                HOME="${GDM_HOME}" \
                XDG_CONFIG_HOME="${GDM_HOME}/.config" \
                DCONF_PROFILE="${GDM_PROFILE}" \
                dbus-run-session -- \
                python3 - "${EXT_UUID}" <<'PY' || true
import sys
import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio
uuid = sys.argv[1]
settings = Gio.Settings.new("org.gnome.shell")
enabled = list(settings.get_strv("enabled-extensions"))
if uuid not in enabled:
    enabled.append(uuid)
    settings.set_strv("enabled-extensions", enabled)
disabled = list(settings.get_strv("disabled-extensions"))
if uuid in disabled:
    disabled.remove(uuid)
    settings.set_strv("disabled-extensions", disabled)
if settings.get_boolean("disable-user-extensions"):
    settings.set_boolean("disable-user-extensions", False)
Gio.Settings.sync()
PY
        fi
    fi

    TARGET_USER="${SUDO_USER:-}"
    if [[ -z "${TARGET_USER}" || "${TARGET_USER}" == "root" ]]; then
        for sock in /run/user/*/bus; do
            if [[ -S "${sock}" ]]; then
                uid_dir="$(basename "$(dirname "${sock}")")"
                if [[ "${uid_dir}" -ge 1000 ]]; then
                    TARGET_USER="$(id -nu "${uid_dir}" 2>/dev/null || true)"
                    [[ -n "${TARGET_USER}" ]] && break
                fi
            fi
        done
    fi

    if [[ -n "${TARGET_USER}" && "${TARGET_USER}" != "root" ]]; then
        TARGET_UID="$(id -u "${TARGET_USER}")"
        BUS_SOCK="/run/user/${TARGET_UID}/bus"
        if [[ -S "${BUS_SOCK}" ]]; then
            runuser -u "${TARGET_USER}" -- env \
                DBUS_SESSION_BUS_ADDRESS="unix:path=${BUS_SOCK}" \
                python3 - "${EXT_UUID}" <<'PY'
import sys
import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio
uuid = sys.argv[1]
settings = Gio.Settings.new("org.gnome.shell")
enabled = list(settings.get_strv("enabled-extensions"))
if uuid not in enabled:
    enabled.append(uuid)
    settings.set_strv("enabled-extensions", enabled)
disabled = list(settings.get_strv("disabled-extensions"))
if uuid in disabled:
    disabled.remove(uuid)
    settings.set_strv("disabled-extensions", disabled)
Gio.Settings.sync()
PY
            runuser -u "${TARGET_USER}" -- env \
                DBUS_SESSION_BUS_ADDRESS="unix:path=${BUS_SOCK}" \
                gnome-extensions enable "${EXT_UUID}" 2>/dev/null || true
        fi
    fi
    echo "Installed GNOME Shell extension ${EXT_UUID} (enabled for GDM & user lock screen)."
fi

if [[ "${DO_ENROLL}" -eq 1 ]]; then
    "${SBIN_DIR}/fido2-keyring-ctl" enroll --gui
fi

if [[ "${WITH_PAM}" -eq 1 ]]; then
    BACKUP_DIR="/var/backups/fido2-pam-keyring-$(date +%Y%m%d-%H%M%S)"
    install -d -m 0700 -o root -g root "${BACKUP_DIR}"
    for pam_file in gdm-password login; do
        target_pam="/etc/pam.d/${pam_file}"
        if [[ -e "${target_pam}" ]]; then
            cp -a "${target_pam}" "${BACKUP_DIR}/${pam_file}"
            if grep -q "pam_fido2_keyring\.so" "${target_pam}"; then
                echo "${target_pam} already has pam_fido2_keyring.so configured."
            elif grep -q "^@include[[:space:]]\+common-auth" "${target_pam}"; then
                sed -i '0,/^@include[[:space:]]\+common-auth/{s|^@include[[:space:]]\+common-auth|auth    [success=1 auth_err=die default=ignore] pam_fido2_keyring.so\nauth    substack        common-auth|}' "${target_pam}"
                echo "Patched ${target_pam} in-place (backup saved to ${BACKUP_DIR}/${pam_file})."
            else
                install -m 0644 -o root -g root "${SCRIPT_DIR}/pam.d/${pam_file}" "${target_pam}"
                echo "Installed template ${target_pam} (backup saved to ${BACKUP_DIR}/${pam_file})."
            fi
        fi
    done
fi
