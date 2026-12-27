#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Please run as root: sudo bash $0 [--with-pam]" >&2
    exit 1
fi

WITH_PAM=0
for arg in "$@"; do
    case "${arg}" in
        --with-pam)
            WITH_PAM=1
            ;;
        -h|--help)
            echo "Usage: sudo bash $0 [--with-pam]"
            echo "  --with-pam   Also back up and install /etc/pam.d/{fido2-pin-verify,polkit-1,sudo,sudo-i}"
            exit 0
            ;;
        *)
            echo "Unknown option: ${arg}" >&2
            exit 1
            ;;
    esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
LIBEXEC_DIR="/usr/local/libexec"
SYSTEMD_DIR="/etc/systemd/system"
EXT_UUID="fido2-auth-dialog@ilikepopcorn.local"
EXT_SRC_DIR="${SCRIPT_DIR}/gnome-shell-extension/${EXT_UUID}"
EXT_DST_DIR="/usr/share/gnome-shell/extensions/${EXT_UUID}"
BACKUP_DIR="/var/backups/fido2-pam-gui-$(date +%Y%m%d-%H%M%S)"

install -d -m 0700 -o root -g root "${BACKUP_DIR}"
for fname in fido2-pam-gate fido2-pin-dialog fido2-polkit-watch fido2_process_info.py; do
    if [[ -e "${LIBEXEC_DIR}/${fname}" ]]; then
        cp -a "${LIBEXEC_DIR}/${fname}" "${BACKUP_DIR}/"
    fi
done

install -d -m 0755 -o root -g root "${LIBEXEC_DIR}"
install -m 0644 -o root -g root "${SCRIPT_DIR}/libexec/fido2_process_info.py" "${LIBEXEC_DIR}/fido2_process_info.py"
install -m 0755 -o root -g root "${SCRIPT_DIR}/libexec/fido2-pam-gate" "${LIBEXEC_DIR}/fido2-pam-gate"
install -m 0755 -o root -g root "${SCRIPT_DIR}/libexec/fido2-pin-dialog" "${LIBEXEC_DIR}/fido2-pin-dialog"
install -m 0755 -o root -g root "${SCRIPT_DIR}/libexec/fido2-polkit-watch" "${LIBEXEC_DIR}/fido2-polkit-watch"

python3 -m py_compile \
    "${LIBEXEC_DIR}/fido2_process_info.py" \
    "${LIBEXEC_DIR}/fido2-pam-gate" \
    "${LIBEXEC_DIR}/fido2-pin-dialog" \
    "${LIBEXEC_DIR}/fido2-polkit-watch"

install -m 0644 -o root -g root "${SCRIPT_DIR}/systemd/fido2-polkit-watch.service" "${SYSTEMD_DIR}/fido2-polkit-watch.service"
systemctl daemon-reload
systemctl enable fido2-polkit-watch.service
systemctl restart fido2-polkit-watch.service
systemctl status --no-pager fido2-polkit-watch.service || true

install -d -m 0755 -o root -g root "${EXT_DST_DIR}"
install -m 0644 -o root -g root "${EXT_SRC_DIR}/metadata.json" "${EXT_DST_DIR}/metadata.json"
install -m 0644 -o root -g root "${EXT_SRC_DIR}/extension.js" "${EXT_DST_DIR}/extension.js"
install -m 0644 -o root -g root "${EXT_SRC_DIR}/stylesheet.css" "${EXT_DST_DIR}/stylesheet.css"

TARGET_USER="${SUDO_USER:-}"
if [[ -z "${TARGET_USER}" || "${TARGET_USER}" == "root" ]]; then
    TARGET_USER="$(logname 2>/dev/null || true)"
fi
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
            python3 - <<'PY'
import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio
uuid = "fido2-auth-dialog@ilikepopcorn.local"
settings = Gio.Settings.new("org.gnome.shell")
enabled = list(settings.get_strv("enabled-extensions"))
if uuid not in enabled:
    enabled.append(uuid)
    settings.set_strv("enabled-extensions", enabled)
Gio.Settings.sync()
PY
        if runuser -u "${TARGET_USER}" -- env \
            DBUS_SESSION_BUS_ADDRESS="unix:path=${BUS_SOCK}" \
            gnome-extensions enable "${EXT_UUID}" 2>/dev/null; then
            echo "GNOME Shell extension ${EXT_UUID} enabled and active."
        else
            echo "GNOME Shell extension ${EXT_UUID} installed and queued in enabled-extensions."
            echo "Log out and log back in once so GNOME Shell on Wayland loads the new extension."
        fi
    fi
fi

if [[ "${WITH_PAM}" -eq 1 ]]; then
    PAM_BACKUP_DIR="/var/backups/pam-pre-fido2-$(date +%Y%m%d-%H%M%S)"
    install -d -m 0700 -o root -g root "${PAM_BACKUP_DIR}"
    for pam_file in polkit-1 sudo sudo-i fido2-pin-verify; do
        if [[ -e "/etc/pam.d/${pam_file}" ]]; then
            cp -a "/etc/pam.d/${pam_file}" "${PAM_BACKUP_DIR}/"
        fi
        install -m 0644 -o root -g root "${SCRIPT_DIR}/pam.d/${pam_file}" "/etc/pam.d/${pam_file}"
    done
    echo "Installed /etc/pam.d/{fido2-pin-verify,polkit-1,sudo,sudo-i} (backups in ${PAM_BACKUP_DIR})."
fi

echo "Installed updated FIDO2 PAM GUI, GNOME Shell extension, and Polkit watcher. Backups in ${BACKUP_DIR}."
