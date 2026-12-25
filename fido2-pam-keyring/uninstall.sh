#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Please run as root: sudo bash $0 [--purge-state]" >&2
    exit 1
fi

PURGE_STATE=0
for arg in "$@"; do
    case "${arg}" in
        --purge-state)
            PURGE_STATE=1
            ;;
        -h|--help)
            echo "Usage: sudo bash $0 [--purge-state]"
            echo "  --purge-state   Also remove /etc/fido2-keyring/*.json wrapped secrets"
            exit 0
            ;;
        *)
            echo "Unknown option: ${arg}" >&2
            exit 1
            ;;
    esac
done

LATEST_BACKUP="$(ls -1dt /var/backups/fido2-pam-keyring-* 2>/dev/null | head -n 1 || true)"
if [[ -n "${LATEST_BACKUP}" && -d "${LATEST_BACKUP}" ]]; then
    for pam_file in gdm-password login; do
        if [[ -f "${LATEST_BACKUP}/${pam_file}" ]]; then
            install -m 0644 -o root -g root "${LATEST_BACKUP}/${pam_file}" "/etc/pam.d/${pam_file}"
            echo "Restored /etc/pam.d/${pam_file} from ${LATEST_BACKUP}/${pam_file}"
        fi
    done
else
    for pam_file in gdm-password login; do
        if [[ -f "/etc/pam.d/${pam_file}" ]] && grep -q "pam_fido2_keyring.so" "/etc/pam.d/${pam_file}"; then
            sed -i \
                -e '/pam_fido2_keyring\.so/d' \
                -e 's/^auth[[:space:]]\+substack[[:space:]]\+common-auth$/@include common-auth/' \
                "/etc/pam.d/${pam_file}"
            echo "Reverted pam_fido2_keyring.so lines in /etc/pam.d/${pam_file}"
        fi
    done
fi

rm -f \
    /usr/lib/*/security/pam_fido2_keyring.so \
    /usr/lib64/security/pam_fido2_keyring.so \
    /usr/lib/security/pam_fido2_keyring.so \
    /usr/local/libexec/fido2-card-wait \
    /usr/local/libexec/fido2-keyring-helper \
    /usr/local/libexec/fido2_keyring_lib.py \
    /usr/local/sbin/fido2-keyring-ctl

rm -rf /usr/local/libexec/__pycache__/fido2_keyring_lib.*.pyc

EXT_UUID="fido2-login-prompt@ilikepopcorn.local"
rm -rf "/usr/share/gnome-shell/extensions/${EXT_UUID}"

for gdm_defaults in /etc/gdm3/greeter.dconf-defaults /etc/gdm/greeter.dconf-defaults; do
    if [[ -f "${gdm_defaults}" ]]; then
        python3 - "${gdm_defaults}" "${EXT_UUID}" <<'PY'
import ast
import re
import sys

path, uuid = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as f:
    lines = f.read().splitlines()

out = []
for line in lines:
    stripped = line.strip()
    if re.match(r"^enabled-extensions\s*=", stripped):
        rhs = stripped.split("=", 1)[1].strip()
        try:
            arr = [x for x in ast.literal_eval(rhs) if x != uuid]
            rendered = "[" + ", ".join(repr(str(x)) for x in arr) + "]"
            out.append(f"enabled-extensions={rendered}")
            continue
        except Exception:
            pass
    out.append(line)

with open(path, "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
PY
    fi
done
if [[ -x "/usr/share/gdm/generate-config" ]]; then
    /usr/share/gdm/generate-config || true
fi

for cand_gdm in Debian-gdm gdm; do
    if id -u "${cand_gdm}" >/dev/null 2>&1; then
        GDM_HOME="$(getent passwd "${cand_gdm}" | cut -d: -f6)"
        GDM_PROFILE="${cand_gdm}"
        if [[ ! -f "/usr/share/dconf/profile/${GDM_PROFILE}" && -f "/usr/share/dconf/profile/gdm" ]]; then
            GDM_PROFILE="gdm"
        fi
        if [[ -n "${GDM_HOME}" && -f "${GDM_HOME}/.config/dconf/user" ]] && command -v dbus-run-session >/dev/null 2>&1; then
            runuser -u "${cand_gdm}" -- env -i \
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
enabled = [x for x in settings.get_strv("enabled-extensions") if x != uuid]
settings.set_strv("enabled-extensions", enabled)
Gio.Settings.sync()
PY
        fi
        break
    fi
done

for sock in /run/user/*/bus; do
    if [[ -S "${sock}" ]]; then
        uid_dir="$(basename "$(dirname "${sock}")")"
        if [[ "${uid_dir}" -ge 1000 ]]; then
            t_user="$(id -nu "${uid_dir}" 2>/dev/null || true)"
            if [[ -n "${t_user}" ]]; then
                runuser -u "${t_user}" -- env \
                    DBUS_SESSION_BUS_ADDRESS="unix:path=${sock}" \
                    python3 - "${EXT_UUID}" <<'PY' || true
import sys
import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio
uuid = sys.argv[1]
settings = Gio.Settings.new("org.gnome.shell")
enabled = [x for x in settings.get_strv("enabled-extensions") if x != uuid]
settings.set_strv("enabled-extensions", enabled)
Gio.Settings.sync()
PY
            fi
        fi
    fi
done

if [[ "${PURGE_STATE}" -eq 1 ]]; then
    rm -rf /etc/fido2-keyring
    echo "Removed /etc/fido2-keyring."
fi

echo "Uninstalled fido2-pam-keyring."
