#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Please run as root: sudo bash $0" >&2
    exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

install -d -m 0755 -o root -g root \
    /usr/local/bin \
    /usr/local/libexec \
    /usr/share/applications \
    /usr/share/polkit-1/actions \
    /usr/share/icons/hicolor/scalable/apps

install -m 0755 -o root -g root \
    "${SCRIPT_DIR}/bin/fido2-passkey-manager" \
    /usr/local/bin/fido2-passkey-manager

install -m 0755 -o root -g root \
    "${SCRIPT_DIR}/libexec/fido2-passkey-manager-ctl" \
    /usr/local/libexec/fido2-passkey-manager-ctl

python3 -m py_compile /usr/local/libexec/fido2-passkey-manager-ctl

install -m 0644 -o root -g root \
    "${SCRIPT_DIR}/data/fido2-passkey-manager.desktop" \
    /usr/share/applications/fido2-passkey-manager.desktop

install -m 0644 -o root -g root \
    "${SCRIPT_DIR}/data/org.debian-enhance.fido2-passkey-manager.policy" \
    /usr/share/polkit-1/actions/org.debian-enhance.fido2-passkey-manager.policy

install -m 0644 -o root -g root \
    "${SCRIPT_DIR}/data/fido2-passkey-manager.svg" \
    /usr/share/icons/hicolor/scalable/apps/fido2-passkey-manager.svg

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi

echo "Installed Passkey Manager (fido2-passkey-manager)."
echo "Launch from GNOME Applications ('Passkey Manager') or run: fido2-passkey-manager"
