#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Please run as root: sudo bash $0" >&2
    exit 1
fi

rm -f \
    /usr/local/bin/fido2-passkey-manager \
    /usr/local/libexec/fido2-passkey-manager-ctl \
    /usr/share/applications/fido2-passkey-manager.desktop \
    /usr/share/polkit-1/actions/org.debian-enhance.fido2-passkey-manager.policy \
    /usr/share/icons/hicolor/scalable/apps/fido2-passkey-manager.svg

rm -rf /usr/local/libexec/__pycache__/fido2-passkey-manager-ctl*

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi

echo "Uninstalled Passkey Manager (your existing passkeys and FIDO2 plugins are untouched)."
