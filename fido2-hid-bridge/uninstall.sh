#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: please run as root (e.g., sudo bash uninstall.sh)" >&2
    exit 1
fi

echo "Stopping and disabling fido2-hid-bridge.service..."
systemctl disable --now fido2-hid-bridge.service 2>/dev/null || true

echo "Removing /etc/systemd/system/fido2-hid-bridge.service and /opt/fido2-hid-bridge..."
rm -f /etc/systemd/system/fido2-hid-bridge.service
rm -rf /opt/fido2-hid-bridge

systemctl daemon-reload
echo "Done."
