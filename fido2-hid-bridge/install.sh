#!/usr/bin/env bash
set -euo pipefail

# Install fido2-hid-bridge into a root-owned /opt/fido2-hid-bridge virtualenv
# using Debian's system python3-fido2 & python3-pyscard plus uhid.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/fido2-hid-bridge"
VENV_DIR="${INSTALL_DIR}/.venv"
SERVICE_SRC="${SCRIPT_DIR}/fido2-hid-bridge.service"
SERVICE_DST="/etc/systemd/system/fido2-hid-bridge.service"
UHID_SRC=""

usage() {
    cat <<'EOF'
Usage: sudo bash install.sh [--uhid-src <site-packages-dir>]

Options:
  --uhid-src <dir>  Optional local site-packages directory containing uhid/
                    (and optional uhid-*.dist-info) for offline installation.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --uhid-src)
            [[ $# -ge 2 ]] || { echo "Error: --uhid-src requires a path" >&2; exit 1; }
            UHID_SRC="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: please run as root (e.g., sudo bash install.sh)" >&2
    exit 1
fi

command -v python3 >/dev/null 2>&1 || { echo "Error: python3 not found" >&2; exit 1; }
python3 -c "import fido2, smartcard" >/dev/null 2>&1 || {
    echo "Error: system python3-fido2 and python3-pyscard are required (sudo apt install python3-fido2 python3-pyscard)" >&2
    exit 1
}

echo "[1/5] Building ${VENV_DIR}..."
STAGE_DIR="$(mktemp -d /opt/.fido2-hid-bridge.stage.XXXXXX)"
cleanup_stage() {
    rm -rf "${STAGE_DIR}"
}
trap cleanup_stage EXIT

STAGE_VENV="${STAGE_DIR}/.venv"

if [[ -n "${UHID_SRC}" ]]; then
    [[ -d "${UHID_SRC}/uhid" ]] || { echo "Error: ${UHID_SRC}/uhid not found" >&2; exit 1; }
    python3 -m venv --system-site-packages --without-pip "${STAGE_VENV}"
else
    python3 -m venv --system-site-packages "${STAGE_VENV}"
fi

PY_VER="$("${STAGE_VENV}/bin/python3" -c 'import sys; print(f"python{sys.version_info.major}.{sys.version_info.minor}")')"
SITE_PKGS="${STAGE_VENV}/lib/${PY_VER}/site-packages"

echo "[2/5] Installing uhid and fido2_hid_bridge into ${SITE_PKGS}..."
if [[ -n "${UHID_SRC}" ]]; then
    cp -a "${UHID_SRC}/uhid" "${SITE_PKGS}/"
    for info in "${UHID_SRC}"/uhid-*.dist-info; do
        [[ -e "${info}" ]] && cp -a "${info}" "${SITE_PKGS}/"
    done
else
    "${STAGE_VENV}/bin/pip" install --no-deps "uhid==0.0.1"
fi

rm -rf "${SITE_PKGS}/fido2_hid_bridge"
cp -a "${SCRIPT_DIR}/fido2_hid_bridge" "${SITE_PKGS}/fido2_hid_bridge"
find "${SITE_PKGS}" -name '__pycache__' -type d -exec rm -rf {} +

cat > "${STAGE_VENV}/bin/fido2-hid-bridge" <<EOF
#!${VENV_DIR}/bin/python3
# -*- coding: utf-8 -*-
import re
import sys
from fido2_hid_bridge.bridge import main

if __name__ == '__main__':
    sys.argv[0] = re.sub(r'(-script\.pyw|\.exe)?$', '', sys.argv[0])
    sys.exit(main())
EOF
chmod 0755 "${STAGE_VENV}/bin/fido2-hid-bridge"

# Rewrite staged venv path references to final INSTALL_DIR before moving into place
sed -i "s|${STAGE_DIR}|${INSTALL_DIR}|g" "${STAGE_VENV}/pyvenv.cfg"
chown -R root:root "${STAGE_DIR}"
chmod 0755 "${STAGE_DIR}"

echo "[3/5] Installing into ${INSTALL_DIR} and running import smoke test..."
OLD_DIR=""
if [[ -d "${INSTALL_DIR}" ]]; then
    OLD_DIR="$(mktemp -d /opt/.fido2-hid-bridge.old.XXXXXX)"
    rmdir "${OLD_DIR}"
    mv "${INSTALL_DIR}" "${OLD_DIR}"
fi

mv "${STAGE_DIR}" "${INSTALL_DIR}"
trap - EXIT

if ! "${VENV_DIR}/bin/python3" -c "import fido2, smartcard, uhid, fido2_hid_bridge.bridge; print('Import smoke test OK')" ; then
    echo "Error: import smoke test failed, rolling back ${INSTALL_DIR}..." >&2
    rm -rf "${INSTALL_DIR}"
    if [[ -n "${OLD_DIR}" && -d "${OLD_DIR}" ]]; then
        mv "${OLD_DIR}" "${INSTALL_DIR}"
    fi
    exit 1
fi
[[ -n "${OLD_DIR}" ]] && rm -rf "${OLD_DIR}"

echo "[4/5] Installing systemd unit ${SERVICE_DST}..."
install -m 0644 -o root -g root "${SERVICE_SRC}" "${SERVICE_DST}"

echo "[5/5] Reloading and restarting fido2-hid-bridge.service..."
systemctl daemon-reload
systemctl enable fido2-hid-bridge.service
systemctl restart fido2-hid-bridge.service
sleep 1

if systemctl is-active --quiet fido2-hid-bridge.service; then
    echo "SUCCESS: fido2-hid-bridge.service is active (running) from ${INSTALL_DIR}."
    systemctl status fido2-hid-bridge.service --no-pager -l
else
    echo "ERROR: fido2-hid-bridge.service failed to start!" >&2
    systemctl status fido2-hid-bridge.service --no-pager -l || true
    exit 1
fi
