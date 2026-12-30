# FIDO2 HID Bridge

> **Modified Fork Notice (MIT + BSD-2-Clause)**
>
> This is a modified copy of [`BryanJacobs/fido2-hid-bridge`](https://github.com/BryanJacobs/fido2-hid-bridge) (MIT License — see [LICENSE](./LICENSE)), with PC/SC APDU chaining and CBOR handling in `PatchedCtapPcscDevice` adapted from [`Yubico/python-fido2`](https://github.com/Yubico/python-fido2) (BSD-2-Clause — see [THIRD_PARTY_LICENSES.md](./THIRD_PARTY_LICENSES.md)).
>
> **Summary of changes from upstream:**
> - **Hardened PC/SC & CTAPHID relay** (`fido2_hid_bridge/ctap_hid_device.py`, `fido2_hid_bridge/bridge.py`): Added `PatchedCtapPcscDevice` (spec-correct `CAPABILITY.NMSG`, `P1=0x00` fallback, `6Cxx`/`61xx` APDU handling, bounded keepalive), `BoundedAsyncioUHID`, `validate_u2f_apdu`, PC/SC reader hotplug & graceful shutdown, and silenced raw UHID hex packet logging.
> - **Debian systemd deployment** (`install.sh`, `uninstall.sh`, `fido2-hid-bridge.service`): Installs a root-owned `/opt/fido2-hid-bridge` virtualenv using Debian's system `python3-fido2` and `python3-pyscard` plus hash-verified `uhid==0.0.1`, running under a hardened systemd unit.
> - **Unit tests** (`tests/test_ctap_hid_device.py`): Added tests covering CTAPHID framing, U2F APDU validation, and `PatchedCtapPcscDevice`.

This repository contains sources for a Linux virtual USB-HID
FIDO2 device.

This device will receive FIDO2 CTAP2.1 commands, and forward them
to an attached PC/SC authenticator.

This allows using authenticators over PC/SC from applications
that only support USB-HID, such as Firefox; with this program running
you can use NFC authenticators or Smartcards.

## Systemd Service Installation (Debian / Ubuntu)

Install prerequisites:

```shell
sudo apt install -y python3-venv python3-fido2 python3-pyscard pcscd
sudo systemctl enable --now pcscd.socket
```

Install and start `fido2-hid-bridge.service`:

```shell
sudo bash ./install.sh
```

*(For offline installation, pass `--uhid-src <site-packages-dir>` containing `uhid/`.)*

To uninstall:

```shell
sudo bash ./uninstall.sh
```

## Tests

```shell
python3 -m unittest discover -s tests -v
```

## Upstream Poetry Setup

You'll need to install dependencies:

```shell
poetry install
```

And then build the redistributable:

```shell
poetry run package
```

This will produce a `dist/fido2-hid-bridge` that you can run. You might need to be root
or otherwise get access to raw HID devices (permissions on `/dev/uhid`):

```shell
sudo -E ./dist/fido2-hid-bridge
```

## Implementation Details

This uses the Linux kernel UHID device facility, and the `python-fido2` library.
It relays USB-HID packets to PC/SC.

## License

- MIT License — see [LICENSE](./LICENSE).
- Third-party BSD-2-Clause attribution (`python-fido2`) — see [THIRD_PARTY_LICENSES.md](./THIRD_PARTY_LICENSES.md).
