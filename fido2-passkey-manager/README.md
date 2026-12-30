# Passkey Manager (`fido2-passkey-manager`)

A simple, standalone GParted-style GTK4/Libadwaita desktop app to **see, add, delete, and toggle permissions** for FIDO2 passkeys used by:

- [`fido2-pam-gui`](../fido2-pam-gui) — Root permission (`sudo`, `sudo -i`, `polkit-1` via `/etc/Yubico/u2f_keys`)
- [`fido2-pam-keyring`](../fido2-pam-keyring) — Screen unlock, GDM login & GNOME Keyring (`/etc/fido2-keyring/<user>.json`)
- [`fido2-hid-bridge`](../fido2-hid-bridge) — PC/SC smartcard → virtual USB-HID bridge

All three plugins remain 100% independent and do not depend on this app.

## Prerequisites (Debian / Ubuntu)

```bash
sudo apt install -y \
    python3-fido2 \
    python3-pyscard \
    python3-cryptography \
    python3-gi \
    gir1.2-gtk-4.0 \
    gir1.2-adw-1 \
    polkitd
```

## Install

```bash
sudo bash ./install.sh
```

Then launch **Passkey Manager** from the GNOME application menu (or run `fido2-passkey-manager`).

## Uninstall

```bash
sudo bash ./uninstall.sh
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

Licensed under the [Apache License 2.0](./LICENSE).
