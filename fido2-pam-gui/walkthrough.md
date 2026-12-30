# Walkthrough: FIDO2 PAM GUI for Polkit & Sudo

Authenticate `sudo`, `sudo -i`, and `polkit-1` (`pkexec` / GUI privilege elevation) with a FIDO2 smartcard (via [`fido2-hid-bridge`](../fido2-hid-bridge)) or physical USB/Bluetooth FIDO2 security key using a native GNOME Shell system-modal dialog (with GTK4/Libadwaita fallback) and instant fallback to your Linux password.

## Architecture & Components

1. **Prerequisites & Credential Enrollment**
   - Debian packages:
     ```bash
     sudo apt install -y libpam-u2f pamu2fcfg pcscd python3-pyscard python3-gi gir1.2-gtk-4.0 gir1.2-adw-1
     ```
   - Enroll your user's FIDO2 credential (`es256,+presence+pin` or touch/UV options) into `/etc/Yubico/u2f_keys` (`0600 root:root`) using `pamu2fcfg`, [`fido2-pam-keyring`](../fido2-pam-keyring) (`fido2-keyring-ctl enroll`), or [`fido2-passkey-manager`](../fido2-passkey-manager).

2. **PAM Gate, Dialog & Polkit Watcher (`libexec/`, `systemd/`, `gnome-shell-extension/`)**
   - [`pam.d/fido2-pin-verify`](./pam.d/fido2-pin-verify) -> `/etc/pam.d/fido2-pin-verify`: invokes Debian's `pam_u2f.so` (`authfile=/etc/Yubico/u2f_keys pinverification=1`) for ClientPIN and cryptographic signature verification.
   - [`libexec/fido2-pam-gate`](./libexec/fido2-pam-gate) -> `/usr/local/libexec/fido2-pam-gate` (`0755 root:root`):
     - Performs fast PC/SC FIDO applet (`SELECT A0000006472F0001`, `SCARD_LEAVE_CARD`) detection and physical sysfs `hidraw` FIDO2 detection (bypassing unnecessary waits in [`ctap_hid_device.py`](../fido2-hid-bridge/fido2_hid_bridge/ctap_hid_device.py) when no authenticator is present).
     - Supports waiting for card insertion when a reader is attached, touch/UV authentication on physical FIDO2 keys, and PIN verification via `libpam.so.0` (`fido2-pin-verify`, up to 2 attempts on wrong PIN) without burning a card PIN retry when **Use Password** is chosen.
     - Resolves caller/action context for `sudo`, `sudo -i`, and `polkit-1` via [`libexec/fido2_process_info.py`](./libexec/fido2_process_info.py).
   - [`libexec/fido2-pin-dialog`](./libexec/fido2-pin-dialog) -> `/usr/local/libexec/fido2-pin-dialog` (`0755 root:root`): launched unprivileged inside the desktop user's GNOME Wayland session. Connects to the native GNOME Shell extension over D-Bus (`org.fido2.PamPrompt`) when active, or falls back to a focused GTK4/Libadwaita modal dialog (30s timeout, Escape-to-cancel, **Authenticate** / **Use Password**).
   - [`gnome-shell-extension/fido2-auth-dialog@ilikepopcorn.local`](./gnome-shell-extension/fido2-auth-dialog@ilikepopcorn.local) -> `/usr/share/gnome-shell/extensions/fido2-auth-dialog@ilikepopcorn.local`: native GNOME Shell (46–49) system-modal authentication dialog with fullscreen lightbox dimmer and localized prompts.
   - [`libexec/fido2-polkit-watch`](./libexec/fido2-polkit-watch) + [`systemd/fido2-polkit-watch.service`](./systemd/fido2-polkit-watch.service): lightweight system D-Bus watcher tracking active Polkit authentication callers under `/run/fido2-pam-gate/`.

3. **PAM Configuration (`pam.d/`)**
   - [`pam.d/polkit-1`](./pam.d/polkit-1), [`pam.d/sudo`](./pam.d/sudo), and [`pam.d/sudo-i`](./pam.d/sudo-i) prepend:
     ```text
     auth    sufficient    pam_exec.so seteuid quiet quiet_log /usr/local/libexec/fido2-pam-gate
     ```
     above `@include common-auth` (Linux password fallback).

---

## Install & Test

1. **Run the unit test suite**:
   ```bash
   python3 -m unittest discover -s tests -v
   ```

2. **Install helpers, systemd service & GNOME Shell extension** (leaves `/etc/pam.d/` untouched):
   ```bash
   sudo bash ./install.sh
   ```

3. **Enable PAM configs** (backs up existing `/etc/pam.d/{polkit-1,sudo,sudo-i,fido2-pin-verify}` to `/var/backups/pam-pre-fido2-<timestamp>/` and libexec files to `/var/backups/fido2-pam-gui-<timestamp>/`):
   ```bash
   sudo bash ./install.sh --with-pam
   ```

4. **Log out once** (if installing the GNOME Shell extension for the first time on Wayland) so GNOME Shell loads `fido2-auth-dialog@ilikepopcorn.local`.

---

## Manual Interactive Verification

- **Polkit (`pkexec` / GUI apps)**: Launch an app requiring elevation (e.g., `pkexec id` or Grub Customizer). Verify the FIDO2 authentication dialog displays the caller/command and prompts for your FIDO2 PIN/touch, and that **Use Password** falls back cleanly to the Linux password prompt without consuming a card PIN retry.
- **Sudo**: Run `sudo -k && sudo id` and verify the same FIDO2 prompt and password fallback behavior.

## License

Licensed under the [Apache License 2.0](./LICENSE).
