# FIDO2 PAM Login & Simultaneous GNOME Keyring Unlock (`fido2-pam-keyring`)

Authenticate GDM login, GNOME lock screen (`Super+L`), and TTY console login with a PC/SC FIDO2 smartcard/key **and unlock GNOME Keyring automatically** in one single FIDO2 PIN prompt—with instant `< 2 ms` fallback to your normal Linux password when the card is unplugged or when clicking **"Use Linux password" / 「改用 Linux 密碼」**.

## Features

- **Single FIDO2 Prompt Unlocks Everything**: Uses CTAP2 `hmac-secret` + `HKDF-SHA256` + `AES-256-GCM` (bound via AEAD AAD to `uid`, `username`, `rp_id`, and `cred_id`) to unwrap your keyring passphrase into `PAM_AUTHTOK` (`mlock`ed in RAM and wiped via `explicit_bzero`) for `pam_gnome_keyring.so`.
- **Unified Credential with `pam_u2f`**: Optionally unifies `/etc/Yubico/u2f_keys` so one single FIDO2 credential works across GDM, lock screen, TTY, GNOME Keyring, `sudo`, and `polkit-1`.
- **Fast `< 2 ms` Smartcard Detection**: Native C `libpcsclite` check (`SELECT A0000006472F0001`) skips FIDO2 immediately when no reader/card is present.
- **Web-Style GNOME Shell Switch Link**: Includes `fido2-login-prompt@ilikepopcorn.local` (GNOME Shell 46–49, `gdm` + `unlock-dialog` + `user` modes) adding a clickable **"Use Linux password" / 「改用 Linux 密碼」** link right beneath the FIDO2 PIN entry without burning card PIN retries.

---

## 1. Prerequisites (Debian / Ubuntu)

```bash
sudo apt update
sudo apt install -y \
    build-essential \
    libpam0g-dev \
    libpcsclite-dev \
    pcscd \
    python3-fido2 \
    python3-pyscard \
    python3-cryptography \
    python3-pam \
    python3-gi \
    gir1.2-gtk-4.0 \
    gir1.2-adw-1 \
    libpam-gnome-keyring
```

*(Optional if you also use `pam_u2f` for `sudo` / `polkit-1`: `sudo apt install -y libpam-u2f pamu2fcfg`)*

Ensure `pcscd` is enabled:

```bash
sudo systemctl enable --now pcscd.socket
```

---

## 2. Build, Test & Install on a New System

1. **Build and run the test suite**:
   ```bash
   cd fido2-pam-keyring
   make clean all
   python3 -m unittest discover -s tests -v
   ```

2. **Install binaries & GNOME Shell extension** (leaves PAM inactive until enrolled):
   ```bash
   sudo bash ./install.sh
   ```

3. **Plug in your PC/SC reader + FIDO2 card and enroll your user**:
   ```bash
   sudo /usr/local/sbin/fido2-keyring-ctl check-card
   sudo /usr/local/sbin/fido2-keyring-ctl enroll --user "$USER" --gui
   ```
   *(For headless/SSH or terminal enrollment without GTK4, omit `--gui`.)*

4. **Activate PAM for GDM (`gdm-password`) and TTY (`login`)**:
   ```bash
   sudo bash ./install.sh --with-pam
   ```
   *(Original `/etc/pam.d/{gdm-password,login}` files are automatically backed up to `/var/backups/fido2-pam-keyring-<timestamp>/`.)*

5. **Log out once**:
   - Wayland GNOME Shell loads newly installed system extensions on session startup. Logging out once activates the **"Use Linux password" / 「改用 Linux 密碼」** link on both the GDM login screen and your `Super+L` lock screen.

---

## 3. Maintenance & Rollback

- **Check enrollment & card status**:
  ```bash
  sudo /usr/local/sbin/fido2-keyring-ctl status --user "$USER"
  ```
- **Re-wrap after changing your Linux / GNOME Keyring password**:
  ```bash
  sudo /usr/local/sbin/fido2-keyring-ctl rewrap --user "$USER" --gui
  ```
- **Uninstall & restore original PAM configs**:
  ```bash
  sudo bash ./uninstall.sh
  # Or also delete /etc/fido2-keyring/*.json wrapped secrets:
  sudo bash ./uninstall.sh --purge-state
  ```

---

## License

- Original code is licensed under the [Apache License 2.0](./LICENSE).
- `PatchedCtapPcscDevice` in `libexec/fido2_keyring_lib.py` is adapted from `Yubico/python-fido2` under the BSD-2-Clause license — see [THIRD_PARTY_LICENSES.md](./THIRD_PARTY_LICENSES.md).
