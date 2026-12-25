# Walkthrough: FIDO2 Bridge Card-PIN Auth for Polkit & Sudo (Unified GUI PIN Prompt)

## Changes Made

1. **Packages & Credential Enrollment**
   - Installed `libpam-u2f` (`1.4.0-1`) and `pamu2fcfg` (`1.4.0-1`).
   - Enrolled `ilikepopcorn`'s card credential (`es256,+presence+pin`) into [/etc/Yubico/u2f_keys](file:///etc/Yubico/u2f_keys) (`0600 root:root`).

2. **Unified GTK4 Card-PIN GUI & Verifier (`fido2-pam-gate` + `fido2-pin-dialog`)**
   - Created [/etc/pam.d/fido2-pin-verify](file:///etc/pam.d/fido2-pin-verify) (`auth required pam_u2f.so authfile=/etc/Yubico/u2f_keys pinverification=1`) so all FIDO2 ClientPIN and cryptographic signature verification runs via Debian's `pam_u2f.so`.
   - Created [/usr/local/libexec/fido2-pin-dialog](file:///usr/local/libexec/fido2-pin-dialog) (`0755 root:root`): a focused GTK4 dialog launched unprivileged as `$PAM_USER` on GNOME Wayland showing the caller/action, command, masked FIDO2 card PIN entry, **Authenticate**, and **Use Password** (30s timeout, Escape-to-cancel).
   - Updated [/usr/local/libexec/fido2-pam-gate](file:///usr/local/libexec/fido2-pam-gate) (`0755 root:root`):
     - Performs fast PC/SC FIDO applet (`SELECT A0000006472F0001`) detection (`SCARD_LEAVE_CARD`) to bypass the 10-second bridge wait in [ctap_hid_device.py](file:///home/ilikepopcorn/文件/fidothing/fido2_hid_device/ctap_hid_device.py#L53) when no card is inserted.
     - Detects both `sudo` / `sudo -i` callers (grandparent process + command) and `polkit-1` callers (any pending `pkexec` command owned by `$PAM_USER`, such as `/usr/bin/grub-customizer no-fork`, or generic Polkit desktop app fallback).
     - Prompts directly in `/usr/local/libexec/fido2-pin-dialog` and validates via `libpam.so.0` (`fido2-pin-verify`, up to 2 attempts on wrong PIN) without burning a card PIN attempt if **Use Password** is clicked.

3. **Configured PAM Services & Backups**
   - Backups of original PAM configs remain in `/var/backups/pam-pre-fido2/`.
   - Updated [/etc/pam.d/polkit-1](file:///etc/pam.d/polkit-1), [/etc/pam.d/sudo](file:///etc/pam.d/sudo), and [/etc/pam.d/sudo-i](file:///etc/pam.d/sudo-i) to use:
     `auth    sufficient    pam_exec.so seteuid quiet quiet_log /usr/local/libexec/fido2-pam-gate`
     above `@include common-auth` (Linux password fallback).

---

## Verification & Results

### Automated Checks Performed
- **Bridge & enrollment:** `CtapHidDevice.list_devices()` enumerated `1` bridged device (`['U2F_V2', 'FIDO_2_0', 'FIDO_2_1']`, `clientPin: True`), and live `sudo su` succeeded using `clientPin` + `getAssertion` (`SW=9000`).
- **Updated gate helper (`polkit-1` + `sudo`):** `python3 -m py_compile` passed; `read_caller_info('polkit-1', 1000)` and `read_caller_info('sudo', 1000)` returned expected caller/command strings; `enrolled: True` and `smartcard: True`.
- **GTK4 dialog & PAM ctypes checks:** Verified `/usr/local/libexec/fido2-pin-dialog` opens cleanly on GNOME Wayland with zero warnings (`dialog_smoke_rc=124` on `timeout 0.6`) and `libpam.so.0` `pam_start` / `pam_authenticate` / `pam_end` heap allocation succeeds cleanly.

### Manual Interactive Verification (User Action)
- Open **Grub Customizer** from the GNOME app grid (or run `pkexec id`): you should now see the **Privilege Request (FIDO2 Key)** dialog showing `/usr/bin/pkexec /usr/bin/grub-customizer no-fork` and prompting for your **FIDO2 card PIN** (with **Use Password** falling back to GNOME's Linux password dialog without consuming a card PIN retry).
- Run `sudo -k && sudo id`: same GTK4 FIDO2 card PIN dialog with Linux password fallback.
