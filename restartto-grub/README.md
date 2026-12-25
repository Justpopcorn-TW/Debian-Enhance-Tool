# Restart To (GRUB)

A GNOME Shell extension that adds a **Restart To...** submenu to Quick Settings for one-shot rebooting into GRUB boot entries via `grub-reboot` (preserving the GRUB boot route so TPM/PIN measurements remain consistent) or directly into UEFI firmware setup.

## Fork Attribution

This extension is a modified derivative of **[Restart To](https://github.com/tiagoporsch/restartto)** (`restartto@tiagoporsch.github.io`, [GNOME Extensions #7215](https://extensions.gnome.org/extension/7215/restart-to/)) by **Tiago Porsch**.

### Key Modifications (Justpopcorn-TW, 2026-12-16)

- **`extension.js`**: Replaced `efibootmgr --bootnext` / `--delete-bootnext` calls with `grub-reboot` and `grub-editenv unset next_entry`, added async update sequence tracking (`_updateSeq`), submenu filtering, and cached-entry reload hooks while keeping the `UEFI` reboot action.
- **`grub.js`**: Adapted executable path lookup from upstream `efi.js` and added GRUB `grub.cfg` parsing, `/etc/grub.d/*_proxy` fallback discovery, GSettings caching, `grubenv` `next_entry` inspection, and `pkexec` refresh support.
- **`prefs.js`**: Extended the preferences UI with a **GRUB Boot Route** group (`Refresh from grub.cfg` button and **Show Submenu Entries** switch).
- **`schemas/org.gnome.shell.extensions.restartto-grub.gschema.xml`**: Renamed schema to `org.gnome.shell.extensions.restartto-grub` and added `show-submenu-entries` and `cached-entries` keys.
- **`99-restartto.rules`**: Extended the Polkit rule example to allow `/usr/sbin/grub-reboot` and `/usr/bin/grub-editenv` alongside `/usr/bin/efibootmgr` for users in the `sudo` group.

## License

Licensed under the **GNU General Public License v2.0 or later (`GPL-2.0-or-later`)** — see [LICENSE](LICENSE).

> **Upstream license note:** Upstream `tiagoporsch/restartto` does not include a standalone `LICENSE` file in its GitHub repository, but is published on `extensions.gnome.org` (#7215), where extensions are distributed under GNOME Shell's `GPL-2.0-or-later` compatible licensing terms.
