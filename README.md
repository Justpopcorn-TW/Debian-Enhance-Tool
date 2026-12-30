# Debian-Enhance-Tool (DET)

## Why does this repo exist?
This repo contains all my little customization scripts that make my Linux system more comfortable.
Sharing these scripts lets everyone who uses Linux deeply customize their experience with a template.

## License
Each folder in this monorepo is an independent tool. Original code in this repository is licensed under the [Apache License 2.0](./LICENSE), **except** folders that contain their own `LICENSE` or `THIRD_PARTY_LICENSES.md` file, which remain governed by their respective licenses.

| Folder | Origin / Upstream | License |
| --- | --- | --- |
| [`gnome-bluetooth-smartlock/`](./gnome-bluetooth-smartlock) | Modified fork of [ba0f3/gnome-bluetooth-smartlock](https://github.com/ba0f3/gnome-bluetooth-smartlock) | [GPL-3.0](./gnome-bluetooth-smartlock/LICENSE) |
| [`restartto-grub/`](./restartto-grub) | Modified fork of [tiagoporsch/restartto](https://github.com/tiagoporsch/restartto) (EGO #7215) | [GPL-2.0-or-later](./restartto-grub/LICENSE) |
| [`gnome-unblank-lid-fix/`](./gnome-unblank-lid-fix) | Modified copy of [sunwxg/gnome-shell-extension-unblank](https://github.com/sunwxg/gnome-shell-extension-unblank) | [MIT](./gnome-unblank-lid-fix/LICENSE) |
| [`fido2-hid-bridge/`](./fido2-hid-bridge) | Modified copy of [BryanJacobs/fido2-hid-bridge](https://github.com/BryanJacobs/fido2-hid-bridge) + `python-fido2` snippet | [MIT](./fido2-hid-bridge/LICENSE) + [BSD-2-Clause](./fido2-hid-bridge/THIRD_PARTY_LICENSES.md) |
| [`fido2-pam-keyring/`](./fido2-pam-keyring) | Original + `python-fido2` snippet (`PatchedCtapPcscDevice`) | [Apache-2.0](./fido2-pam-keyring/LICENSE) + [BSD-2-Clause](./fido2-pam-keyring/THIRD_PARTY_LICENSES.md) |
| [`fido2-pam-gui/`](./fido2-pam-gui) | Original | [Apache-2.0](./fido2-pam-gui/LICENSE) |
| [`fido2-passkey-manager/`](./fido2-passkey-manager) | Original | [Apache-2.0](./fido2-passkey-manager/LICENSE) |
| [`acer-lid-watcher/`](./acer-lid-watcher) | Original | [Apache-2.0](./acer-lid-watcher/LICENSE) |
| [`auto-max-dac/`](./auto-max-dac) | Original | [Apache-2.0](./auto-max-dac/LICENSE) |
| [`doh-captive-portal/`](./doh-captive-portal) | Original | [Apache-2.0](./doh-captive-portal/LICENSE) |
| [`instant-empty-trash/`](./instant-empty-trash) | Original | [Apache-2.0](./instant-empty-trash/LICENSE) |

## Have a bug?
Fix yourself, AI can help you. It's appreciate to create a issue/PR too.

## Compatibility
Although I battle-tested these scripts, you might need to modify them to meet your needs.
I cannot guarantee the scripts will work on every system.

> [!CAUTION]
> I cannot guarantee that the code is secure enough in every environment, so it's better to double check **both** software and hardware environments (and IRL environment).
