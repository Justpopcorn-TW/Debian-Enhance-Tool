# gnome-unblank-lid-fix

Modified copy of [sunwxg/gnome-shell-extension-unblank](https://github.com/sunwxg/gnome-shell-extension-unblank) (`unblank@sun.wxg@gmail.com`, v35) by Xiaoguang Wang (`sun.wxg@gmail.com`).

## License
MIT License — see [LICENSE](./LICENSE).

## Modifications (`extension.js`, 2026-11-26)
- Added lid-state detection (`_isLidClosed()`) reading `/proc/acpi/button/lid/LID0/state` with `UPower` `LidIsClosed` fallback.
- Added `HasExternalMonitor` support on `org.gnome.Mutter.DisplayConfig` so closing the laptop lid turns off the internal panel (`PowerSaveMode = 1`) when no external monitor is connected while keeping clamshell mode working.
- Hardened `ActiveChanged` D-Bus state sync and signal cleanup in `disable()`.
