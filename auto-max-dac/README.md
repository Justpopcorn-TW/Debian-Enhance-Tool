# Auto Max DAC (`auto-max-dac`)

PipeWire + WirePlumber 0.5 configuration that automatically selects the highest-capability audio sink (prioritizing external USB DACs, then highest sample rate and bit depth) when devices are plugged or unplugged, while enabling bit-perfect dynamic sample-rate switching up to 768 kHz.

## Files & Install Locations

Copy each file into your user configuration/data directories:

| Repo file | Destination |
| --- | --- |
| [`pipewire/pipewire.conf.d/10-allowed-rates.conf`](./pipewire/pipewire.conf.d/10-allowed-rates.conf) | `~/.config/pipewire/pipewire.conf.d/10-allowed-rates.conf` |
| [`wireplumber/wireplumber.conf.d/99-auto-max-dac.conf`](./wireplumber/wireplumber.conf.d/99-auto-max-dac.conf) | `~/.config/wireplumber/wireplumber.conf.d/99-auto-max-dac.conf` |
| [`wireplumber/scripts/auto-max-dac.lua`](./wireplumber/scripts/auto-max-dac.lua) | `~/.local/share/wireplumber/scripts/auto-max-dac.lua` |

> **Note:** WirePlumber 0.5 looks up relative `script/lua` filenames (`name = "auto-max-dac.lua"`) under `$XDG_DATA_HOME/wireplumber/scripts/` (`~/.local/share/wireplumber/scripts/`) and `/usr/share/wireplumber/scripts/`, not `~/.config/wireplumber/scripts/`.

## Install

```bash
mkdir -p \
    ~/.config/pipewire/pipewire.conf.d \
    ~/.config/wireplumber/wireplumber.conf.d \
    ~/.local/share/wireplumber/scripts

cp pipewire/pipewire.conf.d/10-allowed-rates.conf ~/.config/pipewire/pipewire.conf.d/
cp wireplumber/wireplumber.conf.d/99-auto-max-dac.conf ~/.config/wireplumber/wireplumber.conf.d/
cp wireplumber/scripts/auto-max-dac.lua ~/.local/share/wireplumber/scripts/

systemctl --user restart pipewire pipewire-pulse wireplumber
```

## Optional: Force Upsampling to Max Rate

By default, `auto-max-dac.lua` leaves PipeWire's base clock at `48000` Hz so PipeWire dynamically switches sample rates bit-perfectly using `default.clock.allowed-rates`. If you want to force upsampling to the DAC's maximum rate instead, uncomment the `clock.rate` and `clock.force-rate` lines in `auto-max-dac.lua`.

## License

Licensed under the [Apache License 2.0](./LICENSE).
