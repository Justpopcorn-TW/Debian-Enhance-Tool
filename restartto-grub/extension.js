/*
 * Restart To (GRUB) - GNOME Shell Extension
 *
 * Derived from "Restart To" (restartto@tiagoporsch.github.io)
 * Original author: Tiago Porsch (https://github.com/tiagoporsch/restartto)
 * Distributed via extensions.gnome.org (#7215) under GPL-2.0-or-later terms.
 *
 * Modified by Justpopcorn-TW on 2026-12-16:
 *   - Replaced efibootmgr BootNext backend with GRUB grub-reboot / grub-editenv
 *   - Added async race protection (_updateSeq), submenu filtering, and cached
 *     GRUB entry reload signal handling while retaining UEFI firmware reboot
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

import * as GnomeSession from 'resource:///org/gnome/shell/misc/gnomeSession.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import {Extension, gettext as _} from 'resource:///org/gnome/shell/extensions/extension.js';

import {
    findGrubEditenv,
    findGrubEnvPath,
    findGrubReboot,
    getGrubEntries,
    isGrubNextEntrySet,
} from './grub.js';

Gio._promisify(Gio.Subprocess.prototype, 'wait_async');

export default class RestartToGrub extends Extension {
    async restartTo(target) {
        const proc = Gio.Subprocess.new(
            ['/usr/bin/env', 'pkexec', findGrubReboot(), target],
            Gio.SubprocessFlags.NONE
        );
        await proc.wait_async(null);
        if (!proc.get_successful()) {
            throw new Error(`Failed to set GRUB next_entry to "${target}"`);
        }

        try {
            await new GnomeSession.SessionManager().RebootAsync();
        } catch (e) {
            console.warn(e);
            if (await isGrubNextEntrySet()) {
                const unsetProc = Gio.Subprocess.new(
                    ['/usr/bin/env', 'pkexec', findGrubEditenv(), findGrubEnvPath(), 'unset', 'next_entry'],
                    Gio.SubprocessFlags.NONE
                );
                await unsetProc.wait_async(null);
            }
        }
    }

    async updateMenuEntries() {
        if (this.menuItem == null || this.settings == null) {
            return;
        }

        const seq = ++this._updateSeq;
        const blacklist = this.settings.get_strv('blacklist');
        const showSubmenu = this.settings.get_boolean('show-submenu-entries');
        this.menuItem.menu.removeAll();

        if (!blacklist.includes('UEFI')) {
            this.menuItem.menu.addAction('UEFI', async () => {
                this.proxy.SetRebootToFirmwareSetupRemote(true);
                try {
                    await new GnomeSession.SessionManager().RebootAsync();
                } catch (e) {
                    console.warn(e);
                    this.proxy?.SetRebootToFirmwareSetupRemote(false);
                }
            });
        }

        try {
            const {entries} = await getGrubEntries(this.settings);
            if (seq !== this._updateSeq || this.menuItem == null) {
                return;
            }
            for (const entry of entries) {
                if (entry.isSubmenu && !showSubmenu) {
                    continue;
                }
                if (!blacklist.includes(entry.target) && !blacklist.includes(entry.label)) {
                    this.menuItem.menu.addAction(entry.label, () => {
                        this.restartTo(entry.target).catch(e => console.warn(e));
                    });
                }
            }
        } catch (e) {
            console.warn(e);
        }
    }

    addMenuItem() {
        this.menuItem = new PopupMenu.PopupSubMenuMenuItem(_('Restart To...'), false);
        this.updateMenuEntries();
        Main.panel.statusArea.quickSettings._system?.quickSettingsItems[0].menu.addMenuItem(this.menuItem, 2);
    }

    enable() {
        this._updateSeq = 0;
        this.settings = this.getSettings();

        this.proxy = Gio.DBusProxy.makeProxyWrapper(`<node>
          <interface name="org.freedesktop.login1.Manager">
            <method name="SetRebootToFirmwareSetup">
              <arg type="b" direction="in"/>
            </method>
          </interface>
        </node>`)(
            Gio.DBus.system,
            'org.freedesktop.login1',
            '/org/freedesktop/login1',
        );

        if (!Main.panel.statusArea.quickSettings._system) {
            this.sourceId = GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
                if (!Main.panel.statusArea.quickSettings._system) {
                    return GLib.SOURCE_CONTINUE;
                }
                this.sourceId = null;
                this.addMenuItem();
                return GLib.SOURCE_REMOVE;
            });
        } else {
            this.addMenuItem();
        }

        this._signalIds = [
            this.settings.connect('changed::blacklist', () => {
                this.updateMenuEntries();
            }),
            this.settings.connect('changed::show-submenu-entries', () => {
                this.updateMenuEntries();
            }),
            this.settings.connect('changed::cached-entries', () => {
                this.updateMenuEntries();
            }),
        ];
    }

    disable() {
        if (this._signalIds && this.settings) {
            for (const id of this._signalIds) {
                this.settings.disconnect(id);
            }
        }
        this._signalIds = null;
        this._updateSeq = 0;
        this.settings = null;
        this.proxy = null;
        this.menuItem?.destroy();
        this.menuItem = null;
        if (this.sourceId) {
            GLib.Source.remove(this.sourceId);
            this.sourceId = null;
        }
    }
}
