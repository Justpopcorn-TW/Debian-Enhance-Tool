/*
 * Restart To (GRUB) - Preferences
 *
 * Derived from "Restart To" (restartto@tiagoporsch.github.io)
 * Original author: Tiago Porsch (https://github.com/tiagoporsch/restartto)
 * Distributed via extensions.gnome.org (#7215) under GPL-2.0-or-later terms.
 *
 * Modified by Justpopcorn-TW on 2026-12-16:
 *   - Replaced EFI boot entry listing with GRUB boot entry discovery/caching
 *   - Added GRUB Boot Route group, pkexec refresh from grub.cfg, and submenu
 *     visibility toggle
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

import Adw from 'gi://Adw';
import Gtk from 'gi://Gtk';

import {ExtensionPreferences, gettext as _} from 'resource:///org/gnome/Shell/Extensions/js/extensions/prefs.js';

import {
    findGrubCfgPath,
    getGrubEntries,
    refreshGrubEntriesWithPkexec,
} from './grub.js';

export default class RestartToGrubPreferences extends ExtensionPreferences {
    async fillPreferencesWindow(window) {
        const page = new Adw.PreferencesPage({
            title: _('General'),
            icon_name: 'system-restart-symbolic',
        });
        window.add(page);

        const settings = this.getSettings();
        window._settings = settings;

        const sourceGroup = new Adw.PreferencesGroup({
            title: _('GRUB Boot Route'),
            description: _('Uses grub-reboot so Windows still boots through GRUB and keeps TPM/PIN measurements consistent'),
        });
        page.add(sourceGroup);

        const refreshRow = new Adw.ActionRow({
            title: _('GRUB Menu Entries'),
            subtitle: _('Loading...'),
        });
        const refreshButton = new Gtk.Button({
            label: _('Refresh from grub.cfg'),
            valign: Gtk.Align.CENTER,
        });
        refreshRow.add_suffix(refreshButton);
        sourceGroup.add(refreshRow);

        const submenuToggleRow = new Adw.SwitchRow({
            title: _('Show Submenu Entries'),
            subtitle: _('Include older kernels and recovery entries from GRUB submenus'),
            active: settings.get_boolean('show-submenu-entries'),
        });
        submenuToggleRow.connect('notify::active', () => {
            settings.set_boolean('show-submenu-entries', submenuToggleRow.active);
        });
        sourceGroup.add(submenuToggleRow);

        const entriesGroup = new Adw.PreferencesGroup({
            title: _('Boot Entries'),
            description: _('Show boot entries in the menu'),
        });
        page.add(entriesGroup);

        let rows = [];
        const rebuildRows = async () => {
            for (const row of rows) {
                entriesGroup.remove(row);
            }
            rows = [];

            const {entries, source} = await getGrubEntries(settings).catch(() => ({entries: [], source: 'error'}));
            const grubCfgPath = findGrubCfgPath();
            if (source === grubCfgPath) {
                refreshRow.subtitle = _('Reading directly from %s').replace('%s', grubCfgPath);
            } else if (source === 'cached') {
                refreshRow.subtitle = _('Using cached entries (%s requires root to read)').replace('%s', grubCfgPath);
            } else if (source === 'proxy') {
                refreshRow.subtitle = _('Detected from /etc/grub.d (%s requires root to read)').replace('%s', grubCfgPath);
            } else {
                refreshRow.subtitle = _('Could not load entries from %s').replace('%s', grubCfgPath);
            }

            const blacklist = settings.get_strv('blacklist');
            const showSubmenu = settings.get_boolean('show-submenu-entries');
            const visibleGrubEntries = entries.filter(entry => showSubmenu || !entry.isSubmenu);
            const allEntries = [{label: 'UEFI', target: 'UEFI'}].concat(visibleGrubEntries);

            for (const entry of allEntries) {
                const isHidden = blacklist.includes(entry.target) || blacklist.includes(entry.label);
                const row = new Adw.SwitchRow({
                    title: entry.label,
                    active: !isHidden,
                });
                if (entry.target !== entry.label) {
                    row.subtitle = entry.target;
                }
                row.connect('notify::active', () => {
                    const updated = new Set(settings.get_strv('blacklist'));
                    if (row.active) {
                        updated.delete(entry.target);
                        updated.delete(entry.label);
                    } else {
                        updated.add(entry.target);
                    }
                    settings.set_strv('blacklist', Array.from(updated));
                });
                entriesGroup.add(row);
                rows.push(row);
            }
        };

        refreshButton.connect('clicked', async () => {
            refreshButton.sensitive = false;
            try {
                await refreshGrubEntriesWithPkexec(settings);
                const submenuChangedId = settings.connect('changed::show-submenu-entries', () => {
            rebuildRows();
        });
        window.connect('close-request', () => {
            settings.disconnect(submenuChangedId);
        });

        await rebuildRows();
            } catch (e) {
                refreshRow.subtitle = e.message || String(e);
            } finally {
                refreshButton.sensitive = true;
            }
        });

        const submenuChangedId = settings.connect('changed::show-submenu-entries', () => {
            rebuildRows();
        });
        window.connect('close-request', () => {
            settings.disconnect(submenuChangedId);
        });

        await rebuildRows();
    }
}
