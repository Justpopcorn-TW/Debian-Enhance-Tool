/*
 * Modified by Justpopcorn-TW on 2026-12-02.
 * Based on ba0f3/gnome-bluetooth-smartlock (licensed under GPLv3; see LICENSE).
 * Changes:
 * - Connect the panel indicator to SmartLock state changes with persistent menu sections.
 * - Add paused-state icon styling (orange) and dynamic "Smart Lock Paused" / "Resume Smart Lock" menu items.
 */

import { gettext as _ } from 'resource:///org/gnome/shell/extensions/extension.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import GObject from 'gi://GObject';
import St from 'gi://St';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import bluetooth from "./bluetooth/dbus.js";
import { extErr } from './log.js';

class SmartlockIndicatorClass extends PanelMenu.Button {
    constructor() {
        super(0.0, _('Bluetooth Smartlock'));
    }

    init(extension, settings, smartLock) {
        this._extension = extension;
        this._settings = settings;
        this._smartLock = smartLock;

        let icon = new St.Icon({
            gicon: Gio.icon_new_for_string('system-lock-screen-symbolic'),
            style_class: 'system-status-icon',
        });
        this._icon = icon;
        this.add_child(icon);

        this._buildMenu();

        this._lastSeenSignal = this._settings.connectLastSeenChangeSignal(() => this._updateMenuState());
        this._activeSignal = this._settings.connectActiveSignal(() => this._updateMenuState());
        this._deviceChangeSignal = this._settings.connectDeviceChangeSignal(() => {
            this._updateMenuState();
            this._updateDevices();
        });

        if (this._smartLock && this._smartLock.onStateChanged) {
            this._stateChangedCb = () => {
                if (!this._destroyed)
                    this._updateMenuState();
            };
            this._smartLock.onStateChanged(this._stateChangedCb);
        }

        this.menu.connect('open-state-changed', (_menu, isOpen) => {
            if (isOpen) {
                this._updateMenuState();
                this._updateDevices();
            }
        });

        this._updateMenuState();
        this._updateDevices();
    }

    _buildMenu() {
        // Section for paired Bluetooth devices
        this._devicesSection = new PopupMenu.PopupMenuSection();
        this.menu.addMenuItem(this._devicesSection);

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        // Paused state items (hidden by default, shown dynamically when paused)
        this._pausedItem = new PopupMenu.PopupMenuItem(_('Smart Lock Paused (Device away)'), { reactive: false });
        this.menu.addMenuItem(this._pausedItem);

        this._resumeItem = new PopupMenu.PopupMenuItem(_('Resume Smart Lock'));
        this._resumeItem.connect('activate', () => {
            if (this._smartLock) {
                this._smartLock.resumePause('User clicked Resume');
            }
            this._updateMenuState();
        });
        this.menu.addMenuItem(this._resumeItem);

        this._pausedSeparator = new PopupMenu.PopupSeparatorMenuItem();
        this.menu.addMenuItem(this._pausedSeparator);

        // Enable Smart Lock switch
        this._activeMenu = new PopupMenu.PopupSwitchMenuItem(_('Enable Smart Lock'), this._settings.getActive());
        this._activeMenu.connect('activate', (item) => {
            this._settings.setActive(item.state);
        });
        this.menu.addMenuItem(this._activeMenu);

        // Settings entry
        let settingsIcon = new Gio.ThemedIcon({ name: 'preferences-other-symbolic' });
        let settingsMenu = new PopupMenu.PopupImageMenuItem(_('Settings'), settingsIcon);
        settingsMenu.connect('activate', () => {
            Gio.DBus.session.call(
                'org.gnome.Shell.Extensions',
                '/org/gnome/Shell/Extensions',
                'org.gnome.Shell.Extensions',
                'OpenExtensionPrefs',
                new GLib.Variant('(ssa{sv})', [this._extension.uuid, '', {}]),
                null, Gio.DBusCallFlags.NONE, -1, null)
            .catch(() => {});
        });
        this.menu.addMenuItem(settingsMenu);
    }

    _updateMenuState() {
        if (this._destroyed) return;
        this._setIconColor(this._icon);

        const isPaused = this._smartLock ? this._smartLock.isPaused() : false;

        if (this._pausedItem)
            this._pausedItem.visible = isPaused;
        if (this._resumeItem)
            this._resumeItem.visible = isPaused;
        if (this._pausedSeparator)
            this._pausedSeparator.visible = isPaused;

        if (this._activeMenu)
            this._activeMenu.setToggleState(this._settings.getActive());
    }

    _setIconColor(icon) {
        if (!icon) return;

        if (!this._settings.getActive()) {
            icon.set_style(null);
            return;
        }

        if (!this._settings.getDevice()) {
            icon.set_style(null);
            return;
        }

        if (this._smartLock && this._smartLock.isPaused()) {
            icon.style = 'color: #FFA500;'; // Orange if paused
        } else if (this._settings.getLastSeen()) {
            icon.style = 'color: #00FF00;'; // Green if connected/seen recently
        } else {
            icon.style = 'color: #FF0000;'; // Red if away
        }
    }

    async _updateDevices() {
        if (this._updatingDevices || this._destroyed) return;
        this._updatingDevices = true;

        try {
            const devices = await bluetooth.getDevices();
            if (this._destroyed || !this._devicesSection) return;

            this._devicesSection.removeAll();
            devices.sort((a, b) => a.name.localeCompare(b.name));

            const currentMac = this._settings.getDevice();
            for (const device of devices) {
                if (device.paired && device.name !== '') {
                    const address = device.address;
                    let menuItem = new PopupMenu.PopupSwitchMenuItem(device.name, currentMac === address);
                    menuItem.connect('activate', () => {
                        this._settings.setDevice(address);
                    });
                    this._devicesSection.addMenuItem(menuItem);
                }
            }
        } catch (e) {
            if (!this._destroyed)
                extErr('Failed to update devices in menu', e);
        } finally {
            this._updatingDevices = false;
        }
    }

    destroy() {
        this._destroyed = true;
        if (this._lastSeenSignal)
            this._settings.disconnect(this._lastSeenSignal);
        if (this._activeSignal)
            this._settings.disconnect(this._activeSignal);
        if (this._deviceChangeSignal)
            this._settings.disconnect(this._deviceChangeSignal);
        this._stateChangedCb = null;
        this._devicesSection = null;
        this._pausedItem = null;
        this._resumeItem = null;
        this._pausedSeparator = null;
        this._activeMenu = null;
        this._icon = null;
        this._smartLock = null;
        super.destroy();
    }
}

export default GObject.registerClass(
    {
        GTypeName: 'SmartlockIndicator',
        Extends: PanelMenu.Button,
    },
    SmartlockIndicatorClass
);
