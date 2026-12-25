/*
 * Modified by Justpopcorn-TW on 2026-12-06.
 * Based on ba0f3/gnome-bluetooth-smartlock (licensed under GPLv3; see LICENSE).
 * Changes:
 * - Add pause/resume state management with GNOME idle-monitor tracking (pause on manual
 *   unlock or laptop activity, automatic re-arm after configurable inactivity).
 * - Distinguish manual, automatic, and lid-close locks via screenShield, UPower, and ACPI
 *   lid state to block auto-unlock on manual lock and re-check Bluetooth on lid open.
 * - Honor the active toggle across lock/unlock/RSSI/reconnect timers and clean up all
 *   signals and timeouts on disable().
 */

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import bluetooth from "./bluetooth/dbus.js";
import { extLog, extErr, extDebug } from './log.js';

const SmartLock = class SmartLock {
    constructor(settings) {
        this._settings = settings;
        this._disconnectTimeoutId = null;
        this._reconnectIntervalId = null;
        this._proximityTimeoutId = null;
        this._lidOpenCheckTimeoutId = null;
        this._proximitySignalId = null;
        this._activeSignalId = null;
        this._lockedSignalId = null;
        this._activityRearmSignalId = null;
        this._pauseOnActivitySignalId = null;
        this._upowerSubId = 0;
        this._upowerLidClosed = false;
        this._lastLidClosedUs = 0;

        this._idleMonitor = global.backend ? global.backend.get_core_idle_monitor() : null;
        this._idleWatchId = 0;
        this._userActiveWatchId = 0;

        this._isPaused = false;
        this._isAutoLocking = false;
        this._isAutoUnlocking = false;
        this._isManualLock = false;
        this._onStateChangedCallbacks = [];
    }

    onStateChanged(cb) {
        this._onStateChangedCallbacks.push(cb);
        return () => {
            this._onStateChangedCallbacks = this._onStateChangedCallbacks.filter(fn => fn !== cb);
        };
    }

    _notifyStateChanged() {
        for (const cb of this._onStateChangedCallbacks) {
            try {
                cb();
            } catch (e) {
                extErr('Error in state changed callback', e);
            }
        }
    }

    isPaused() {
        return this._isPaused;
    }

    setPause(paused, reason = '') {
        if (this._isPaused !== paused) {
            this._isPaused = paused;
            extLog(`Smart Lock pause state: ${paused}${reason ? ` (${reason})` : ''}`);
            if (paused) {
                this._clearDisconnectTimeout();
                this._clearProximityTimeout();
                this._setupInactivityWatch();
            } else {
                this._clearInactivityWatch();
            }
            this._notifyStateChanged();
        } else if (paused) {
            this._setupInactivityWatch();
        }
    }

    resumePause(reason = '') {
        this.setPause(false, reason);
    }

    resumeFromManualUnlock(reason = '') {
        this.resumePause(reason);
    }

    _isCurrentlyInteracting() {
        if (!this._idleMonitor) return false;
        try {
            let idleMs = this._idleMonitor.get_idletime();
            return idleMs < 2000;
        } catch (e) {
            extDebug(`Error reading idletime: ${e.message}`);
            return false;
        }
    }

    _setupInactivityWatch() {
        this._clearInactivityWatch();

        if (!this._idleMonitor) return;

        let timeoutSec = this._settings.getActivityRearmSeconds() || 10;
        let timeoutMs = timeoutSec * 1000;

        try {
            this._idleWatchId = this._idleMonitor.add_idle_watch(
                timeoutMs,
                () => this._onInactivityTimeout()
            );
        } catch (e) {
            extErr('Failed to add idle watch', e);
        }
    }

    _setupUserActiveWatch() {
        if (!this._idleMonitor || this._userActiveWatchId !== 0) return;

        try {
            this._userActiveWatchId = this._idleMonitor.add_user_active_watch(() => {
                this._userActiveWatchId = 0;
                this._onUserBecameActive();
            });
        } catch (e) {
            extErr('Failed to add user active watch', e);
        }
    }

    _clearInactivityWatch() {
        if (this._idleMonitor) {
            if (this._idleWatchId !== 0) {
                try {
                    this._idleMonitor.remove_watch(this._idleWatchId);
                } catch (e) {
                    extDebug(`remove_watch idleWatchId failed: ${e.message}`);
                }
                this._idleWatchId = 0;
            }
            if (this._userActiveWatchId !== 0) {
                try {
                    this._idleMonitor.remove_watch(this._userActiveWatchId);
                } catch (e) {
                    extDebug(`remove_watch userActiveWatchId failed: ${e.message}`);
                }
                this._userActiveWatchId = 0;
            }
        }
    }

    _onInactivityTimeout() {
        extLog(`Inactivity timeout (${this._settings.getActivityRearmSeconds() || 10}s) reached.`);

        if (Main.screenShield.locked) {
            return;
        }

        if (this._isTargetDeviceAway()) {
            extLog('Device is still away and user is inactive; re-arming and locking screen.');
            this.resumePause('Inactivity timeout reached while device away');
            this.lock_screen();
        } else {
            extLog('Device is present; re-arming Smart Lock.');
            this.resumePause('Device present after inactivity');
        }

        // User is now idle, watch for when user becomes active again
        this._setupUserActiveWatch();
    }

    _onUserBecameActive() {
        extLog('User activity detected on laptop.');

        if (this._isPaused) {
            this._setupInactivityWatch();
        } else if (this._isTargetDeviceAway() && this._settings.getPauseOnActivity()) {
            this.setPause(true, 'User became active on laptop');
        }
    }

    lock_screen() {
        if (!this._settings.getActive()) {
            extLog('Smart lock is deactivated, ignoring lock request');
            return;
        }
        if (this._isPaused) {
            extLog('Smart lock is paused, ignoring lock request');
            return;
        }
        if (!Main.screenShield.locked) {
            this._isAutoLocking = true;
            try {
                Main.overview.hide();
                Main.screenShield.lock(true);
            } finally {
                this._isAutoLocking = false;
            }
        }
    }

    _readAcpiLidClosed() {
        try {
            const [ok, bytes] = GLib.file_get_contents('/proc/acpi/button/lid/LID0/state');
            if (ok && bytes) {
                const text = new TextDecoder().decode(bytes).toLowerCase();
                if (text.includes('closed'))
                    return true;
                if (text.includes('open'))
                    return false;
            }
        } catch (e) {
            extDebug(`Failed to read ACPI lid state: ${e.message}`);
        }
        return null;
    }

    _isLidClosed() {
        const acpiClosed = this._readAcpiLidClosed();
        if (acpiClosed !== null)
            return acpiClosed;
        return Boolean(this._upowerLidClosed);
    }

    _isLikelyLidCloseLock() {
        const acpiClosed = this._readAcpiLidClosed();
        if (acpiClosed === false)
            return false;
        if (acpiClosed === null && !this._upowerLidClosed)
            return false;

        // If ACPI already reports closed before UPower's PropertiesChanged arrives,
        // the lid transition literally just happened.
        if (!this._upowerLidClosed)
            return true;

        // If UPower saw the lid close within the last 3s, treat as HandleLidSwitch=lock;
        // if closed much longer (e.g. docked with external monitor), treat as manual lock.
        const LID_CLOSE_LOCK_WINDOW_US = 3 * 1000 * 1000;
        return this._lastLidClosedUs > 0 &&
            (GLib.get_monotonic_time() - this._lastLidClosedUs) <= LID_CLOSE_LOCK_WINDOW_US;
    }

    _canAutoUnlock() {
        if (!this._settings.getActive() || !this._settings.getAutoUnlock())
            return false;
        if (this._settings.getBlockAutoUnlockOnManualLock() && this._isManualLock)
            return false;
        return true;
    }

    _clearLidOpenCheckTimeout() {
        if (this._lidOpenCheckTimeoutId) {
            GLib.source_remove(this._lidOpenCheckTimeoutId);
            this._lidOpenCheckTimeoutId = null;
        }
    }

    _clearAutoUnlockTimeout() {
        if (this._autoUnlockTimeoutId) {
            GLib.source_remove(this._autoUnlockTimeoutId);
            this._autoUnlockTimeoutId = null;
        }
    }

    unlock_screen() {
        if (!this._canAutoUnlock()) {
            extDebug('Auto-unlock blocked (manual lock or disabled)');
            return;
        }
        if (this._isLidClosed()) {
            extDebug('Lid is closed, deferring Bluetooth auto-unlock');
            return;
        }
        extLog('Device reconnected, unlocking screen');
        this._clearAutoUnlockTimeout();
        this._isAutoUnlocking = true;
        Main.screenShield.deactivate(false);
        this._autoUnlockTimeoutId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 1500, () => {
            this._autoUnlockTimeoutId = null;
            this._isAutoUnlocking = false;
            return GLib.SOURCE_REMOVE;
        });
    }

    _onLockedChanged() {
        const isLocked = Main.screenShield.locked;
        extLog(`Screen shield locked-changed: locked=${isLocked}`);

        if (isLocked) {
            this._clearDisconnectTimeout();
            this._clearProximityTimeout();
            this._clearInactivityWatch();
            this._clearAutoUnlockTimeout();
            this._isAutoUnlocking = false;

            if (this._isAutoLocking) {
                this._isManualLock = false;
                extLog('Screen locked by Smart Lock; Bluetooth auto-unlock permitted');
            } else if (this._isLikelyLidCloseLock()) {
                this._isManualLock = false;
                extLog('Screen locked on lid close; Bluetooth auto-unlock permitted on lid open');
            } else {
                this._isManualLock = true;
                extLog('Manual lock detected; Bluetooth auto-unlock disabled for this lock session');
            }
        } else {
            this._clearDisconnectTimeout();
            this._clearProximityTimeout();
            this._isManualLock = false;

            if (this._isAutoUnlocking) {
                this._clearAutoUnlockTimeout();
                this._isAutoUnlocking = false;
                this.resumePause('Auto-unlocked via Bluetooth');
                extLog('Screen unlocked automatically via Bluetooth');
            } else {
                extLog('Screen unlocked manually with password');
                if (this._settings.getPauseOnManualUnlock() || this._settings.getPauseOnActivity()) {
                    if (this._isTargetDeviceAway()) {
                        extLog('Target device is away; pausing Smart Lock and starting inactivity timer');
                        this.setPause(true, 'Manual unlock while device away');
                    } else {
                        extLog('Target device is present; keeping Smart Lock armed');
                        this.resumePause('Device present on unlock');
                    }
                }
            }
        }
    }

    _isTargetDeviceAway() {
        const targetMac = this._settings.getDevice();
        if (!targetMac) return false;

        const dev = bluetooth.getDevice(targetMac);
        if (!dev || !dev.connected) {
            return true;
        }

        if (this._settings.getProximityLock()) {
            const threshold = this._settings.getRssiThreshold();
            if (typeof dev.rssi === 'number' && dev.rssi < threshold) {
                return true;
            }
        }

        return false;
    }

    _onLidOpened() {
        if (this._disabled || !this._canAutoUnlock())
            return;
        if (!Main.screenShield.locked)
            return;
        this._clearLidOpenCheckTimeout();
        this._lidOpenCheckTimeoutId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 250, () => {
            this._lidOpenCheckTimeoutId = null;
            if (!this._disabled && !this._isLidClosed() &&
                this._canAutoUnlock() && Main.screenShield.locked) {
                extLog('Lid opened while locked; re-checking Bluetooth target device');
                this.checkNow();
            }
            return GLib.SOURCE_REMOVE;
        });
    }

    _subscribeLidState() {
        if (this._upowerSubId) {
            Gio.DBus.system.signal_unsubscribe(this._upowerSubId);
            this._upowerSubId = 0;
        }

        const acpiClosed = this._readAcpiLidClosed();
        if (acpiClosed !== null)
            this._upowerLidClosed = acpiClosed;

        Gio.DBus.system.call(
            'org.freedesktop.UPower',
            '/org/freedesktop/UPower',
            'org.freedesktop.DBus.Properties',
            'Get',
            new GLib.Variant('(ss)', ['org.freedesktop.UPower', 'LidIsClosed']),
            GLib.VariantType.new('(v)'),
            Gio.DBusCallFlags.NONE,
            -1,
            null,
            (conn, res) => {
                try {
                    const out = conn.call_finish(res);
                    if (this._disabled)
                        return;
                    const [val] = out.deep_unpack();
                    const closed = Boolean(typeof val?.deep_unpack === 'function' ? val.deep_unpack() : val);
                    this._upowerLidClosed = closed;
                } catch (e) {
                    if (!this._disabled)
                        extDebug(`Failed to query UPower LidIsClosed: ${e.message}`);
                }
            }
        );

        this._upowerSubId = Gio.DBus.system.signal_subscribe(
            'org.freedesktop.UPower',
            'org.freedesktop.DBus.Properties',
            'PropertiesChanged',
            '/org/freedesktop/UPower',
            null,
            Gio.DBusSignalFlags.NONE,
            (_conn, _sender, _path, _iface, _signal, params) => {
                if (this._disabled)
                    return;
                const [ifaceName, changedProps] = params.deep_unpack();
                if (ifaceName !== 'org.freedesktop.UPower' || !changedProps || changedProps['LidIsClosed'] === undefined)
                    return;
                const raw = changedProps['LidIsClosed'];
                const closed = Boolean(typeof raw?.deep_unpack === 'function' ? raw.deep_unpack() : raw);
                const wasClosed = this._upowerLidClosed;
                this._upowerLidClosed = closed;
                if (closed) {
                    if (!wasClosed)
                        this._lastLidClosedUs = GLib.get_monotonic_time();
                    this._clearLidOpenCheckTimeout();
                } else if (wasClosed && !closed) {
                    this._onLidOpened();
                }
            }
        );
    }

    async enable() {
        this._disabled = false;
        extLog('Enabling extension');
        this._subscribeLidState();
        this._isManualLock = Boolean(Main.screenShield.locked && !this._isLikelyLidCloseLock());

        bluetooth.subscribe((device) => this._checkDevice(device));
        bluetooth.checkRssiService();
        bluetooth.subscribeRssi(({ address, rssi }) => this._onRssiUpdate(address, rssi));

        this._proximitySignalId = this._settings.connectProximityLockSignal(
            (enabled) => this._onProximityLockChanged(enabled)
        );

        this._activeSignalId = this._settings.connectActiveSignal(
            (active) => this._onActiveChanged(active)
        );

        this._activityRearmSignalId = this._settings.connectActivityRearmSecondsSignal(() => {
            if (this._isPaused) {
                this._setupInactivityWatch();
            }
        });

        this._pauseOnActivitySignalId = this._settings.connectPauseOnActivitySignal((enabled) => {
            if (!enabled && this._isPaused && !this._settings.getPauseOnManualUnlock()) {
                this.resumePause('Pause on activity disabled');
            }
        });

        this._lockedSignalId = Main.screenShield.connect('locked-changed', () => this._onLockedChanged());

        extLog('Subscribing to D-Bus signals');

        try {
            let devices = await bluetooth.getDevices();
            if (this._disabled)
                return;
            for (const device of devices) {
                this._checkDevice(device);
            }
        } catch (e) {
            if (!this._disabled)
                extErr('Initial Bluetooth enumeration failed', e);
            return;
        }
    }

    _onActiveChanged(active) {
        extLog(`Smart lock active setting changed to: ${active}`);
        this._clearDisconnectTimeout();
        this._clearProximityTimeout();
        this._clearInactivityWatch();
        const targetDevice = this._settings.getDevice();
        if (!active) {
            this._clearReconnectInterval();
            this._isPaused = false;
            if (targetDevice) {
                bluetooth.stopRssiMonitoring(targetDevice);
            }
        } else {
            this._isPaused = false;
            if (targetDevice && this._settings.getProximityLock()) {
                bluetooth.startRssiMonitoring(targetDevice, this._settings.getPollingInterval());
            }
            this.checkNow();
        }
        this._notifyStateChanged();
    }

    async onDeviceChanged() {
        this._clearDisconnectTimeout();
        this._clearReconnectInterval();
        bluetooth.cancelPage();
        this._clearProximityTimeout();
        this._clearInactivityWatch();
        this._isPaused = false;
        this._settings.setLastSeen(0);
        this._notifyStateChanged();
        await this.checkNow();
    }

    async checkNow() {
        try {
            let devices = await bluetooth.getDevices();
            if (this._disabled)
                return;
            for (const device of devices) {
                this._checkDevice(device);
            }
        } catch (e) {
            if (!this._disabled)
                extErr('Bluetooth refresh failed', e);
        }
    }

    _checkDevice(device) {
        if (device.address !== this._settings.getDevice()) {
            extLog(`BT -> Device ${device.name} [${device.address}] is not the target device ${this._settings.getDevice()}, ignoring.`);
            return;
        }

        if (!this._settings.getActive()) {
            return;
        }

        if (device.connected) {
            extLog(`BT -> Device ${device.name} [${device.address}] is connected, resetting last seen time.`);
            this._settings.setLastSeen(new Date().getTime());
            this._clearDisconnectTimeout();
            this._clearReconnectInterval();
            bluetooth.cancelPage();
            this._clearProximityTimeout();

            if (this._isPaused) {
                this.resumePause('Target device connected');
            }

            if (this._canAutoUnlock() && Main.screenShield.locked)
                this.unlock_screen();

            if (this._settings.getProximityLock())
                bluetooth.startRssiMonitoring(device.address, this._settings.getPollingInterval());

            this._notifyStateChanged();
            return;
        }

        if (this._settings.getReconnectPolling() && !this._reconnectIntervalId) {
            const reconnectInterval = this._settings.getPollingInterval();
            extLog(`BT -> Device ${device.address} is not connected, starting reconnect every ${reconnectInterval}s.`);
            bluetooth.reconnect(device.address);
            this._reconnectIntervalId = GLib.timeout_add_seconds(
                GLib.PRIORITY_DEFAULT,
                reconnectInterval,
                () => {
                    if (!this._settings.getActive() || !this._settings.getReconnectPolling()) {
                        this._reconnectIntervalId = null;
                        return GLib.SOURCE_REMOVE;
                    }
                    bluetooth.reconnect(device.address);
                    return GLib.SOURCE_CONTINUE;
                }
            );
        }

        if (Main.screenShield.locked) {
            return;
        }

        if (this._settings.getPauseOnActivity() && this._isCurrentlyInteracting()) {
            if (!this._isPaused) {
                extLog('Device disconnected, but user is active on laptop. Pausing auto-lock.');
                this.setPause(true, 'User active on laptop');
            }
            return;
        }

        if (this._isPaused) {
            return;
        }

        let lastSeen = this._settings.getLastSeen();

        if (lastSeen === 0) {
            extLog(`BT -> Device ${device.name} [${device.address}] was not seen recently, skipping lock timer.`);
            return;
        }

        let duration = this._settings.getAwayDuration() || 5;
        this._settings.setLastSeen(0);
        extLog(`BT -> Device ${device.address} not connected, locking in ${duration}s.`);

        this._disconnectTimeoutId = GLib.timeout_add_seconds(
            GLib.PRIORITY_DEFAULT,
            duration,
            () => {
                this._disconnectTimeoutId = null;

                if (this._settings.getLastSeen() > 0) {
                    extLog(`Device ${device.address} is now connected, cancelling lock timeout.`);
                    this._clearReconnectInterval();
                } else if (this._isPaused) {
                    extLog('Pause active, cancelling lock timeout.');
                } else {
                    extLog(`User stepped away for ${duration} seconds, locking the screen`);
                    this.lock_screen();
                }

                return GLib.SOURCE_REMOVE;
            }
        );
    }

    _onProximityLockChanged(enabled) {
        let targetDevice = this._settings.getDevice();
        if (!targetDevice) return;

        if (enabled) {
            extLog(`Proximity lock enabled, starting RSSI monitoring for ${targetDevice}`);
            if (this._settings.getActive()) {
                bluetooth.startRssiMonitoring(targetDevice, this._settings.getPollingInterval());
            }
        } else {
            extLog(`Proximity lock disabled, stopping RSSI monitoring for ${targetDevice}`);
            bluetooth.stopRssiMonitoring(targetDevice);
            this._clearProximityTimeout();
            this._settings.setLastSeen(Date.now());
            if (this._isPaused) {
                this.resumePause('Proximity lock disabled');
            }
        }
        this._notifyStateChanged();
    }

    _onRssiUpdate(address, rssi) {
        if (address !== this._settings.getDevice()) return;
        if (!this._settings.getProximityLock()) return;
        if (!this._settings.getActive()) return;

        let threshold = this._settings.getRssiThreshold();
        extDebug(`RSSI update: ${address} rssi=${rssi} threshold=${threshold}`);

        if (rssi < threshold) {
            if (Main.screenShield.locked) {
                return;
            }

            if (this._settings.getPauseOnActivity() && this._isCurrentlyInteracting()) {
                if (!this._isPaused) {
                    extLog('Device RSSI below threshold, but user is active on laptop. Pausing auto-lock.');
                    this.setPause(true, 'User active on laptop');
                }
                return;
            }

            if (this._isPaused) {
                return;
            }

            extDebug(`RSSI ${rssi} below threshold ${threshold}, starting lock timer`);
            this._startProximityTimeout();
        } else {
            this._clearProximityTimeout();
            this._settings.setLastSeen(new Date().getTime());

            if (this._isPaused) {
                this.resumePause('Device returned within RSSI threshold');
            }

            if (this._canAutoUnlock() && Main.screenShield.locked)
                this.unlock_screen();

            this._notifyStateChanged();
        }
    }

    _startProximityTimeout() {
        if (this._proximityTimeoutId) return;

        let duration = this._settings.getAwayDuration() || 5;
        this._settings.setLastSeen(0);
        this._notifyStateChanged();

        this._proximityTimeoutId = GLib.timeout_add_seconds(
            GLib.PRIORITY_DEFAULT,
            duration,
            () => {
                this._proximityTimeoutId = null;
                if (this._settings.getLastSeen() > 0) {
                    extLog('Device reconnected, cancelling lock timeout.');
                } else if (this._isPaused) {
                    extLog('Pause active, cancelling proximity lock timeout.');
                } else {
                    extLog(`RSSI below threshold for ${duration} seconds, locking the screen`);
                    this.lock_screen();
                }
                return GLib.SOURCE_REMOVE;
            }
        );
    }

    _clearReconnectInterval() {
        if (this._reconnectIntervalId) {
            GLib.source_remove(this._reconnectIntervalId);
            this._reconnectIntervalId = null;
        }
    }

    _clearDisconnectTimeout() {
        if (this._disconnectTimeoutId) {
            GLib.source_remove(this._disconnectTimeoutId);
            this._disconnectTimeoutId = null;
        }
    }

    _clearProximityTimeout() {
        if (this._proximityTimeoutId) {
            GLib.source_remove(this._proximityTimeoutId);
            this._proximityTimeoutId = null;
        }
    }

    disable() {
        this._disabled = true;
        this._clearDisconnectTimeout();
        this._clearReconnectInterval();
        this._clearProximityTimeout();
        this._clearLidOpenCheckTimeout();
        this._clearAutoUnlockTimeout();
        this._clearInactivityWatch();

        if (this._upowerSubId) {
            Gio.DBus.system.signal_unsubscribe(this._upowerSubId);
            this._upowerSubId = 0;
        }

        if (this._lockedSignalId) {
            Main.screenShield.disconnect(this._lockedSignalId);
            this._lockedSignalId = null;
        }

        if (this._proximitySignalId) {
            this._settings.disconnectSignal(this._proximitySignalId);
            this._proximitySignalId = null;
        }

        if (this._activeSignalId) {
            this._settings.disconnectSignal(this._activeSignalId);
            this._activeSignalId = null;
        }

        if (this._activityRearmSignalId) {
            this._settings.disconnectSignal(this._activityRearmSignalId);
            this._activityRearmSignalId = null;
        }

        if (this._pauseOnActivitySignalId) {
            this._settings.disconnectSignal(this._pauseOnActivitySignalId);
            this._pauseOnActivitySignalId = null;
        }

        extLog('Disabling extension');

        let targetDevice = this._settings.getDevice();
        if (targetDevice)
            bluetooth.stopRssiMonitoring(targetDevice);

        this._settings.setLastSeen(0);
        this._isPaused = false;
        this._isManualLock = false;
        this._isAutoLocking = false;
        this._isAutoUnlocking = false;
        this._lastLidClosedUs = 0;
        this._onStateChangedCallbacks = [];

        bluetooth.disconnect();
    }
};

export default SmartLock;
