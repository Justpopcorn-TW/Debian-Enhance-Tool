/*
 * Modified by Justpopcorn-TW on 2026-12-06.
 * Based on ba0f3/gnome-bluetooth-smartlock (licensed under GPLv3; see LICENSE).
 * Changes:
 * - Preserve cached device properties (RSSI, UUIDs, paired, name) across BlueZ updates
 *   and export getDevice(address).
 * - Rework reconnect() to use quiet persistent non-audio profiles (HID/HOGP/AVRCP) with
 *   in-flight tracking and busy-profile fallback instead of aborting via Disconnect().
 */

import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import { extLog, extWarn, extDebug } from '../log.js';
const DBus = Gio.DBus;

import { RSSI_DBUS_NAME, RSSI_DBUS_PATH, isRssiServiceAvailable } from './rssi-service.js';

let signalSubscribePropertiesChangedId = null;
let signalSubscribeInterfacesRemovedId = null;
let signalSubscribeRssiUpdateId = null;
let rssiServiceAvailable = false;

let allDevices = {};

function addressFromPath(path) {
    return path.split('/').pop().replace(/^dev_/, '').replace(/_/g, ':');
}

/**
 * Extract the HCI adapter index from a BlueZ device path.
 * E.g. '/org/bluez/hci1/dev_AA_BB_CC_DD_EE_FF' → 1
 */
function hciIndexFromPath(path) {
    let match = path.match(/\/hci(\d+)\//);
    return match ? parseInt(match[1], 10) : 0;
}

/**
 * Look up the HCI adapter index for a device by MAC address.
 * Synchronous one-shot query — safe for use from the prefs process.
 */
function lookupHciIndex(address) {
    try {
        let [objects] = DBus.system.call_sync(
            'org.bluez', '/',
            'org.freedesktop.DBus.ObjectManager',
            'GetManagedObjects',
            null, null, Gio.DBusCallFlags.NONE, -1, null
        ).deep_unpack();
        for (let [path, interfaces] of Object.entries(objects)) {
            let dev = interfaces['org.bluez.Device1'];
            if (dev?.Address?.deep_unpack?.() === address)
                return hciIndexFromPath(path);
        }
    } catch (e) {
        extDebug(`lookupHciIndex: ${e.message}`);
    }
    return 0;
}
/**
 * Get a list of Bluetooth devices managed by BlueZ.
 * @returns 
 */
function getDevices() {
    return new Promise((resolve, reject) => {
        DBus.system.call(
            'org.bluez',
            '/',
            'org.freedesktop.DBus.ObjectManager',
            'GetManagedObjects',
            null,
            null,
            Gio.DBusCallFlags.NONE,
            -1,
            null,
            (_conn, res) => {
                try {
                    let [objects] = DBus.system.call_finish(res).deep_unpack();
                    let devices = [];
                    for (let [objPath, interfaces] of Object.entries(objects)) {
                        let dev = interfaces['org.bluez.Device1'];
                        if (!dev) continue;

                        let name = dev.Name?.deep_unpack?.() || 'Unnamed';
                        let address = dev.Address?.deep_unpack?.() || 'No address';
                        let connected = dev.Connected?.deep_unpack?.() ?? false;
                        let paired = dev.Paired?.deep_unpack?.() ?? false;
                        let uuids = dev.UUIDs?.deep_unpack?.() ?? [];

                        let prevRssi = allDevices[address]?.rssi;
                        let device = {
                            address,
                            name,
                            connected,
                            visible: true,
                            paired,
                            path: objPath,
                            uuids,
                            ...(prevRssi !== undefined ? { rssi: prevRssi } : {}),
                        };

                        devices.push(device);

                        allDevices[address] = device;
                    }

                    // update for missing devices
                    for (let address of Object.keys(allDevices)) {
                        if (!devices.some(d => d.address === address)) {
                            devices.push({
                                address: address,
                                name: allDevices[address].name,
                                connected: false,
                                visible: false
                            });

                            // Remove from allDevices if not found
                            delete allDevices[address];
                        }
                    }

                    resolve(devices);
                } catch (e) {
                    reject(e);
                }
            }
        );
    });
}

/**
 * Subscribe to device changes via D-Bus signals.
 * TODO: this does not handle devices that are removed from the system well
 * @param {*} cb 
 * @returns 
 */
function subscribe(cb) {
    disconnect();
    signalSubscribePropertiesChangedId = DBus.system.signal_subscribe(
        'org.bluez',                         // sender
        'org.freedesktop.DBus.Properties',  // interface
        'PropertiesChanged',                // signal
        null,                               // object path (null = all)
        null,                               // arg0
        Gio.DBusSignalFlags.NONE,
        (_conn, _sender, path, _iface, _signal, params) => {
            let [ifaceName, changedProps] = params.deep_unpack();
            if (ifaceName !== 'org.bluez.Device1') return;

            let address = addressFromPath(path);
            let isConnected = changedProps['Connected']?.deep_unpack?.();
            let prev = allDevices[address] || {};

            extLog(`DBus PropertiesChanged: ${address} changed=[${Object.keys(changedProps)}] connected=${isConnected}`);

            let uuids = changedProps['UUIDs']?.deep_unpack?.() ?? prev.uuids;
            let paired = changedProps['Paired']?.deep_unpack?.() ?? prev.paired;
            let rssi = changedProps['RSSI']?.deep_unpack?.() ?? prev.rssi;
            let name = changedProps['Alias']?.deep_unpack?.()
                || changedProps['Name']?.deep_unpack?.()
                || prev.name
                || 'Unnamed';

            let device = {
                ...prev,
                name,
                address,
                connected: isConnected ?? prev.connected ?? false,
                visible: true,
                path,
                ...(uuids !== undefined ? { uuids } : {}),
                ...(paired !== undefined ? { paired } : {}),
                ...(rssi !== undefined ? { rssi } : {}),
            };

            allDevices[address] = device;

            if (isConnected === true) {
                delete busyUuidsByAddress[address];
                if (reconnectInFlight?.address === address)
                    reconnectInFlight = null;
                if (pendingRetryAddress === address)
                    pendingRetryAddress = null;
            }

            if (isConnected !== undefined)
                cb(device);
        }
    );

    signalSubscribeInterfacesRemovedId = DBus.system.signal_subscribe(
        'org.bluez',
        'org.freedesktop.DBus.ObjectManager',
        'InterfacesRemoved',
        null,
        null,
        Gio.DBusSignalFlags.NONE,
        (_conn, _sender, _objectPath, _iface, _signal, params) => {
            let [removedPath, interfaces] = params.deep_unpack();

            let address = addressFromPath(removedPath);
            extLog(`DBus InterfacesRemoved: ${address} interfaces=[${interfaces}]`);

            if (interfaces.includes('org.bluez.Device1')) {
                delete allDevices[address];

                cb({
                    address: address,
                    connected: false,
                    visible: false
                });
            }
        }
    );
}

function checkRssiService() {
    rssiServiceAvailable = isRssiServiceAvailable();
    if (!rssiServiceAvailable)
        extLog(`${RSSI_DBUS_NAME} service not found — RSSI monitoring disabled`);
    return rssiServiceAvailable;
}

function startRssiMonitoring(address, intervalSeconds) {
    if (!rssiServiceAvailable) return;
    let hciIndex = allDevices[address]?.path
        ? hciIndexFromPath(allDevices[address].path) : 0;
    DBus.system.call(
        RSSI_DBUS_NAME,
        RSSI_DBUS_PATH,
        'org.gnome.BluetoothRSSI',
        'StartMonitoring',
        new GLib.Variant('(suq)', [address, intervalSeconds, hciIndex]),
        null,
        Gio.DBusCallFlags.NONE,
        -1,
        null,
        (conn, res) => {
            try {
                conn.call_finish(res);
                extLog(`RSSI monitoring started for ${address}`);
            } catch (e) {
                extLog(`Failed to start RSSI monitoring: ${e.message}`);
            }
        }
    );
}

function stopRssiMonitoring(address) {
    if (!rssiServiceAvailable) return;
    DBus.system.call(
        RSSI_DBUS_NAME,
        RSSI_DBUS_PATH,
        'org.gnome.BluetoothRSSI',
        'StopMonitoring',
        new GLib.Variant('(s)', [address]),
        null,
        Gio.DBusCallFlags.NONE,
        -1,
        null,
        (conn, res) => {
            try {
                conn.call_finish(res);
                extLog(`RSSI monitoring stopped for ${address}`);
            } catch (e) {
                extLog(`Failed to stop RSSI monitoring: ${e.message}`);
            }
        }
    );
}

function subscribeRssi(cb) {
    if (signalSubscribeRssiUpdateId) {
        DBus.system.signal_unsubscribe(signalSubscribeRssiUpdateId);
    }
    signalSubscribeRssiUpdateId = DBus.system.signal_subscribe(
        RSSI_DBUS_NAME,
        'org.gnome.BluetoothRSSI',
        'RssiUpdate',
        RSSI_DBUS_PATH,
        null,
        Gio.DBusSignalFlags.NONE,
        (conn, sender, path, iface, signal, params) => {
            let [address, rssi] = params.deep_unpack();
            extDebug(`RSSI update: ${address} rssi=${rssi}`);

            if (allDevices[address]) {
                allDevices[address].rssi = rssi;
            }

            cb({ address, rssi });
        }
    );
}

let reconnectCallId = 0;
let reconnectInFlight = null;
let pendingRetryAddress = null;
let busyUuidsByAddress = {};

const IN_FLIGHT_GUARD_MS = 12000;

// Non-audio profiles handled persistently by BlueZ without A2DP/HFP streams.
const QUIET_PERSISTENT_PROFILES = [
    '00001124-0000-1000-8000-00805f9b34fb', // HID
    '00001812-0000-1000-8000-00805f9b34fb', // HID over GATT (HOGP)
    '0000110e-0000-1000-8000-00805f9b34fb', // A/V Remote Control (AVRCP)
    '0000110c-0000-1000-8000-00805f9b34fb', // A/V Remote Control Target
];

/**
 * Pick a persistent non-audio profile UUID for ConnectProfile().
 */
function _pickQuietUuid(address, skipSet = null) {
    let dev = allDevices[address];
    if (!dev?.uuids?.length) return null;
    let advertised = new Set(dev.uuids.filter(Boolean).map(u => u.toLowerCase()));
    for (let uuid of QUIET_PERSISTENT_PROFILES) {
        if (advertised.has(uuid) && !skipSet?.has(uuid))
            return uuid;
    }
    return null;
}

/**
 * Reconnect via a quiet persistent profile (e.g. AVRCP/HID) so BlueZ keeps
 * the link alive without triggering A2DP/HFP or transient OBEX drops.
 *
 * Avoids calling Device1.Disconnect() to abort in-flight ConnectProfile()
 * calls, because aborting ConnectProfile() with Disconnect() wedges that
 * profile UUID in BlueZ (br-connection-busy). Instead, tracks in-flight
 * state so BlueZ's native HCI PageTimeout completes cleanly.
 */
function reconnect(address) {
    let dev = allDevices[address];
    let devPath = dev?.path;
    if (!devPath) {
        extDebug(`reconnect: no known path for ${address}, skipping`);
        return;
    }
    if (dev.connected) {
        delete busyUuidsByAddress[address];
        if (reconnectInFlight?.address === address)
            reconnectInFlight = null;
        if (pendingRetryAddress === address)
            pendingRetryAddress = null;
        return;
    }

    if (
        reconnectInFlight &&
        reconnectInFlight.address === address &&
        (Date.now() - reconnectInFlight.startedAt) < IN_FLIGHT_GUARD_MS
    ) {
        pendingRetryAddress = address;
        extDebug(`Reconnect already in flight for ${address}, deferring retry`);
        return;
    }

    const callId = ++reconnectCallId;
    reconnectInFlight = { address, callId, startedAt: Date.now() };
    pendingRetryAddress = null;

    let skipSet = busyUuidsByAddress[address];
    let quietUuid = _pickQuietUuid(address, skipSet);
    let method, args;
    if (quietUuid) {
        method = 'ConnectProfile';
        args = new GLib.Variant('(s)', [quietUuid]);
        extDebug(`Attempting reconnect: ${address} via ${quietUuid}`);
    } else {
        method = 'Connect';
        args = null;
        extDebug(`Attempting reconnect: ${address} via Connect`);
    }

    DBus.system.call(
        'org.bluez',
        devPath,
        'org.bluez.Device1',
        method,
        args,
        null,
        Gio.DBusCallFlags.NONE,
        -1,
        null,
        (conn, res) => {
            if (reconnectInFlight?.callId === callId)
                reconnectInFlight = null;

            try {
                conn.call_finish(res);
                delete busyUuidsByAddress[address];
                if (pendingRetryAddress === address)
                    pendingRetryAddress = null;
                extLog(`Reconnect succeeded: ${address}`);
            } catch (e) {
                const msg = e?.message || String(e);
                const isProfileUnavailable =
                    quietUuid &&
                    (msg.includes('br-connection-busy') ||
                        msg.includes('NotAvailable') ||
                        msg.includes('NotSupported'));

                if (isProfileUnavailable) {
                    extWarn(`Reconnect profile ${quietUuid} failed for ${address}: ${msg}`);
                    if (!busyUuidsByAddress[address])
                        busyUuidsByAddress[address] = new Set();
                    busyUuidsByAddress[address].add(quietUuid);

                    if (callId === reconnectCallId && !allDevices[address]?.connected) {
                        const nextUuid = _pickQuietUuid(address, busyUuidsByAddress[address]);
                        if (nextUuid) {
                            reconnect(address);
                            return;
                        }
                        // Exhausted quiet profiles; reset so next scheduled tick tries from the top.
                        delete busyUuidsByAddress[address];
                    }
                } else {
                    extDebug(`Reconnect failed: ${address}: ${msg}`);
                }

                if (
                    callId === reconnectCallId &&
                    pendingRetryAddress === address &&
                    !allDevices[address]?.connected
                ) {
                    pendingRetryAddress = null;
                    reconnect(address);
                }
            }
        }
    );
}

/**
 * Cancel any pending retry state. Call when the device connects or on teardown.
 */
function cancelPage() {
    ++reconnectCallId;
    reconnectInFlight = null;
    pendingRetryAddress = null;
}

/**
 * Disconnect from all D-Bus signals and clear any active polling.
 */
function disconnect() {
    ++reconnectCallId;
    reconnectInFlight = null;
    pendingRetryAddress = null;
    busyUuidsByAddress = {};
    if (signalSubscribeRssiUpdateId) {
        DBus.system.signal_unsubscribe(signalSubscribeRssiUpdateId);
        signalSubscribeRssiUpdateId = null;
    }
    if (signalSubscribePropertiesChangedId) {
        DBus.system.signal_unsubscribe(signalSubscribePropertiesChangedId);
        signalSubscribePropertiesChangedId = null;
    }

    if (signalSubscribeInterfacesRemovedId) {
        DBus.system.signal_unsubscribe(signalSubscribeInterfacesRemovedId);
        signalSubscribeInterfacesRemovedId = null;
    }

    allDevices = {};
}

function getDevice(address) {
    return allDevices[address] || null;
}

export default {
    getDevices,
    getDevice,
    subscribe,
    checkRssiService,
    subscribeRssi,
    startRssiMonitoring,
    stopRssiMonitoring,
    reconnect,
    cancelPage,
    lookupHciIndex,
    disconnect
};
