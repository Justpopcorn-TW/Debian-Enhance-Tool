/*
 * Restart To (GRUB) - GRUB Entry Discovery & Helper Utilities
 *
 * Executable lookup helper adapted from efi.js in "Restart To"
 * (restartto@tiagoporsch.github.io) by Tiago Porsch
 * (https://github.com/tiagoporsch/restartto), distributed via
 * extensions.gnome.org (#7215) under GPL-2.0-or-later terms.
 *
 * Modified and extended by Justpopcorn-TW on 2026-12-16:
 *   - Generalized findEfibootmgr() into findExecutable() for grub-reboot and
 *     grub-editenv
 *   - Added grub.cfg parser, /etc/grub.d *_proxy fallback parser, GSettings
 *     entry cache, grubenv next_entry check, and pkexec refresh helper
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

import GLib from 'gi://GLib';
import Gio from 'gi://Gio';

Gio._promisify(Gio.Subprocess.prototype, 'communicate_utf8_async');
Gio._promisify(Gio.File.prototype, 'load_contents_async', 'load_contents_finish');

const GRUB_CFG_CANDIDATES = ['/boot/grub/grub.cfg', '/boot/grub2/grub.cfg'];
const GRUB_ENV_CANDIDATES = ['/boot/grub/grubenv', '/boot/grub2/grubenv'];

/**
 * Locate an executable in PATH or common system sbin/bin directories.
 * @param {string} name
 * @param {string[]} fallbackDirs
 * @returns {string}
 */
export function findExecutable(name, fallbackDirs) {
    const path = GLib.find_program_in_path(name);
    if (path) {
        return path;
    }
    for (const dir of fallbackDirs) {
        const candidate = `${dir}/${name}`;
        if (GLib.file_test(candidate, GLib.FileTest.IS_EXECUTABLE)) {
            return candidate;
        }
    }
    throw new Error(`${name} not found`);
}

export function findGrubReboot() {
    return findExecutable('grub-reboot', ['/usr/sbin', '/sbin', '/usr/bin', '/usr/local/sbin']);
}

export function findGrubEditenv() {
    return findExecutable('grub-editenv', ['/usr/bin', '/bin', '/usr/sbin', '/sbin']);
}

export function findGrubCfgPath() {
    for (const candidate of GRUB_CFG_CANDIDATES) {
        if (GLib.file_test(candidate, GLib.FileTest.EXISTS)) {
            return candidate;
        }
    }
    return GRUB_CFG_CANDIDATES[0];
}

export function findGrubEnvPath() {
    for (const candidate of GRUB_ENV_CANDIDATES) {
        if (GLib.file_test(candidate, GLib.FileTest.EXISTS)) {
            return candidate;
        }
    }
    return GRUB_ENV_CANDIDATES[0];
}

/**
 * Check whether a file exists and is readable by the current user.
 * @param {string} path
 * @returns {boolean}
 */
export function isFileReadable(path) {
    if (!GLib.file_test(path, GLib.FileTest.IS_REGULAR)) {
        return false;
    }
    try {
        const file = Gio.File.new_for_path(path);
        const info = file.query_info('access::can-read', Gio.FileQueryInfoFlags.NONE, null);
        return info.get_attribute_boolean('access::can-read');
    } catch {
        return false;
    }
}

async function readFileUtf8(path) {
    const file = Gio.File.new_for_path(path);
    const [bytes] = await file.load_contents_async(null);
    return new TextDecoder().decode(bytes);
}

/**
 * Check whether grubenv currently has a non-empty next_entry.
 * @returns {Promise<boolean>}
 */
export async function isGrubNextEntrySet() {
    const envPath = findGrubEnvPath();
    if (!isFileReadable(envPath)) {
        return true;
    }
    try {
        const content = await readFileUtf8(envPath);
        return /^next_entry=.+$/m.test(content);
    } catch {
        return true;
    }
}

/**
 * Parse the first GRUB-quoted string from a header slice (supports '...' with '\'' and "...").
 * @param {string} text
 * @returns {string | null}
 */
function extractFirstQuotedTitle(text) {
    const trimmed = text.trimStart();
    if (trimmed.length === 0) {
        return null;
    }

    const quote = trimmed[0];
    if (quote !== '\'' && quote !== '"') {
        const match = trimmed.match(/^([^\s{]+)/);
        return match ? match[1] : null;
    }

    let result = '';
    let i = 1;
    while (i < trimmed.length) {
        const ch = trimmed[i];
        if (quote === '\'') {
            // GRUB escapes a single quote inside '...' by closing, backslash-quoting, and reopening: '\''
            if (ch === '\'' && trimmed.slice(i, i + 4) === '\'\\\'\'') {
                result += '\'';
                i += 4;
                continue;
            }
            if (ch === '\'') {
                return result;
            }
            result += ch;
            i += 1;
        } else {
            if (ch === '\\' && i + 1 < trimmed.length) {
                result += trimmed[i + 1];
                i += 2;
                continue;
            }
            if (ch === '"') {
                return result;
            }
            result += ch;
            i += 1;
        }
    }
    return null;
}

/**
 * Scan a line outside of quotes and comments, returning brace delta and whether it starts a block.
 * @param {string} line
 * @param {number} startDepth
 * @returns {number}
 */
function computeBraceDelta(line) {
    let depth = 0;
    let inSingle = false;
    let inDouble = false;

    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (inSingle) {
            if (ch === '\'' && line.slice(i, i + 4) === '\'\\\'\'') {
                i += 3;
            } else if (ch === '\'') {
                inSingle = false;
            }
            continue;
        }
        if (inDouble) {
            if (ch === '\\') {
                i += 1;
            } else if (ch === '"') {
                inDouble = false;
            }
            continue;
        }

        if (ch === '#') {
            break;
        }
        if (ch === '\'') {
            inSingle = true;
        } else if (ch === '"') {
            inDouble = true;
        } else if (ch === '{') {
            depth += 1;
        } else if (ch === '}') {
            depth -= 1;
        }
    }
    return depth;
}

/**
 * Parse GRUB menuentry and submenu blocks from grub.cfg text.
 * @param {string} contents
 * @returns {Array<{label: string, target: string}>}
 */
export function parseGrubCfg(contents) {
    const entries = [];
    const seenTargets = new Set();
    const submenuStack = [];
    let braceDepth = 0;

    for (const rawLine of contents.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (line === '' || line.startsWith('#')) {
            continue;
        }

        const submenuMatch = line.match(/^submenu\s+(.+)\{\s*(?:#.*)?$/);
        const menuMatch = !submenuMatch ? line.match(/^menuentry\s+(.+)\{\s*(?:#.*)?$/) : null;

        if (submenuMatch) {
            const title = extractFirstQuotedTitle(submenuMatch[1]);
            const delta = computeBraceDelta(line);
            const nextDepth = braceDepth + delta;
            if (title) {
                submenuStack.push({title, bodyDepth: braceDepth + 1});
            }
            braceDepth = Math.max(0, nextDepth);
            continue;
        }

        if (menuMatch) {
            const title = extractFirstQuotedTitle(menuMatch[1]);
            if (title) {
                const pathParts = submenuStack.map(item => item.title).concat(title);
                const target = pathParts.join('>');
                const label = pathParts.join(' \u203a ');
                if (!seenTargets.has(target)) {
                    seenTargets.add(target);
                    entries.push({label, target, isSubmenu: submenuStack.length > 0});
                }
            }
            braceDepth = Math.max(0, braceDepth + computeBraceDelta(line));
            continue;
        }

        braceDepth = Math.max(0, braceDepth + computeBraceDelta(line));
        while (submenuStack.length > 0 && braceDepth < submenuStack[submenuStack.length - 1].bodyDepth) {
            submenuStack.pop();
        }
    }

    return entries;
}

/**
 * Parse included entries from grub-customizer *_proxy scripts in /etc/grub.d
 * when /boot/grub/grub.cfg is mode 0600 and unreadable without root.
 * @param {string} grubDDir
 * @returns {Promise<Array<{label: string, target: string}>>}
 */
export async function discoverGrubEntriesFromProxy(grubDDir = '/etc/grub.d') {
    const dir = Gio.File.new_for_path(grubDDir);
    if (!GLib.file_test(grubDDir, GLib.FileTest.IS_DIR)) {
        return [];
    }

    const fileNames = [];
    const enumerator = dir.enumerate_children(
        'standard::name,standard::type,access::can-execute,access::can-read',
        Gio.FileQueryInfoFlags.NONE,
        null
    );
    let info;
    while ((info = enumerator.next_file(null)) !== null) {
        const name = info.get_name();
        if (
            info.get_file_type() === Gio.FileType.REGULAR &&
            !name.endsWith('~') &&
            info.get_attribute_boolean('access::can-read') &&
            info.get_attribute_boolean('access::can-execute')
        ) {
            fileNames.push(name);
        }
    }
    fileNames.sort();

    const entries = [];
    const seenTargets = new Set();
    const addEntry = (label, target, isSubmenu) => {
        if (target && !seenTargets.has(target)) {
            seenTargets.add(target);
            entries.push({label, target, isSubmenu});
        }
    };

    for (const name of fileNames) {
        const fullPath = `${grubDDir}/${name}`;
        let content;
        try {
            content = await readFileUtf8(fullPath);
        } catch {
            continue;
        }

        const proxyMatch = content.match(/grubcfg_proxy\s+"([\s\S]*)"(?:\s+\w+)?\s*$/);
        if (!proxyMatch) {
            continue;
        }

        for (const rawLine of proxyMatch[1].split(/\r?\n/)) {
            const line = rawLine.trim();
            if (!line.startsWith('+\'')) {
                continue;
            }

            const submenuMatch = line.match(/^\+'SUBMENU'\s+as\s+'((?:[^']|'\\'')*)'\{(.*)\}$/);
            if (submenuMatch) {
                const submenuTitle = submenuMatch[1].replaceAll('\'\\\'\'', '\'');
                const inner = submenuMatch[2];
                const itemRegex = /\+'((?:[^']|'\\'')*)'\/'((?:[^']|'\\'')*)'~[0-9a-f]+~/g;
                for (const match of inner.matchAll(itemRegex)) {
                    const entryTitle = match[2].replaceAll('\'\\\'\'', '\'');
                    addEntry(`${submenuTitle} \u203a ${entryTitle}`, `${submenuTitle}>${entryTitle}`, true);
                }
                continue;
            }

            const topMatch = line.match(/^\+'((?:[^']|'\\'')*)'~[0-9a-f]+~$/);
            if (topMatch) {
                const title = topMatch[1].replaceAll('\'\\\'\'', '\'');
                addEntry(title, title, false);
            }
        }
    }

    return entries;
}

/**
 * Load cached entries from GSettings if present and valid.
 * @param {Gio.Settings} settings
 * @returns {Array<{label: string, target: string}>}
 */
export function getCachedEntries(settings) {
    const raw = settings?.get_string('cached-entries') ?? '';
    if (!raw) {
        return [];
    }
    try {
        const parsed = JSON.parse(raw);
        if (!Array.isArray(parsed)) {
            return [];
        }
        return parsed
            .filter(
                item => item && typeof item.label === 'string' && typeof item.target === 'string' && item.target.length > 0
            )
            .map(item => ({
                label: item.label,
                target: item.target,
                isSubmenu: Boolean(item.isSubmenu),
            }));
    } catch {
        return [];
    }
}

/**
 * Resolve GRUB entries from grub.cfg (if readable), cached settings, or /etc/grub.d proxy fallback.
 * @param {Gio.Settings} settings
 * @returns {Promise<{entries: Array<{label: string, target: string}>, source: string}>}
 */
export async function getGrubEntries(settings) {
    const grubCfgPath = findGrubCfgPath();
    if (isFileReadable(grubCfgPath)) {
        const contents = await readFileUtf8(grubCfgPath);
        return {entries: parseGrubCfg(contents), source: grubCfgPath};
    }

    const cached = getCachedEntries(settings);
    if (cached.length > 0) {
        return {entries: cached, source: 'cached'};
    }

    const proxyEntries = await discoverGrubEntriesFromProxy();
    return {entries: proxyEntries, source: 'proxy'};
}

/**
 * Prompt once via pkexec to read grub.cfg and store parsed entries in GSettings.
 * @param {Gio.Settings} settings
 * @returns {Promise<Array<{label: string, target: string}>>}
 */
export async function refreshGrubEntriesWithPkexec(settings) {
    const grubCfgPath = findGrubCfgPath();
    const catBin = findExecutable('cat', ['/bin', '/usr/bin']);
    const proc = Gio.Subprocess.new(
        ['/usr/bin/env', 'pkexec', catBin, grubCfgPath],
        Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE
    );
    const [stdout, stderr] = await proc.communicate_utf8_async(null, null);
    if (!proc.get_successful()) {
        throw new Error(stderr?.trim() || 'Failed to read grub.cfg');
    }
    const entries = parseGrubCfg(stdout);
    if (entries.length === 0) {
        throw new Error(`No GRUB menu entries found in ${grubCfgPath}`);
    }
    settings.set_string('cached-entries', JSON.stringify(entries));
    return entries;
}
