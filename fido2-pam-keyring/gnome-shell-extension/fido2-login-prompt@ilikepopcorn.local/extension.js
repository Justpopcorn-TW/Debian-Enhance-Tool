import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import St from 'gi://St';

import * as Animation from 'resource:///org/gnome/shell/ui/animation.js';
import {Extension, InjectionManager} from 'resource:///org/gnome/shell/extensions/extension.js';
import {AuthPrompt, AuthPromptStatus} from 'resource:///org/gnome/shell/gdm/authPrompt.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';

const CARD_WAIT_BIN = '/usr/local/libexec/fido2-card-wait';
const SENTINEL_CARD_INSERTED = '__FIDO2_CARD_INSERTED__';
const SENTINEL_CARD_REMOVED = '__FIDO2_CARD_REMOVED__';
const SENTINEL_USE_PASSWORD = '__FIDO2_USE_PASSWORD__';

function _resolveLinkLabel(questionText) {
    const q = String(questionText || '');
    if (q.includes('碼') || q.includes('請') || q.includes('鑰'))
        return '改用 Linux 密碼';
    if (q.includes('码') || q.includes('请') || q.includes('钥'))
        return '改用 Linux 密码';

    const langs = GLib.get_language_names();
    for (const raw of langs) {
        const lower = raw.toLowerCase().replace('-', '_');
        if (lower.startsWith('zh_tw') || lower.startsWith('zh_hk') || lower.startsWith('zh_mo') || lower.startsWith('zh_hant'))
            return '改用 Linux 密碼';
        if (lower.startsWith('zh_cn') || lower.startsWith('zh_sg') || lower.startsWith('zh_hans') || lower === 'zh')
            return '改用 Linux 密码';
        if (lower.startsWith('en'))
            break;
    }
    return 'Use Linux password';
}

function _isPasskeyPrompt(questionText) {
    return /(fido2|passkey|通行密鑰|通行密钥)/i.test(String(questionText || ''));
}

function _isFido2WaitQuestion(questionText) {
    const q = String(questionText || '');
    return _isPasskeyPrompt(q) && /(insert|插入)/i.test(q);
}

function _isFido2PinQuestion(questionText) {
    const q = String(questionText || '');
    return _isPasskeyPrompt(q) && !_isFido2WaitQuestion(q);
}

const POINTER_CURSOR = Meta.Cursor.POINTER ?? Meta.Cursor.POINTING_HAND;
const DEFAULT_CURSOR = Meta.Cursor.DEFAULT;

function _setDisplayCursor(cursor) {
    if (typeof cursor !== 'number' || cursor <= 0 || cursor === Meta.Cursor.INVALID)
        return;
    try {
        global.display.set_cursor(cursor);
    } catch {
        // Ignore cursor updates during stage teardown
    }
}

function _resetPointerCursor(prompt) {
    if (prompt?._fido2PointerActive) {
        prompt._fido2PointerActive = false;
        _setDisplayCursor(DEFAULT_CURSOR);
    }
}

function _syncUnderlineMarkup(prompt) {
    const btn = prompt?._fido2UsePasswordBtn;
    const lbl = prompt?._fido2UsePasswordLabel;
    if (!btn || !lbl)
        return;

    const rawText = prompt._fido2LinkText || 'Use Linux password';
    const escaped = GLib.markup_escape_text(rawText, -1);
    const active = Boolean(btn.hover || btn.has_key_focus());
    lbl.clutter_text.use_markup = true;
    lbl.clutter_text.set_markup(active ? `<u>${escaped}</u>` : escaped);
}

function _hideSwitchLink(prompt) {
    if (!prompt)
        return;
    _resetPointerCursor(prompt);
    if (prompt._fido2SwitchRow)
        prompt._fido2SwitchRow.hide();
}

function _cancelCardWaitProc(prompt) {
    if (!prompt)
        return;
    prompt._fido2WaitGen = (prompt._fido2WaitGen || 0) + 1;
    if (prompt._fido2WaitCancellable) {
        try {
            prompt._fido2WaitCancellable.cancel();
        } catch {
            // Ignore cancel errors
        }
        prompt._fido2WaitCancellable = null;
    }
    if (prompt._fido2WaitProc) {
        try {
            prompt._fido2WaitProc.force_exit();
        } catch {
            // Ignore exit errors
        }
        prompt._fido2WaitProc = null;
    }
}

function _stopFido2Wait(prompt, restoreEntry = true) {
    if (!prompt)
        return;
    _cancelCardWaitProc(prompt);
    prompt._fido2WaitActive = false;
    if (prompt._fido2WaitSpinner)
        prompt._fido2WaitSpinner.stop();
    if (prompt._fido2WaitBox)
        prompt._fido2WaitBox.hide();
    if (restoreEntry && prompt._entry && !prompt._authList?.visible)
        prompt._entry.show();
}

function _submitFido2WaitAnswer(prompt, sentinel) {
    if (!prompt || !prompt._fido2WaitActive)
        return;
    if (prompt.verificationStatus === AuthPromptStatus.VERIFICATION_SUCCEEDED)
        return;

    _stopFido2Wait(prompt, false);
    _hideSwitchLink(prompt);
    if (prompt._entry)
        prompt._entry.set_text(sentinel);
    if (prompt._inactiveEntry)
        prompt._inactiveEntry.set_text('');

    prompt._activateNext(false);
}

function _startFido2Wait(prompt, questionText) {
    if (!prompt || !prompt._fido2WaitBox)
        return;

    _cancelCardWaitProc(prompt);
    prompt._fido2WaitActive = true;

    if (prompt._entry) {
        prompt._entry.set_text('');
        prompt._entry.reactive = false;
        prompt._entry.hide();
    }
    if (prompt._inactiveEntry)
        prompt._inactiveEntry.set_text('');
    if (prompt._capsLockWarningLabel)
        prompt._capsLockWarningLabel.hide();

    if (prompt._fido2WaitLabel)
        prompt._fido2WaitLabel.text = String(questionText || 'Insert physical passkey...');
    prompt._fido2WaitBox.show();
    if (prompt._fido2WaitSpinner)
        prompt._fido2WaitSpinner.play();

    const gen = (prompt._fido2WaitGen || 0) + 1;
    prompt._fido2WaitGen = gen;
    const cancellable = new Gio.Cancellable();
    prompt._fido2WaitCancellable = cancellable;

    let proc = null;
    try {
        proc = Gio.Subprocess.new(
            [CARD_WAIT_BIN],
            Gio.SubprocessFlags.NONE
        );
    } catch {
        // Helper missing or unexecutable: fall back cleanly to Linux password
        GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
            if (prompt._fido2WaitGen === gen && prompt._fido2WaitActive)
                _submitFido2WaitAnswer(prompt, SENTINEL_USE_PASSWORD);
            return GLib.SOURCE_REMOVE;
        });
        return;
    }

    prompt._fido2WaitProc = proc;
    proc.wait_async(cancellable, (subproc, res) => {
        try {
            subproc.wait_finish(res);
        } catch {
            return;
        }
        if (prompt._fido2WaitGen !== gen || !prompt._fido2WaitActive)
            return;
        prompt._fido2WaitProc = null;
        prompt._fido2WaitCancellable = null;

        const exited = subproc.get_if_exited();
        const code = exited ? subproc.get_exit_status() : 1;
        if (code === 0)
            _submitFido2WaitAnswer(prompt, SENTINEL_CARD_INSERTED);
        else
            _submitFido2WaitAnswer(prompt, SENTINEL_USE_PASSWORD);
    });
}

function _stopFido2RemoveWatch(prompt) {
    if (!prompt)
        return;
    prompt._fido2RemoveWatchGen = (prompt._fido2RemoveWatchGen || 0) + 1;
    prompt._fido2PinActive = false;
    if (prompt._fido2RemoveWatchCancellable) {
        try {
            prompt._fido2RemoveWatchCancellable.cancel();
        } catch {
            // Ignore cancel errors
        }
        prompt._fido2RemoveWatchCancellable = null;
    }
    if (prompt._fido2RemoveWatchProc) {
        try {
            prompt._fido2RemoveWatchProc.force_exit();
        } catch {
            // Ignore exit errors
        }
        prompt._fido2RemoveWatchProc = null;
    }
}

function _submitFido2PinSentinel(prompt, sentinel) {
    if (!prompt || !prompt._fido2PinActive)
        return;
    if (prompt.verificationStatus === AuthPromptStatus.VERIFICATION_SUCCEEDED)
        return;
    if (prompt._entry && !prompt._entry.reactive)
        return;

    _stopFido2RemoveWatch(prompt);
    _hideSwitchLink(prompt);
    if (prompt._inactiveEntry)
        prompt._inactiveEntry.set_text('');
    if (prompt._entry) {
        prompt._entry.set_text('');
        prompt._entry.hide();
        prompt._entry.set_text(sentinel);
    }

    prompt._activateNext(false);
}

function _startFido2RemoveWatch(prompt) {
    if (!prompt)
        return;

    _stopFido2RemoveWatch(prompt);
    prompt._fido2PinActive = true;

    const gen = (prompt._fido2RemoveWatchGen || 0) + 1;
    prompt._fido2RemoveWatchGen = gen;
    const cancellable = new Gio.Cancellable();
    prompt._fido2RemoveWatchCancellable = cancellable;

    let proc = null;
    try {
        proc = Gio.Subprocess.new(
            [CARD_WAIT_BIN, '--watch-remove'],
            Gio.SubprocessFlags.NONE
        );
    } catch {
        // Helper missing or unexecutable: ignore silently so PIN entry continues normally
        prompt._fido2RemoveWatchCancellable = null;
        return;
    }

    prompt._fido2RemoveWatchProc = proc;
    proc.wait_async(cancellable, (subproc, res) => {
        try {
            subproc.wait_finish(res);
        } catch {
            return;
        }
        if (prompt._fido2RemoveWatchGen !== gen || !prompt._fido2PinActive)
            return;
        prompt._fido2RemoveWatchProc = null;
        prompt._fido2RemoveWatchCancellable = null;

        if (prompt.verificationStatus === AuthPromptStatus.VERIFICATION_SUCCEEDED)
            return;
        if (prompt._entry && !prompt._entry.reactive)
            return;

        if (!subproc.get_if_exited())
            return;

        const code = subproc.get_exit_status();
        if (code === 0)
            _submitFido2PinSentinel(prompt, SENTINEL_CARD_REMOVED);
        else if (code === 2)
            _submitFido2PinSentinel(prompt, SENTINEL_USE_PASSWORD);
    });
}

function _ensureWidgetsAttached(prompt) {
    if (!prompt || !prompt._mainBox)
        return;

    if (!prompt._fido2WaitBox) {
        const waitBox = new St.BoxLayout({
            style_class: 'login-dialog-prompt-entry fido2-wait-card-box',
            orientation: Clutter.Orientation.HORIZONTAL,
            x_expand: true,
            y_align: Clutter.ActorAlign.CENTER,
            visible: false,
        });

        const waitIcon = new St.Icon({
            style_class: 'fido2-wait-card-icon',
            icon_name: 'auth-smartcard-symbolic',
            fallback_icon_name: 'dialog-password-symbolic',
            icon_size: 18,
            y_align: Clutter.ActorAlign.CENTER,
        });

        const waitLabel = new St.Label({
            style_class: 'fido2-wait-card-label',
            text: 'Insert physical passkey...',
            x_expand: true,
            y_align: Clutter.ActorAlign.CENTER,
        });

        const waitSpinner = new Animation.Spinner(16);
        waitSpinner.y_align = Clutter.ActorAlign.CENTER;

        waitBox.add_child(waitIcon);
        waitBox.add_child(waitLabel);
        waitBox.add_child(waitSpinner);

        prompt._fido2WaitBox = waitBox;
        prompt._fido2WaitLabel = waitLabel;
        prompt._fido2WaitSpinner = waitSpinner;
        prompt._fido2WaitActive = false;
        prompt._fido2WaitGen = 0;
        prompt._fido2WaitProc = null;
        prompt._fido2WaitCancellable = null;
        prompt._fido2PinActive = false;
        prompt._fido2RemoveWatchGen = 0;
        prompt._fido2RemoveWatchProc = null;
        prompt._fido2RemoveWatchCancellable = null;

        if (prompt._defaultButtonWell)
            prompt._mainBox.insert_child_below(waitBox, prompt._defaultButtonWell);
        else
            prompt._mainBox.add_child(waitBox);
    }

    if (prompt._fido2SwitchRow)
        return;

    const row = new St.BoxLayout({
        style_class: 'login-dialog-button-box fido2-switch-password-row',
        orientation: Clutter.Orientation.HORIZONTAL,
        x_expand: true,
        visible: false,
    });

    const leftSpacer = new St.Widget();
    if (prompt.cancelButton) {
        leftSpacer.add_constraint(new Clutter.BindConstraint({
            source: prompt.cancelButton,
            coordinate: Clutter.BindCoordinate.WIDTH,
        }));
    }
    row.add_child(leftSpacer);

    const centerBox = new St.BoxLayout({
        orientation: Clutter.Orientation.HORIZONTAL,
        x_expand: true,
        x_align: Clutter.ActorAlign.END,
    });

    const label = new St.Label({
        style_class: 'fido2-use-password-label',
        text: 'Use Linux password',
    });

    const btn = new St.Button({
        style_class: 'fido2-use-password-link',
        child: label,
        reactive: true,
        can_focus: true,
        track_hover: true,
        x_align: Clutter.ActorAlign.END,
        accessible_name: 'Use Linux password',
    });

    prompt._fido2SwitchRow = row;
    prompt._fido2UsePasswordBtn = btn;
    prompt._fido2UsePasswordLabel = label;
    prompt._fido2LinkText = 'Use Linux password';
    prompt._fido2PointerActive = false;

    btn.connect('notify::hover', () => {
        _syncUnderlineMarkup(prompt);
        if (btn.hover && btn.reactive && row.visible) {
            prompt._fido2PointerActive = true;
            _setDisplayCursor(POINTER_CURSOR);
        } else {
            _resetPointerCursor(prompt);
        }
    });

    btn.connect('notify::has-key-focus', () => {
        _syncUnderlineMarkup(prompt);
    });

    btn.connect('clicked', () => {
        if (!btn.reactive || !row.visible)
            return;
        if (prompt.verificationStatus === AuthPromptStatus.VERIFICATION_SUCCEEDED)
            return;

        if (prompt._fido2WaitActive) {
            _submitFido2WaitAnswer(prompt, SENTINEL_USE_PASSWORD);
            return;
        }

        _stopFido2RemoveWatch(prompt);
        _hideSwitchLink(prompt);
        if (prompt._entry)
            prompt._entry.set_text('');
        if (prompt._inactiveEntry)
            prompt._inactiveEntry.set_text('');

        // Submit empty answer so pam_fido2_keyring.so returns PAM_IGNORE immediately
        // without touching the smartcard, advancing straight to Linux password.
        prompt._activateNext(false);
    });

    prompt.connect('destroy', () => {
        _stopFido2Wait(prompt, false);
        _stopFido2RemoveWatch(prompt);
        _resetPointerCursor(prompt);
        prompt._fido2WaitBox = null;
        prompt._fido2WaitLabel = null;
        prompt._fido2WaitSpinner = null;
        prompt._fido2SwitchRow = null;
        prompt._fido2UsePasswordBtn = null;
        prompt._fido2UsePasswordLabel = null;
    });

    centerBox.add_child(btn);
    row.add_child(centerBox);

    const rightSpacer = new St.Widget();
    if (prompt.cancelButton) {
        rightSpacer.add_constraint(new Clutter.BindConstraint({
            source: prompt.cancelButton,
            coordinate: Clutter.BindCoordinate.WIDTH,
        }));
    }
    row.add_child(rightSpacer);

    const anchor = prompt._timedLoginIndicator || prompt._mainBox;
    prompt.insert_child_above(row, anchor);
}

function _detachWidgets(prompt) {
    if (!prompt)
        return;
    _stopFido2Wait(prompt, true);
    _stopFido2RemoveWatch(prompt);
    _resetPointerCursor(prompt);
    if (prompt._fido2WaitBox) {
        prompt._fido2WaitBox.destroy();
        prompt._fido2WaitBox = null;
    }
    prompt._fido2WaitLabel = null;
    prompt._fido2WaitSpinner = null;
    if (prompt._fido2SwitchRow) {
        prompt._fido2SwitchRow.destroy();
        prompt._fido2SwitchRow = null;
    }
    prompt._fido2UsePasswordBtn = null;
    prompt._fido2UsePasswordLabel = null;
}

export default class Fido2LoginPromptExtension extends Extension {
    enable() {
        this._injectionManager = new InjectionManager();

        this._injectionManager.overrideMethod(
            AuthPrompt.prototype,
            '_initInputRow',
            origInitInputRow => function (...args) {
                const res = origInitInputRow.call(this, ...args);
                _ensureWidgetsAttached(this);
                return res;
            }
        );

        this._injectionManager.overrideMethod(
            AuthPrompt.prototype,
            'setQuestion',
            origSetQuestion => function (question, ...rest) {
                _ensureWidgetsAttached(this);
                const res = origSetQuestion.call(this, question, ...rest);

                if (_isFido2WaitQuestion(question) && this._fido2WaitBox && this._fido2SwitchRow && this._fido2UsePasswordBtn) {
                    _stopFido2RemoveWatch(this);
                    const text = _resolveLinkLabel(question);
                    this._fido2LinkText = text;
                    this._fido2UsePasswordBtn.accessible_name = text;
                    this._fido2UsePasswordBtn.reactive = true;
                    _syncUnderlineMarkup(this);
                    this._fido2SwitchRow.show();
                    _startFido2Wait(this, question);
                } else if (_isFido2PinQuestion(question) && this._fido2SwitchRow && this._fido2UsePasswordBtn) {
                    _stopFido2Wait(this, true);
                    if (typeof this._fadeOutMessage === 'function')
                        this._fadeOutMessage();
                    const text = _resolveLinkLabel(question);
                    this._fido2LinkText = text;
                    this._fido2UsePasswordBtn.accessible_name = text;
                    this._fido2UsePasswordBtn.reactive = true;
                    _syncUnderlineMarkup(this);
                    this._fido2SwitchRow.show();
                    _startFido2RemoveWatch(this);
                } else {
                    _stopFido2Wait(this, true);
                    _stopFido2RemoveWatch(this);
                    _hideSwitchLink(this);
                }
                return res;
            }
        );

        this._injectionManager.overrideMethod(
            AuthPrompt.prototype,
            'updateSensitivity',
            origUpdateSensitivity => function (sensitive, ...rest) {
                if (this._fido2WaitActive) {
                    if (this._entry)
                        this._entry.reactive = false;
                    if (this._fido2UsePasswordBtn) {
                        this._fido2UsePasswordBtn.reactive = Boolean(sensitive);
                        if (!sensitive)
                            _resetPointerCursor(this);
                    }
                    if (sensitive)
                        this.grab_key_focus();
                    return;
                }

                const res = origUpdateSensitivity.call(this, sensitive, ...rest);
                if (this._fido2UsePasswordBtn) {
                    this._fido2UsePasswordBtn.reactive = Boolean(sensitive);
                    if (!sensitive)
                        _resetPointerCursor(this);
                }
                return res;
            }
        );

        if (typeof AuthPrompt.prototype._activateNext === 'function') {
            this._injectionManager.overrideMethod(
                AuthPrompt.prototype,
                '_activateNext',
                origActivateNext => function (...args) {
                    _stopFido2RemoveWatch(this);
                    return origActivateNext.call(this, ...args);
                }
            );
        }

        for (const [methodName, restoreEntry] of [
            ['clear', false],
            ['setChoiceList', false],
            ['reset', true],
            ['vfunc_hide', true],
            ['_onVerificationFailed', true],
        ]) {
            if (typeof AuthPrompt.prototype[methodName] !== 'function')
                continue;
            this._injectionManager.overrideMethod(
                AuthPrompt.prototype,
                methodName,
                origMethod => function (...args) {
                    _stopFido2Wait(this, restoreEntry);
                    _stopFido2RemoveWatch(this);
                    _hideSwitchLink(this);
                    return origMethod.call(this, ...args);
                }
            );
        }

        const existingPrompt = Main.screenShield?._dialog?._authPrompt;
        if (existingPrompt) {
            _ensureWidgetsAttached(existingPrompt);
            const currentHint = existingPrompt._entry?.hint_text || '';
            if (_isFido2WaitQuestion(currentHint) && existingPrompt._fido2WaitBox && existingPrompt._fido2SwitchRow && existingPrompt._fido2UsePasswordBtn) {
                _stopFido2RemoveWatch(existingPrompt);
                const text = _resolveLinkLabel(currentHint);
                existingPrompt._fido2LinkText = text;
                existingPrompt._fido2UsePasswordBtn.accessible_name = text;
                existingPrompt._fido2UsePasswordBtn.reactive = true;
                _syncUnderlineMarkup(existingPrompt);
                existingPrompt._fido2SwitchRow.show();
                _startFido2Wait(existingPrompt, currentHint);
            } else if (_isFido2PinQuestion(currentHint) && existingPrompt._fido2SwitchRow && existingPrompt._fido2UsePasswordBtn) {
                const text = _resolveLinkLabel(currentHint);
                existingPrompt._fido2LinkText = text;
                existingPrompt._fido2UsePasswordBtn.accessible_name = text;
                existingPrompt._fido2UsePasswordBtn.reactive = Boolean(existingPrompt._entry?.reactive);
                _syncUnderlineMarkup(existingPrompt);
                existingPrompt._fido2SwitchRow.show();
                if (existingPrompt._entry?.reactive &&
                    existingPrompt.verificationStatus !== AuthPromptStatus.VERIFICATION_SUCCEEDED)
                    _startFido2RemoveWatch(existingPrompt);
            }
        }
    }

    disable() {
        this._injectionManager?.clear();
        this._injectionManager = null;

        const existingPrompt = Main.screenShield?._dialog?._authPrompt;
        if (existingPrompt)
            _detachWidgets(existingPrompt);
    }
}
