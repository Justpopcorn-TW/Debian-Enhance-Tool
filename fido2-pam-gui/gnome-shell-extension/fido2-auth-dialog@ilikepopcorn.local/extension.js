import AccountsService from 'gi://AccountsService';
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GioUnix from 'gi://GioUnix';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import Pango from 'gi://Pango';
import St from 'gi://St';

import * as Animation from 'resource:///org/gnome/shell/ui/animation.js';
import * as Dialog from 'resource:///org/gnome/shell/ui/dialog.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';
import * as ShellEntry from 'resource:///org/gnome/shell/ui/shellEntry.js';
import * as UserWidget from 'resource:///org/gnome/shell/ui/userWidget.js';
import {wiggle} from 'resource:///org/gnome/shell/misc/animationUtils.js';
import {Extension, gettext as _} from 'resource:///org/gnome/shell/extensions/extension.js';

const BUS_NAME = 'org.fido2.PamPrompt';
const OBJECT_PATH = '/org/fido2/PamPrompt';
const IFACE_XML = `
<node>
  <interface name="org.fido2.PamPrompt">
    <method name="Ping">
      <arg type="b" name="ok" direction="out"/>
    </method>
    <method name="StartPrompt">
      <arg type="s" name="context_json" direction="in"/>
      <arg type="u" name="timeout_secs" direction="in"/>
      <arg type="s" name="prompt_id" direction="out"/>
    </method>
    <method name="AwaitPin">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="accepted" direction="out"/>
      <arg type="s" name="pin" direction="out"/>
    </method>
    <method name="AwaitPinFd">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="h" name="write_fd" direction="in"/>
      <arg type="b" name="accepted" direction="out"/>
    </method>
    <method name="FinishAttempt">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="ok" direction="in"/>
      <arg type="s" name="error_msg" direction="in"/>
      <arg type="b" name="done" direction="out"/>
    </method>
    <method name="FinishFieldAttempt">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="ok" direction="in"/>
      <arg type="s" name="field" direction="in"/>
      <arg type="s" name="error_msg" direction="in"/>
      <arg type="b" name="done" direction="out"/>
    </method>
    <method name="SetCardReady">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="u" name="pin_timeout_secs" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
    <method name="SetWaitingCard">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="s" name="notice_msg" direction="in"/>
      <arg type="u" name="wait_timeout_secs" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
    <method name="SetTouchAuth">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="s" name="title_msg" direction="in"/>
      <arg type="s" name="hint_msg" direction="in"/>
      <arg type="u" name="wait_timeout_secs" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
    <method name="CancelPrompt">
      <arg type="s" name="prompt_id" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
  </interface>
</node>`;

const DIALOG_ICON_SIZE = 96;
const OPEN_RETRY_INTERVAL_MS = 100;
const MAX_OPEN_RETRIES = 10;

function _localizedLabels(lang) {
    const lower = (lang || '').toLowerCase().replace('-', '_');
    if (lower.startsWith('zh_tw') || lower.startsWith('zh_hk') || lower.startsWith('zh_hant')) {
        return {
            title: _('Authentication Required') !== 'Authentication Required'
                ? _('Authentication Required')
                : '需要核對身分',
            authenticate: _('Authenticate') !== 'Authenticate'
                ? _('Authenticate')
                : '驗證',
            usePassword: '改用密碼',
            pinPlaceholder: '通行密鑰 PIN 碼',
            viaPrefix: '來源',
            waitCardTitle: '請插入實體通行密鑰',
            waitCardHint: '偵測到讀卡機，插入實體通行密鑰後將自動切換至 PIN 碼輸入。',
            touchTitle: '請觸碰實體通行密鑰',
            touchHint: '請觸碰通行密鑰上的感應區或指紋辨識器以完成驗證。',
        };
    }
    if (lower.startsWith('zh_cn') || lower.startsWith('zh_sg') || lower.startsWith('zh_hans')) {
        return {
            title: _('Authentication Required') !== 'Authentication Required'
                ? _('Authentication Required')
                : '需要认证',
            authenticate: _('Authenticate') !== 'Authenticate'
                ? _('Authenticate')
                : '认证',
            usePassword: '改用密码',
            pinPlaceholder: '通行密钥 PIN 码',
            viaPrefix: '来源',
            waitCardTitle: '请插入实体通行密钥',
            waitCardHint: '检测到读卡器，插入实体通行密钥后将自动切换至 PIN 码输入。',
            touchTitle: '请触碰实体通行密钥',
            touchHint: '请触碰通行密钥上的感应区或指纹识别器以完成验证。',
        };
    }
    return {
        title: _('Authentication Required'),
        authenticate: _('Authenticate'),
        usePassword: 'Use Password',
        pinPlaceholder: 'Passkey PIN',
        viaPrefix: 'via',
        waitCardTitle: 'Insert your physical passkey',
        waitCardHint: 'Smartcard reader detected. Insert your physical passkey to continue.',
        touchTitle: 'Touch your physical passkey',
        touchHint: 'Touch the sensor or fingerprint reader on your physical passkey to authenticate.',
    };
}

function _buildProcessIcon(iconName, service) {
    const fallbackIcon = service === 'polkit-1'
        ? 'dialog-password-symbolic'
        : 'utilities-terminal-symbolic';

    let gicon = null;
    if (iconName) {
        try {
            if (iconName.startsWith('/'))
                gicon = new Gio.FileIcon({file: Gio.File.new_for_path(iconName)});
            else
                gicon = Gio.Icon.new_for_string(iconName);
        } catch {
            gicon = null;
        }
    }

    const icon = new St.Icon({
        style_class: 'fido2-process-icon',
        icon_size: 32,
        y_align: Clutter.ActorAlign.CENTER,
        fallback_icon_name: fallbackIcon,
    });
    if (gicon)
        icon.gicon = gicon;
    else
        icon.icon_name = fallbackIcon;
    return icon;
}

const Fido2PromptDialog = GObject.registerClass({
    Signals: {
        'pin-submitted': {
            param_types: [GObject.TYPE_STRING],
        },
        'cancelled': {},
    },
}, class Fido2PromptDialog extends ModalDialog.ModalDialog {
    _init(ctx, timeoutSecs) {
        super._init({styleClass: 'prompt-dialog'});

        this._ctx = ctx || {};
        this._labels = _localizedLabels(this._ctx.lang || '');
        this._timeoutSecs = Math.max(5, Number(timeoutSecs) || 30);
        const initState = this._ctx.initial_state || 'pin';
        this._waitingCard = initState === 'wait_card' || initState === 'touch_auth';
        this._dualMode = this._ctx.prompt_mode === 'dual_secret';
        this._requireSecondary = this._dualMode && this._ctx.require_secondary !== false;
        this._terminated = false;
        this._awaitingVerify = false;
        this._timeoutId = 0;
        this._retryOpenId = 0;
        this._openAttempts = 0;

        const title = this._ctx.title || this._labels.title;
        const description = this._ctx.message || '';

        const headerContent = new Dialog.MessageDialogContent({
            title,
            description,
        });
        this.contentLayout.add_child(headerContent);

        const processBox = new St.BoxLayout({
            style_class: 'fido2-process-box',
            orientation: Clutter.Orientation.HORIZONTAL,
            x_expand: true,
        });

        const procIcon = _buildProcessIcon(
            this._ctx.icon_name || '',
            this._ctx.service || 'sudo'
        );
        processBox.add_child(procIcon);

        const procTextBox = new St.BoxLayout({
            style_class: 'fido2-process-text-box',
            orientation: Clutter.Orientation.VERTICAL,
            x_expand: true,
            y_align: Clutter.ActorAlign.CENTER,
        });

        const procNameLabel = new St.Label({
            style_class: 'fido2-process-name',
            text: this._ctx.process_label || this._ctx.app_name || this._ctx.service || 'sudo',
            x_align: Clutter.ActorAlign.START,
        });
        procNameLabel.clutter_text.ellipsize = Pango.EllipsizeMode.END;
        procTextBox.add_child(procNameLabel);

        if (this._ctx.command) {
            const procCmdLabel = new St.Label({
                style_class: 'fido2-process-cmd',
                text: String(this._ctx.command),
                x_align: Clutter.ActorAlign.START,
            });
            procCmdLabel.clutter_text.ellipsize = Pango.EllipsizeMode.MIDDLE;
            procTextBox.add_child(procCmdLabel);
        }

        if (this._ctx.caller_chain) {
            const chainLabel = new St.Label({
                style_class: 'fido2-process-chain',
                text: `${this._labels.viaPrefix}: ${this._ctx.caller_chain}`,
                x_align: Clutter.ActorAlign.START,
            });
            chainLabel.clutter_text.ellipsize = Pango.EllipsizeMode.END;
            procTextBox.add_child(chainLabel);
        }

        processBox.add_child(procTextBox);
        this.contentLayout.add_child(processBox);

        const bodyContent = new Dialog.MessageDialogContent();

        const userName = this._ctx.username || GLib.get_user_name();
        this._user = AccountsService.UserManager.get_default().get_user(userName);

        const userBox = new St.BoxLayout({
            style_class: 'polkit-dialog-user-layout',
            orientation: Clutter.Orientation.VERTICAL,
        });
        bodyContent.add_child(userBox);

        this._userAvatar = new UserWidget.Avatar(this._user, {
            iconSize: DIALOG_ICON_SIZE,
        });
        this._userAvatar.x_align = Clutter.ActorAlign.CENTER;
        userBox.add_child(this._userAvatar);

        this._userLabel = new St.Label({
            style_class: userName === 'root'
                ? 'polkit-dialog-user-root-label'
                : 'polkit-dialog-user-label',
            text: this._ctx.real_name || userName,
        });
        userBox.add_child(this._userLabel);

        this._waitCardBox = new St.BoxLayout({
            style_class: 'fido2-wait-card-box',
            orientation: Clutter.Orientation.VERTICAL,
            x_expand: true,
            visible: this._waitingCard,
        });

        const waitHeader = new St.BoxLayout({
            style_class: 'fido2-wait-card-header',
            orientation: Clutter.Orientation.HORIZONTAL,
            x_align: Clutter.ActorAlign.CENTER,
        });
        waitHeader.add_child(new St.Icon({
            style_class: 'fido2-wait-card-icon',
            icon_name: 'auth-smartcard-symbolic',
            fallback_icon_name: 'dialog-password-symbolic',
            icon_size: 20,
            y_align: Clutter.ActorAlign.CENTER,
        }));
        const isTouchInit = initState === 'touch_auth';
        this._waitTitleLabel = new St.Label({
            style_class: 'fido2-wait-card-title',
            text: isTouchInit
                ? (this._ctx.touch_label || this._labels.touchTitle)
                : (this._ctx.wait_card_label || this._labels.waitCardTitle),
            y_align: Clutter.ActorAlign.CENTER,
        });
        waitHeader.add_child(this._waitTitleLabel);
        this._waitSpinner = new Animation.Spinner(16);
        this._waitSpinner.y_align = Clutter.ActorAlign.CENTER;
        waitHeader.add_child(this._waitSpinner);
        this._waitCardBox.add_child(waitHeader);

        this._waitHintLabel = new St.Label({
            style_class: 'fido2-wait-card-hint',
            text: isTouchInit
                ? (this._ctx.touch_hint || this._labels.touchHint)
                : (this._ctx.wait_card_hint || this._labels.waitCardHint),
            x_align: Clutter.ActorAlign.CENTER,
        });
        this._waitHintLabel.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
        this._waitHintLabel.clutter_text.line_wrap = true;
        this._waitCardBox.add_child(this._waitHintLabel);
        bodyContent.add_child(this._waitCardBox);

        this._passwordBox = new St.BoxLayout({
            style_class: 'prompt-dialog-password-layout',
            orientation: Clutter.Orientation.VERTICAL,
            visible: !this._waitingCard,
        });

        if (this._ctx.primary_label) {
            const primaryLabel = new St.Label({
                style_class: 'fido2-field-label',
                text: String(this._ctx.primary_label),
                x_align: Clutter.ActorAlign.CENTER,
            });
            this._passwordBox.add_child(primaryLabel);
        }

        this._passwordEntry = new St.PasswordEntry({
            style_class: 'prompt-dialog-password-entry',
            text: '',
            hint_text: this._ctx.primary_placeholder || this._labels.pinPlaceholder,
            can_focus: true,
            x_align: Clutter.ActorAlign.CENTER,
        });
        ShellEntry.addContextMenu(this._passwordEntry);
        this._passwordEntry.clutter_text.connect('activate', () => {
            if (this._secondaryEntry)
                this._secondaryEntry.grab_key_focus();
            else
                this._onSubmit();
        });
        this._passwordEntry.bind_property(
            'reactive',
            this._passwordEntry.clutter_text,
            'editable',
            GObject.BindingFlags.SYNC_CREATE
        );
        this._passwordBox.add_child(this._passwordEntry);

        this._secondaryEntry = null;
        if (this._requireSecondary) {
            if (this._ctx.secondary_label) {
                const secondaryLabel = new St.Label({
                    style_class: 'fido2-field-label',
                    text: String(this._ctx.secondary_label),
                    x_align: Clutter.ActorAlign.CENTER,
                });
                this._passwordBox.add_child(secondaryLabel);
            }
            this._secondaryEntry = new St.PasswordEntry({
                style_class: 'prompt-dialog-password-entry fido2-secondary-entry',
                text: '',
                hint_text: this._ctx.secondary_placeholder || this._labels.pinPlaceholder,
                can_focus: true,
                x_align: Clutter.ActorAlign.CENTER,
            });
            ShellEntry.addContextMenu(this._secondaryEntry);
            this._secondaryEntry.clutter_text.connect('activate', () => this._onSubmit());
            this._secondaryEntry.bind_property(
                'reactive',
                this._secondaryEntry.clutter_text,
                'editable',
                GObject.BindingFlags.SYNC_CREATE
            );
            this._passwordBox.add_child(this._secondaryEntry);
        }

        const warningBox = new St.BoxLayout({orientation: Clutter.Orientation.VERTICAL});
        warningBox.add_child(new ShellEntry.CapsLockWarning());

        this._infoMessageLabel = new St.Label({
            style_class: 'fido2-info-label',
            visible: false,
        });
        this._infoMessageLabel.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
        this._infoMessageLabel.clutter_text.line_wrap = true;
        warningBox.add_child(this._infoMessageLabel);

        this._errorMessageLabel = new St.Label({
            style_class: 'prompt-dialog-error-label',
            visible: false,
        });
        this._errorMessageLabel.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
        this._errorMessageLabel.clutter_text.line_wrap = true;
        warningBox.add_child(this._errorMessageLabel);

        if (this._ctx.error) {
            this._errorMessageLabel.text = String(this._ctx.error);
            this._errorMessageLabel.show();
        }

        this._passwordBox.add_child(warningBox);
        bodyContent.add_child(this._passwordBox);
        this.contentLayout.add_child(bodyContent);

        this._cancelButton = this.addButton({
            label: this._ctx.cancel_label || this._labels.usePassword,
            action: () => this.cancel(),
            key: Clutter.KEY_Escape,
        });
        this._okButton = this.addButton({
            label: this._ctx.submit_label || this._labels.authenticate,
            action: () => this._onSubmit(),
        });
        this._okButton.reactive = false;
        this._okButton.visible = !this._waitingCard;
        this._okButton.bind_property(
            'reactive',
            this._okButton,
            'can-focus',
            GObject.BindingFlags.SYNC_CREATE
        );

        const updateSubmitSensitivity = () => {
            if (this._waitingCard || this._awaitingVerify) {
                this._okButton.reactive = false;
                return;
            }
            const hasPrimary = this._passwordEntry.get_text().length > 0;
            const hasSecondary = !this._secondaryEntry || this._secondaryEntry.get_text().length > 0;
            this._okButton.reactive = hasPrimary && hasSecondary;
        };

        this._passwordEntry.clutter_text.connect('text-changed', updateSubmitSensitivity);
        if (this._secondaryEntry)
            this._secondaryEntry.clutter_text.connect('text-changed', updateSubmitSensitivity);

        if (!this._waitingCard)
            this.setInitialKeyFocus(this._passwordEntry);

        this._user.connectObject(
            'notify::is-loaded', () => this._onUserChanged(),
            'changed', () => this._onUserChanged(),
            this
        );
        this._onUserChanged();

        this.connect('opened', () => {
            if (this._waitingCard) {
                this._waitSpinner.play();
            } else {
                this._passwordEntry.grab_key_focus();
                if (this._ctx.error)
                    wiggle(this._passwordEntry);
            }
        });
        this.connect('closed', () => this._onDialogClosed());

        Main.sessionMode.connectObject('updated', () => {
            if (Main.sessionMode.isLocked)
                this.cancel();
        }, this);
    }

    _onUserChanged() {
        if (!this._user || !this._user.is_loaded)
            return;

        const userName = this._user.get_user_name();
        const realName = this._user.get_real_name();
        if (userName !== 'root' && realName)
            this._userLabel.set_text(realName);
        this._userAvatar.update();
    }

    _armTimeout(seconds) {
        this._clearTimeout();
        this._timeoutId = GLib.timeout_add_seconds(
            GLib.PRIORITY_DEFAULT,
            seconds,
            () => {
                this._timeoutId = 0;
                this.cancel();
                return GLib.SOURCE_REMOVE;
            }
        );
    }

    presentModal() {
        this._armTimeout(this._timeoutSecs + 5);

        if (this.open())
            return;

        this._retryOpenId = GLib.timeout_add(
            GLib.PRIORITY_DEFAULT,
            OPEN_RETRY_INTERVAL_MS,
            () => {
                this._openAttempts += 1;
                if (this._terminated) {
                    this._retryOpenId = 0;
                    return GLib.SOURCE_REMOVE;
                }
                if (this.open()) {
                    this._retryOpenId = 0;
                    return GLib.SOURCE_REMOVE;
                }
                if (this._openAttempts >= MAX_OPEN_RETRIES) {
                    this._retryOpenId = 0;
                    this.cancel();
                    return GLib.SOURCE_REMOVE;
                }
                return GLib.SOURCE_CONTINUE;
            }
        );
    }

    armAwaitTimeout() {
        if (!this._terminated)
            this._armTimeout(this._timeoutSecs);
    }

    setCardReady(pinTimeoutSecs) {
        if (this._terminated || !this._waitingCard)
            return;
        this._waitingCard = false;
        this._awaitingVerify = false;
        this._waitSpinner.stop();
        this._waitTitleLabel.text = this._ctx.wait_card_label || this._labels.waitCardTitle;
        this._waitHintLabel.remove_style_class_name('fido2-wait-card-notice');
        this._waitHintLabel.text = this._ctx.wait_card_hint || this._labels.waitCardHint;
        this._waitCardBox.hide();
        this._passwordBox.show();
        this._okButton.show();
        this._okButton.reactive = false;
        this._passwordEntry.set_text('');
        this._passwordEntry.reactive = true;
        this._passwordEntry.grab_key_focus();
        this._timeoutSecs = Math.max(5, Number(pinTimeoutSecs) || 30);
        this._armTimeout(this._timeoutSecs);
    }

    setWaitingCard(noticeMsg, waitTimeoutSecs) {
        if (this._terminated)
            return;
        this._waitingCard = true;
        this._awaitingVerify = false;
        this._passwordEntry.set_text('');
        this._errorMessageLabel.text = '';
        this._errorMessageLabel.hide();
        this._passwordBox.hide();
        this._okButton.hide();
        this._okButton.reactive = false;
        this._waitTitleLabel.text = this._ctx.wait_card_label || this._labels.waitCardTitle;
        const notice = String(noticeMsg || '');
        if (notice) {
            this._waitHintLabel.text = notice;
            this._waitHintLabel.add_style_class_name('fido2-wait-card-notice');
        } else {
            this._waitHintLabel.text = this._ctx.wait_card_hint || this._labels.waitCardHint;
            this._waitHintLabel.remove_style_class_name('fido2-wait-card-notice');
        }
        this._waitCardBox.show();
        this._waitSpinner.play();
        this._timeoutSecs = Math.max(5, Number(waitTimeoutSecs) || 60);
        this._armTimeout(this._timeoutSecs);
    }

    setTouchAuth(titleMsg, hintMsg, waitTimeoutSecs) {
        if (this._terminated)
            return;
        this._waitingCard = true;
        this._awaitingVerify = false;
        this._passwordEntry.set_text('');
        this._errorMessageLabel.text = '';
        this._errorMessageLabel.hide();
        this._passwordBox.hide();
        this._okButton.hide();
        this._okButton.reactive = false;
        this._waitTitleLabel.text = String(titleMsg || this._ctx.touch_label || this._labels.touchTitle);
        this._waitHintLabel.text = String(hintMsg || this._ctx.touch_hint || this._labels.touchHint);
        this._waitHintLabel.remove_style_class_name('fido2-wait-card-notice');
        this._waitCardBox.show();
        this._waitSpinner.play();
        this._timeoutSecs = Math.max(5, Number(waitTimeoutSecs) || 30);
        this._armTimeout(this._timeoutSecs);
    }

    showRetryError(errorMsg, field = '') {
        if (this._terminated)
            return;
        this._waitingCard = false;
        this._waitSpinner.stop();
        this._waitCardBox.hide();
        this._passwordBox.show();
        this._okButton.show();
        this._awaitingVerify = false;
        if (this._infoMessageLabel) {
            this._infoMessageLabel.text = '';
            this._infoMessageLabel.hide();
        }
        this._errorMessageLabel.text = String(errorMsg);
        this._errorMessageLabel.show();

        const targetSecondary = this._secondaryEntry && (field === 'pin' || field === 'secondary');
        this._passwordEntry.reactive = true;
        if (this._secondaryEntry)
            this._secondaryEntry.reactive = true;

        if (targetSecondary) {
            this._secondaryEntry.set_text('');
            this._okButton.reactive = false;
            this._secondaryEntry.grab_key_focus();
            wiggle(this._secondaryEntry);
        } else {
            this._passwordEntry.set_text('');
            this._okButton.reactive = false;
            this._passwordEntry.grab_key_focus();
            wiggle(this._passwordEntry);
        }
    }

    _onSubmit() {
        if (this._terminated || this._waitingCard || this._awaitingVerify)
            return;
        const primary = this._passwordEntry.get_text();
        if (!primary)
            return;
        let payload = primary;
        if (this._dualMode) {
            const secondary = this._secondaryEntry ? this._secondaryEntry.get_text() : '';
            if (this._requireSecondary && !secondary)
                return;
            payload = JSON.stringify({password: primary, pin: secondary});
        }
        this._awaitingVerify = true;
        this._clearTimeout();
        this._passwordEntry.reactive = false;
        if (this._secondaryEntry)
            this._secondaryEntry.reactive = false;
        this._okButton.reactive = false;
        this._errorMessageLabel.text = '';
        this._errorMessageLabel.hide();
        if (this._infoMessageLabel && this._ctx.verifying_label) {
            this._infoMessageLabel.text = String(this._ctx.verifying_label);
            this._infoMessageLabel.show();
        }
        this.emit('pin-submitted', payload);
    }

    cancel() {
        if (this._terminated)
            return;
        this._terminated = true;
        this._clearTimers();
        this.emit('cancelled');
        this.close();
    }

    closeSuccess() {
        if (this._terminated)
            return;
        this._terminated = true;
        this._clearTimers();
        this.close();
    }

    _clearTimeout() {
        if (this._timeoutId) {
            GLib.source_remove(this._timeoutId);
            this._timeoutId = 0;
        }
    }

    _clearTimers() {
        this._clearTimeout();
        if (this._retryOpenId) {
            GLib.source_remove(this._retryOpenId);
            this._retryOpenId = 0;
        }
    }

    _onDialogClosed() {
        this._clearTimers();
        if (this._waitSpinner)
            this._waitSpinner.stop();
        Main.sessionMode.disconnectObject(this);
        if (this._user) {
            this._user.disconnectObject(this);
            this._user = null;
        }
        if (!this._terminated) {
            this._terminated = true;
            this.emit('cancelled');
        }
    }
});

const SESSION_LOCKED_SENTINEL = '__SESSION_LOCKED__';
const GATE_TOKEN_DIR = '/run/fido2-pam-gate';

function _verifyRootGateToken(ctx) {
    const token = typeof ctx?.gate_token === 'string' ? ctx.gate_token : '';
    if (!/^[0-9a-f]{64}$/.test(token))
        return false;
    try {
        const tokenPath = `${GATE_TOKEN_DIR}/auth-${token}`;
        const gfile = Gio.File.new_for_path(tokenPath);
        const info = gfile.query_info(
            'standard::type,unix::uid',
            Gio.FileQueryInfoFlags.NOFOLLOW_SYMLINKS,
            null
        );
        if (info.get_file_type() !== Gio.FileType.REGULAR)
            return false;
        if (info.get_attribute_uint32('unix::uid') !== 0)
            return false;
        const [ok, rawBytes] = gfile.load_contents(null);
        if (!ok)
            return false;
        const parsed = JSON.parse(new TextDecoder('utf-8').decode(rawBytes));
        if (!parsed || parsed.token !== token)
            return false;
        if (parsed.username !== GLib.get_user_name())
            return false;
        return true;
    } catch {
        return false;
    }
}

export default class Fido2AuthDialogExtension extends Extension {
    enable() {
        this._activePromptId = null;
        this._activeSender = null;
        this._activeDialog = null;
        this._pendingAwaitInv = null;
        this._pendingAwaitFdStream = null;
        this._bufferedPin = null;
        this._senderWatchId = 0;
        this._dbusImpl = Gio.DBusExportedObject.wrapJSObject(IFACE_XML, this);
        this._dbusImpl.export(Gio.DBus.session, OBJECT_PATH);
        this._ownerId = Gio.bus_own_name(
            Gio.BusType.SESSION,
            BUS_NAME,
            Gio.BusNameOwnerFlags.REPLACE,
            null,
            null,
            null
        );
    }

    disable() {
        this._teardownActivePrompt();

        if (this._ownerId) {
            Gio.bus_unown_name(this._ownerId);
            this._ownerId = 0;
        }
        if (this._dbusImpl) {
            try {
                this._dbusImpl.flush();
                this._dbusImpl.unexport();
            } catch {
                // Ignore unexport errors during teardown
            }
            this._dbusImpl = null;
        }
    }

    _isAuthorizedCall(promptId, invocation) {
        const sender = invocation.get_sender();
        return Boolean(
            this._activeDialog &&
            this._activePromptId &&
            promptId === this._activePromptId &&
            this._activeSender &&
            sender === this._activeSender
        );
    }

    PingAsync(_params, invocation) {
        invocation.return_value(new GLib.Variant('(b)', [true]));
    }

    StartPromptAsync(params, invocation) {
        const [contextJson, timeoutSecs] = params;

        if (Main.sessionMode.isLocked) {
            invocation.return_value(new GLib.Variant('(s)', [SESSION_LOCKED_SENTINEL]));
            return;
        }

        let ctx = {};
        try {
            const parsed = JSON.parse(contextJson);
            if (parsed && typeof parsed === 'object')
                ctx = parsed;
        } catch {
            ctx = {};
        }

        if (!_verifyRootGateToken(ctx)) {
            invocation.return_value(new GLib.Variant('(s)', ['']));
            return;
        }

        const sender = invocation.get_sender();
        if (!sender) {
            invocation.return_value(new GLib.Variant('(s)', ['']));
            return;
        }

        this._teardownActivePrompt();

        const promptId = GLib.uuid_string_random();
        const dialog = new Fido2PromptDialog(ctx, timeoutSecs);

        this._activePromptId = promptId;
        this._activeSender = sender;
        this._activeDialog = dialog;

        this._senderWatchId = Gio.DBus.session.signal_subscribe(
            'org.freedesktop.DBus',
            'org.freedesktop.DBus',
            'NameOwnerChanged',
            '/org/freedesktop/DBus',
            sender,
            Gio.DBusSignalFlags.NONE,
            (_conn, _s, _p, _i, _sig, sigParams) => {
                const [name, _oldOwner, newOwner] = sigParams.deepUnpack();
                if (name === sender && newOwner === '' && this._activeDialog === dialog)
                    this._teardownActivePrompt();
            }
        );

        dialog.connect('pin-submitted', (_dlg, pin) => {
            if (this._activeDialog !== dialog)
                return;
            if (this._pendingAwaitInv)
                this._resolvePendingAwait(true, pin);
            else
                this._bufferedPin = pin;
        });
        dialog.connect('cancelled', () => {
            if (this._activeDialog !== dialog)
                return;
            this._bufferedPin = null;
            this._resolvePendingAwait(false, '');
            this._clearActiveTracking(dialog);
        });

        dialog.presentModal();
        invocation.return_value(new GLib.Variant('(s)', [promptId]));
    }

    AwaitPinAsync(params, invocation) {
        const [promptId] = params;
        if (!this._isAuthorizedCall(promptId, invocation) || this._pendingAwaitInv) {
            invocation.return_value(new GLib.Variant('(bs)', [false, '']));
            return;
        }
        if (this._bufferedPin !== null) {
            const pin = this._bufferedPin;
            this._bufferedPin = null;
            invocation.return_value(new GLib.Variant('(bs)', [true, pin]));
            return;
        }

        this._pendingAwaitInv = invocation;
        this._pendingAwaitFdStream = null;
        this._activeDialog.armAwaitTimeout();
    }

    AwaitPinFdAsync(params, invocation) {
        const [promptId, fdIndex] = params;
        let outStream = null;
        try {
            const fdList = invocation.get_message().get_unix_fd_list();
            if (fdList) {
                const StreamCls = GioUnix?.OutputStream ?? Gio.UnixOutputStream;
                const stolen = typeof fdList.steal_fds === 'function' ? fdList.steal_fds() : null;
                if (stolen && fdIndex >= 0 && fdIndex < stolen.length) {
                    const rawFd = stolen[fdIndex];
                    for (let idx = 0; idx < stolen.length; idx++) {
                        if (idx !== fdIndex && stolen[idx] >= 0) {
                            try {
                                StreamCls.new(stolen[idx], true).close(null);
                            } catch {
                                // Ignore extra FD close errors
                            }
                        }
                    }
                    if (rawFd >= 0)
                        outStream = StreamCls.new(rawFd, true);
                } else {
                    const rawFd = fdList.get(fdIndex);
                    if (rawFd >= 0)
                        outStream = StreamCls.new(rawFd, true);
                }
            }
        } catch {
            outStream = null;
        }

        if (!outStream || !this._isAuthorizedCall(promptId, invocation) || this._pendingAwaitInv) {
            if (outStream) {
                try {
                    outStream.close(null);
                } catch {
                    // Ignore close errors
                }
            }
            invocation.return_value(new GLib.Variant('(b)', [false]));
            return;
        }

        if (this._bufferedPin !== null) {
            const pin = this._bufferedPin;
            this._bufferedPin = null;
            let wrote = false;
            try {
                const bytes = new TextEncoder().encode(String(pin));
                outStream.write_all(bytes, null);
                outStream.close(null);
                wrote = true;
            } catch {
                try {
                    outStream.close(null);
                } catch {
                    // Ignore
                }
            }
            invocation.return_value(new GLib.Variant('(b)', [wrote]));
            return;
        }

        this._pendingAwaitInv = invocation;
        this._pendingAwaitFdStream = outStream;
        this._activeDialog.armAwaitTimeout();
    }

    FinishAttemptAsync(params, invocation) {
        const [promptId, ok, errorMsg] = params;
        if (!this._isAuthorizedCall(promptId, invocation)) {
            invocation.return_value(new GLib.Variant('(b)', [false]));
            return;
        }

        const dialog = this._activeDialog;
        if (ok || !errorMsg) {
            this._bufferedPin = null;
            this._resolvePendingAwait(false, '');
            this._clearActiveTracking(dialog);
            dialog.closeSuccess();
            invocation.return_value(new GLib.Variant('(b)', [true]));
            return;
        }

        this._bufferedPin = null;
        dialog.showRetryError(errorMsg);
        invocation.return_value(new GLib.Variant('(b)', [false]));
    }

    FinishFieldAttemptAsync(params, invocation) {
        const [promptId, ok, field, errorMsg] = params;
        if (!this._isAuthorizedCall(promptId, invocation)) {
            invocation.return_value(new GLib.Variant('(b)', [false]));
            return;
        }

        const dialog = this._activeDialog;
        if (ok || !errorMsg) {
            this._bufferedPin = null;
            this._resolvePendingAwait(false, '');
            this._clearActiveTracking(dialog);
            dialog.closeSuccess();
            invocation.return_value(new GLib.Variant('(b)', [true]));
            return;
        }

        this._bufferedPin = null;
        dialog.showRetryError(errorMsg, String(field || ''));
        invocation.return_value(new GLib.Variant('(b)', [false]));
    }

    SetCardReadyAsync(params, invocation) {
        const [promptId, pinTimeoutSecs] = params;
        if (!this._isAuthorizedCall(promptId, invocation)) {
            invocation.return_value(new GLib.Variant('(b)', [false]));
            return;
        }
        this._activeDialog.setCardReady(pinTimeoutSecs);
        invocation.return_value(new GLib.Variant('(b)', [true]));
    }

    SetWaitingCardAsync(params, invocation) {
        const [promptId, noticeMsg, waitTimeoutSecs] = params;
        if (!this._isAuthorizedCall(promptId, invocation)) {
            invocation.return_value(new GLib.Variant('(b)', [false]));
            return;
        }
        this._bufferedPin = null;
        this._activeDialog.setWaitingCard(noticeMsg, waitTimeoutSecs);
        invocation.return_value(new GLib.Variant('(b)', [true]));
    }

    SetTouchAuthAsync(params, invocation) {
        const [promptId, titleMsg, hintMsg, waitTimeoutSecs] = params;
        if (!this._isAuthorizedCall(promptId, invocation)) {
            invocation.return_value(new GLib.Variant('(b)', [false]));
            return;
        }
        this._bufferedPin = null;
        this._activeDialog.setTouchAuth(titleMsg, hintMsg, waitTimeoutSecs);
        invocation.return_value(new GLib.Variant('(b)', [true]));
    }

    CancelPromptAsync(params, invocation) {
        const [promptId] = params;
        if (!this._isAuthorizedCall(promptId, invocation)) {
            invocation.return_value(new GLib.Variant('(b)', [false]));
            return;
        }
        this._teardownActivePrompt();
        invocation.return_value(new GLib.Variant('(b)', [true]));
    }

    _resolvePendingAwait(accepted, pin) {
        if (!this._pendingAwaitInv)
            return;
        const inv = this._pendingAwaitInv;
        const outStream = this._pendingAwaitFdStream;
        this._pendingAwaitInv = null;
        this._pendingAwaitFdStream = null;
        if (outStream) {
            let ok = Boolean(accepted);
            try {
                if (ok && pin) {
                    const bytes = new TextEncoder().encode(String(pin));
                    outStream.write_all(bytes, null);
                }
                outStream.close(null);
            } catch {
                ok = false;
                try {
                    outStream.close(null);
                } catch {
                    // Ignore
                }
            }
            try {
                inv.return_value(new GLib.Variant('(b)', [ok]));
            } catch {
                // Caller may already have disconnected
            }
            return;
        }
        try {
            inv.return_value(new GLib.Variant('(bs)', [Boolean(accepted), String(pin || '')]));
        } catch {
            // Caller may already have disconnected
        }
    }

    _clearActiveTracking(dialog) {
        if (this._activeDialog !== dialog)
            return;
        this._activeDialog = null;
        this._activePromptId = null;
        this._activeSender = null;
        this._bufferedPin = null;
        if (this._senderWatchId) {
            Gio.DBus.session.signal_unsubscribe(this._senderWatchId);
            this._senderWatchId = 0;
        }
    }

    _teardownActivePrompt() {
        const dialog = this._activeDialog;
        this._resolvePendingAwait(false, '');
        if (dialog) {
            this._clearActiveTracking(dialog);
            dialog.cancel();
        }
    }
}
