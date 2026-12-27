#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAM_SM_AUTH
#include <security/pam_appl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>

#include "pcsc_fido.h"

#define DEFAULT_HELPER_PATH "/usr/local/libexec/fido2-keyring-helper"
#define DEFAULT_STATE_DIR   "/etc/fido2-keyring"
#define HELPER_TIMEOUT_MS   45000
#define SECRET_BUF_SIZE     4096
#define STATE_SCAN_MAX_SIZE   1048576U
#define STATE_SCAN_CHUNK_SIZE 8192U
#define STATE_SCAN_OVERLAP    128U
#define PAM_DATA_AUTHED_KEY "fido2_keyring_authed"

#define WAIT_SENTINEL_CARD_INSERTED "__FIDO2_CARD_INSERTED__"
#define WAIT_SENTINEL_USE_PASSWORD  "__FIDO2_USE_PASSWORD__"
#define PIN_SENTINEL_CARD_REMOVED   "__FIDO2_CARD_REMOVED__"
#define PIN_SENTINEL_USE_PASSWORD   "__FIDO2_USE_PASSWORD__"
#define MAX_STATE_CYCLES            32

#define HELPER_EXIT_OK              0
#define HELPER_EXIT_WRONG_PIN       10
#define HELPER_EXIT_PIN_BLOCKED     11
#define HELPER_EXIT_CARD_REMOVED    13
#define HELPER_EXIT_NEED_PIN        14

struct module_opts {
    const char *helper_path;
    const char *state_dir;
    const char *mock_pcsc_file;
    const char *hidraw_sysfs;
    int skip_pcsc;
    int allow_test_uid;
};

static void parse_opts(int argc, const char **argv, struct module_opts *opts) {
    opts->helper_path = DEFAULT_HELPER_PATH;
    opts->state_dir = DEFAULT_STATE_DIR;
    opts->mock_pcsc_file = NULL;
    opts->hidraw_sysfs = NULL;
    opts->skip_pcsc = 0;
    opts->allow_test_uid = 0;

    for (int i = 0; i < argc; i++) {
        if (argv[i] == NULL) {
            continue;
        }
        if (strncmp(argv[i], "helper=", 7) == 0 && argv[i][7] == '/') {
            opts->helper_path = argv[i] + 7;
        } else if (strncmp(argv[i], "state_dir=", 10) == 0 && argv[i][10] == '/') {
            opts->state_dir = argv[i] + 10;
        } else if (strncmp(argv[i], "mock_pcsc_file=", 15) == 0 && argv[i][15] == '/') {
            opts->mock_pcsc_file = argv[i] + 15;
        } else if (strncmp(argv[i], "hidraw_sysfs=", 13) == 0 && argv[i][13] == '/') {
            opts->hidraw_sysfs = argv[i] + 13;
        } else if (strcmp(argv[i], "skip_pcsc") == 0) {
            opts->skip_pcsc = 1;
        } else if (strcmp(argv[i], "allow_test_uid") == 0) {
            opts->allow_test_uid = 1;
        }
    }
}

static int is_valid_username(const char *user) {
    if (user == NULL || user[0] == '\0') {
        return 0;
    }
    if (user[0] == '.' || user[0] == '-') {
        return 0;
    }
    size_t len = strlen(user);
    if (len > 64) {
        return 0;
    }
    if (strstr(user, "..") != NULL) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)user[i];
        if (!((c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == '.')) {
            return 0;
        }
    }
    return 1;
}

static int open_verified_state_file(const char *user, const struct module_opts *opts) {
    char state_path[512];
    int n = snprintf(state_path, sizeof(state_path), "%s/%s.json", opts->state_dir, user);
    if (n <= 0 || (size_t)n >= sizeof(state_path)) {
        return -1;
    }

    int fd = open(state_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    if (!opts->allow_test_uid) {
        int is_prod_dir = (strcmp(opts->state_dir, DEFAULT_STATE_DIR) == 0);
        uid_t euid = geteuid();
        if (is_prod_dir || euid == 0) {
            if (st.st_uid != 0 || (st.st_mode & 0077) != 0) {
                close(fd);
                return -1;
            }
        } else if (st.st_uid != euid) {
            close(fd);
            return -1;
        }
    }

    return fd;
}

static int user_is_eligible_and_enrolled(const char *user, const struct module_opts *opts) {
    if (!is_valid_username(user)) {
        return 0;
    }

    struct passwd pwd_buf;
    struct passwd *pwd = NULL;
    char strbuf[4096];
    int rc = getpwnam_r(user, &pwd_buf, strbuf, sizeof(strbuf), &pwd);
    if (rc != 0 || pwd == NULL) {
        if (!opts->allow_test_uid) {
            return 0;
        }
    } else if (pwd->pw_uid == 0) {
        return 0;
    }

    int fd = open_verified_state_file(user, opts);
    if (fd < 0) {
        return 0;
    }
    close(fd);
    return 1;
}

static int buffer_has_non_pin_auth_mode(const char *buf) {
    const char *p = buf;
    while ((p = strstr(p, "\"auth_mode\"")) != NULL) {
        p += 11;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p == ':') {
            p++;
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
                p++;
            }
            if (strncmp(p, "\"biometric\"", 11) == 0 ||
                strncmp(p, "\"touch\"", 7) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static int state_has_non_pin_credential(const char *user, const struct module_opts *opts) {
    int fd = open_verified_state_file(user, opts);
    if (fd < 0) {
        return 0;
    }

    char *window = calloc(STATE_SCAN_OVERLAP + STATE_SCAN_CHUNK_SIZE + 1U, 1U);
    if (window == NULL) {
        close(fd);
        return 0;
    }

    size_t carry = 0;
    size_t total_read = 0;
    int found = 0;

    while (total_read < STATE_SCAN_MAX_SIZE) {
        size_t to_read = STATE_SCAN_CHUNK_SIZE;
        if (STATE_SCAN_MAX_SIZE - total_read < to_read) {
            to_read = STATE_SCAN_MAX_SIZE - total_read;
        }
        ssize_t nr = read(fd, window + carry, to_read);
        if (nr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (nr == 0) {
            break;
        }

        for (ssize_t i = 0; i < nr; i++) {
            if (window[carry + (size_t)i] == '\0') {
                window[carry + (size_t)i] = ' ';
            }
        }

        total_read += (size_t)nr;
        size_t win_len = carry + (size_t)nr;
        window[win_len] = '\0';

        if (buffer_has_non_pin_auth_mode(window)) {
            found = 1;
            break;
        }

        if (win_len > STATE_SCAN_OVERLAP) {
            memmove(window, window + (win_len - STATE_SCAN_OVERLAP), STATE_SCAN_OVERLAP);
            carry = STATE_SCAN_OVERLAP;
        } else {
            carry = win_len;
        }
    }

    free(window);
    close(fd);
    return found;
}

static enum fido_pcsc_state probe_module_pcsc_state(
    const struct module_opts *opts,
    int retry_powerup
) {
    if (opts->mock_pcsc_file != NULL) {
        if (opts->hidraw_sysfs != NULL && fido_has_physical_hid_device(opts->hidraw_sysfs)) {
            return FIDO_PCSC_CARD_READY;
        }
        FILE *fp = fopen(opts->mock_pcsc_file, "re");
        if (fp == NULL) {
            return FIDO_PCSC_NO_READER;
        }
        char line[64];
        enum fido_pcsc_state st = FIDO_PCSC_NO_READER;
        if (fgets(line, sizeof(line), fp) != NULL) {
            line[strcspn(line, "\r\n")] = '\0';
            if (strcmp(line, "card_ready") == 0) {
                st = FIDO_PCSC_CARD_READY;
            } else if (strcmp(line, "waiting_card") == 0) {
                st = FIDO_PCSC_READER_WAITING;
            }
        }
        fclose(fp);
        return st;
    }

    if (opts->skip_pcsc) {
        return FIDO_PCSC_CARD_READY;
    }

    return fido_probe_device_state(retry_powerup, opts->hidraw_sysfs);
}

static void read_locale_from_file(const char *path, char *out, size_t out_sz) {
    FILE *fp = fopen(path, "re");
    if (fp == NULL) {
        return;
    }
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p = line;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (strncmp(p, "LANG=", 5) == 0) {
            p += 5;
            size_t len = strcspn(p, "\r\n");
            p[len] = '\0';
            if ((p[0] == '"' || p[0] == '\'') && len >= 2 && p[len - 1] == p[0]) {
                p[len - 1] = '\0';
                p++;
            }
            if (*p != '\0') {
                snprintf(out, out_sz, "%s", p);
                break;
            }
        }
    }
    fclose(fp);
}

static int is_valid_locale_str(const char *s) {
    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    size_t len = 0;
    for (; s[len] != '\0'; len++) {
        if (len >= 63U) {
            return 0;
        }
        unsigned char c = (unsigned char)s[len];
        if (!((c >= 'A' && c <= 'Z') ||
              (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') ||
              c == '_' || c == '.' || c == '@' || c == '-')) {
            return 0;
        }
    }
    return len >= 1U && len <= 63U;
}

static void detect_locale(pam_handle_t *pamh, char *out, size_t out_sz) {
    char candidate[128];
    candidate[0] = '\0';
    const char *chosen = NULL;
    const char *keys[] = { "LC_ALL", "LC_MESSAGES", "LANG" };
    for (size_t i = 0; i < 3; i++) {
        const char *v = pam_getenv(pamh, keys[i]);
        if (v != NULL && v[0] != '\0') {
            chosen = v;
            break;
        }
    }
    if (chosen == NULL) {
        for (size_t i = 0; i < 3; i++) {
            const char *v = getenv(keys[i]);
            if (v != NULL && v[0] != '\0') {
                chosen = v;
                break;
            }
        }
    }
    if (chosen == NULL) {
        read_locale_from_file("/etc/locale.conf", candidate, sizeof(candidate));
        if (candidate[0] == '\0') {
            read_locale_from_file("/etc/default/locale", candidate, sizeof(candidate));
        }
        if (candidate[0] != '\0') {
            chosen = candidate;
        }
    }
    if (chosen != NULL && is_valid_locale_str(chosen)) {
        snprintf(out, out_sz, "%s", chosen);
    } else {
        snprintf(out, out_sz, "C.UTF-8");
    }
}

static void normalize_locale_prefix(const char *locale_str, char *norm, size_t norm_sz) {
    size_t j = 0;
    for (size_t i = 0; locale_str[i] != '\0' && j + 1 < norm_sz; i++) {
        char c = locale_str[i];
        if (c == '.' || c == '@') {
            break;
        }
        if (c == '-') {
            c = '_';
        }
        norm[j++] = (char)tolower((unsigned char)c);
    }
    norm[j] = '\0';
}

static const char *wait_prompt_for_locale(const char *locale_str, int is_gui_service) {
    char norm[64];
    normalize_locale_prefix(locale_str, norm, sizeof(norm));

    if (strncmp(norm, "zh_tw", 5) == 0 ||
        strncmp(norm, "zh_hk", 5) == 0 ||
        strncmp(norm, "zh_mo", 5) == 0 ||
        strncmp(norm, "zh_hant", 7) == 0) {
        return is_gui_service
            ? "請插入實體通行密鑰..."
            : "請插入實體通行密鑰後按 Enter（未插入直接按 Enter 改用 Linux 密碼）：";
    }
    if (strncmp(norm, "zh_cn", 5) == 0 ||
        strncmp(norm, "zh_sg", 5) == 0 ||
        strncmp(norm, "zh_hans", 7) == 0 ||
        strcmp(norm, "zh") == 0) {
        return is_gui_service
            ? "请插入实体通行密钥..."
            : "请插入实体通行密钥后按 Enter（未插入直接按 Enter 改用 Linux 密码）：";
    }
    return is_gui_service
        ? "Insert physical passkey..."
        : "Insert physical passkey and press Enter (or press Enter for Linux password): ";
}

static const char *prompt_for_locale(const char *locale_str, int is_gui_service) {
    char norm[64];
    normalize_locale_prefix(locale_str, norm, sizeof(norm));

    if (strncmp(norm, "zh_tw", 5) == 0 ||
        strncmp(norm, "zh_hk", 5) == 0 ||
        strncmp(norm, "zh_mo", 5) == 0 ||
        strncmp(norm, "zh_hant", 7) == 0) {
        return is_gui_service
            ? "通行密鑰 PIN 碼："
            : "通行密鑰 PIN 碼（直接按 Enter 改用 Linux 密碼）：";
    }
    if (strncmp(norm, "zh_cn", 5) == 0 ||
        strncmp(norm, "zh_sg", 5) == 0 ||
        strncmp(norm, "zh_hans", 7) == 0 ||
        strcmp(norm, "zh") == 0) {
        return is_gui_service
            ? "通行密钥 PIN 码："
            : "通行密钥 PIN 码（直接按 Enter 改用 Linux 密码）：";
    }
    return is_gui_service
        ? "Passkey PIN: "
        : "Passkey PIN (press Enter for Linux password): ";
}

static const char *touch_prompt_for_locale(const char *locale_str) {
    char norm[64];
    normalize_locale_prefix(locale_str, norm, sizeof(norm));

    if (strncmp(norm, "zh_tw", 5) == 0 ||
        strncmp(norm, "zh_hk", 5) == 0 ||
        strncmp(norm, "zh_mo", 5) == 0 ||
        strncmp(norm, "zh_hant", 7) == 0) {
        return "請觸碰實體通行密鑰（或指紋）進行驗證...";
    }
    if (strncmp(norm, "zh_cn", 5) == 0 ||
        strncmp(norm, "zh_sg", 5) == 0 ||
        strncmp(norm, "zh_hans", 7) == 0 ||
        strcmp(norm, "zh") == 0) {
        return "请触碰实体通行密钥（或指纹）进行验证...";
    }
    return "Touch your physical passkey (or fingerprint) to authenticate...";
}

static const char *card_removed_for_locale(const char *locale_str) {
    char norm[64];
    normalize_locale_prefix(locale_str, norm, sizeof(norm));

    if (strncmp(norm, "zh_tw", 5) == 0 ||
        strncmp(norm, "zh_hk", 5) == 0 ||
        strncmp(norm, "zh_mo", 5) == 0 ||
        strncmp(norm, "zh_hant", 7) == 0) {
        return "已移除實體通行密鑰，請重新插入或改用 Linux 密碼。";
    }
    if (strncmp(norm, "zh_cn", 5) == 0 ||
        strncmp(norm, "zh_sg", 5) == 0 ||
        strncmp(norm, "zh_hans", 7) == 0 ||
        strcmp(norm, "zh") == 0) {
        return "已移除实体通行密钥，请重新插入或改用 Linux 密码。";
    }
    return "Physical passkey removed. Reinsert or use Linux password.";
}

static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static int write_all_nosigpipe(int fd, const char *buf, size_t len) {
    sigset_t block_set, old_set;
    sigemptyset(&block_set);
    sigaddset(&block_set, SIGPIPE);
    int sig_blocked = (sigprocmask(SIG_BLOCK, &block_set, &old_set) == 0);

    size_t off = 0;
    int ok = 1;
    while (off < len) {
        ssize_t nw = write(fd, buf + off, len - off);
        if (nw > 0) {
            off += (size_t)nw;
            continue;
        }
        if (nw < 0 && errno == EINTR) {
            continue;
        }
        if (nw < 0 && errno == EPIPE && sig_blocked && !sigismember(&old_set, SIGPIPE)) {
            struct timespec zero_ts = { 0, 0 };
            (void)sigtimedwait(&block_set, NULL, &zero_ts);
        }
        ok = 0;
        break;
    }

    if (sig_blocked) {
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
    }
    return ok;
}

static void trim_trailing_newlines(char *s, size_t len) {
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r')) {
        s[--len] = '\0';
    }
}

/*
 * Spawn fido2-keyring-helper and read its stdout into secret_buf.
 * Returns 1 if the helper process exited normally (with *out_exit_code set),
 * or 0 on fork/pipe/timeout failure.
 */
static int invoke_keyring_helper(
    const struct module_opts *opts,
    const char *user,
    const char *locale_buf,
    int non_interactive,
    const char *pin,
    size_t pin_len,
    char *secret_buf,
    size_t secret_buf_sz,
    size_t *out_total_read,
    int *out_overflow,
    int *out_exit_code
) {
    *out_total_read = 0;
    *out_overflow = 0;
    *out_exit_code = -1;

    int in_pipe[2] = { -1, -1 };
    int out_pipe[2] = { -1, -1 };
    if (pipe2(in_pipe, O_CLOEXEC) != 0) {
        return 0;
    }
    if (pipe2(out_pipe, O_CLOEXEC) != 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        return 0;
    }

    char lang_env[96];
    snprintf(lang_env, sizeof(lang_env), "LANG=%s", locale_buf);

    pid_t pid = fork();
    if (pid < 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        return 0;
    }

    if (pid == 0) {
        umask(0077);
        close(in_pipe[1]);
        close(out_pipe[0]);

        if (in_pipe[0] != STDIN_FILENO) {
            if (dup2(in_pipe[0], STDIN_FILENO) < 0) {
                _exit(12);
            }
            close(in_pipe[0]);
        } else {
            fcntl(STDIN_FILENO, F_SETFD, 0);
        }

        if (out_pipe[1] != STDOUT_FILENO) {
            if (dup2(out_pipe[1], STDOUT_FILENO) < 0) {
                _exit(12);
            }
            close(out_pipe[1]);
        } else {
            fcntl(STDOUT_FILENO, F_SETFD, 0);
        }

        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }

        char *child_argv[12];
        int ai = 0;
        child_argv[ai++] = (char *)"fido2-keyring-helper";
        child_argv[ai++] = (char *)"verify";
        if (non_interactive) {
            child_argv[ai++] = (char *)"--non-interactive";
        }
        child_argv[ai++] = (char *)"--user";
        child_argv[ai++] = (char *)user;
        if (strcmp(opts->state_dir, DEFAULT_STATE_DIR) != 0) {
            child_argv[ai++] = (char *)"--state-dir";
            child_argv[ai++] = (char *)opts->state_dir;
        }
        if (opts->hidraw_sysfs != NULL) {
            child_argv[ai++] = (char *)"--hidraw-sysfs";
            child_argv[ai++] = (char *)opts->hidraw_sysfs;
        }
        child_argv[ai] = NULL;

        char *child_envp[] = {
            (char *)"PATH=/usr/bin:/bin",
            lang_env,
            NULL
        };

        execve(opts->helper_path, child_argv, child_envp);
        _exit(12);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);

    if (!non_interactive && pin != NULL && pin_len > 0) {
        (void)write_all_nosigpipe(in_pipe[1], pin, pin_len);
    }
    close(in_pipe[1]);

    size_t total_read = 0;
    int overflow = 0;
    int timed_out = 0;
    int64_t deadline = monotonic_ms() + HELPER_TIMEOUT_MS;

    while (1) {
        int64_t rem = deadline - monotonic_ms();
        if (rem <= 0) {
            timed_out = 1;
            break;
        }
        struct pollfd pfd;
        pfd.fd = out_pipe[0];
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, (int)(rem > 1000 ? 1000 : rem));
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pr == 0) {
            continue;
        }
        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
            char tmp[512];
            ssize_t nr = read(out_pipe[0], tmp, sizeof(tmp));
            if (nr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                explicit_bzero(tmp, sizeof(tmp));
                break;
            }
            if (nr == 0) {
                explicit_bzero(tmp, sizeof(tmp));
                break;
            }
            if (total_read + (size_t)nr >= secret_buf_sz) {
                overflow = 1;
                explicit_bzero(tmp, sizeof(tmp));
                break;
            }
            memcpy(secret_buf + total_read, tmp, (size_t)nr);
            total_read += (size_t)nr;
            explicit_bzero(tmp, sizeof(tmp));
        }
    }
    close(out_pipe[0]);

    int status = 0;
    pid_t wr = -1;
    while (!timed_out) {
        wr = waitpid(pid, &status, WNOHANG);
        if (wr == pid) {
            break;
        }
        if (wr < 0 && errno != EINTR) {
            break;
        }
        if (monotonic_ms() >= deadline) {
            timed_out = 1;
            break;
        }
        struct timespec sleep_ts = { 0, 5000000 };
        nanosleep(&sleep_ts, NULL);
    }

    if (timed_out || wr != pid) {
        if (wr != pid) {
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            }
        }
        return 0;
    }

    if (!WIFEXITED(status)) {
        return 0;
    }

    *out_total_read = total_read;
    *out_overflow = overflow;
    *out_exit_code = WEXITSTATUS(status);
    return 1;
}

PAM_EXTERN int pam_sm_authenticate(
    pam_handle_t *pamh,
    int flags,
    int argc,
    const char **argv
) {
    (void)flags;

    struct module_opts opts;
    parse_opts(argc, argv, &opts);

    const char *user = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || user == NULL || user[0] == '\0') {
        return PAM_IGNORE;
    }

    if (!user_is_eligible_and_enrolled(user, &opts)) {
        return PAM_IGNORE;
    }

    enum fido_pcsc_state pcsc_state = probe_module_pcsc_state(&opts, 1);
    if (pcsc_state == FIDO_PCSC_NO_READER) {
        return PAM_IGNORE;
    }

    const char *service = NULL;
    (void)pam_get_item(pamh, PAM_SERVICE, (const void **)&service);
    int is_gui_service = (service != NULL && strncmp(service, "gdm", 3) == 0);

    char locale_buf[64];
    detect_locale(pamh, locale_buf, sizeof(locale_buf));

    const char *wait_prompt_str = wait_prompt_for_locale(locale_buf, is_gui_service);
    const char *prompt_str = prompt_for_locale(locale_buf, is_gui_service);
    int has_non_pin = state_has_non_pin_credential(user, &opts);
    int tried_non_pin = 0;

    for (int cycle = 0; cycle < MAX_STATE_CYCLES; cycle++) {
        if (pcsc_state == FIDO_PCSC_NO_READER) {
            return PAM_IGNORE;
        }

        if (pcsc_state == FIDO_PCSC_READER_WAITING) {
            tried_non_pin = 0;
            char *wait_resp = NULL;
            int wrc = pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &wait_resp, "%s", wait_prompt_str);
            if (wrc != PAM_SUCCESS || wait_resp == NULL) {
                if (wait_resp != NULL) {
                    explicit_bzero(wait_resp, strlen(wait_resp));
                    free(wait_resp);
                }
                return PAM_IGNORE;
            }

            int is_use_password = (strcmp(wait_resp, WAIT_SENTINEL_USE_PASSWORD) == 0);
            int is_card_inserted = (strcmp(wait_resp, WAIT_SENTINEL_CARD_INSERTED) == 0);
            explicit_bzero(wait_resp, strlen(wait_resp));
            free(wait_resp);

            if (is_use_password) {
                return PAM_IGNORE;
            }

            pcsc_state = probe_module_pcsc_state(&opts, 1);
            if (pcsc_state == FIDO_PCSC_NO_READER) {
                return PAM_IGNORE;
            }
            if (pcsc_state == FIDO_PCSC_READER_WAITING) {
                if (is_card_inserted) {
                    continue;
                }
                /* Manual Enter without inserting a card -> fall back to Linux password */
                return PAM_IGNORE;
            }
        }

        /* pcsc_state == FIDO_PCSC_CARD_READY */
        if (has_non_pin && !tried_non_pin) {
            pam_info(pamh, "%s", touch_prompt_for_locale(locale_buf));

            char secret_buf[SECRET_BUF_SIZE];
            int locked = (mlock(secret_buf, sizeof(secret_buf)) == 0);
            memset(secret_buf, 0, sizeof(secret_buf));

            size_t total_read = 0;
            int overflow = 0;
            int exit_code = -1;
            int ran_ok = invoke_keyring_helper(
                &opts,
                user,
                locale_buf,
                1,
                NULL,
                0,
                secret_buf,
                sizeof(secret_buf),
                &total_read,
                &overflow,
                &exit_code
            );

            if (!ran_ok) {
                explicit_bzero(secret_buf, sizeof(secret_buf));
                if (locked) {
                    munlock(secret_buf, sizeof(secret_buf));
                }
                return PAM_IGNORE;
            }

            if (exit_code == HELPER_EXIT_OK) {
                int pam_rc = PAM_IGNORE;
                if (!overflow && total_read > 0 && memchr(secret_buf, '\0', total_read) == NULL) {
                    secret_buf[total_read] = '\0';
                    if (pam_set_item(pamh, PAM_AUTHTOK, secret_buf) == PAM_SUCCESS) {
                        (void)pam_set_data(pamh, PAM_DATA_AUTHED_KEY, (void *)(uintptr_t)1, NULL);
                        pam_rc = PAM_SUCCESS;
                    }
                }
                explicit_bzero(secret_buf, sizeof(secret_buf));
                if (locked) {
                    munlock(secret_buf, sizeof(secret_buf));
                }
                return pam_rc;
            }

            explicit_bzero(secret_buf, sizeof(secret_buf));
            if (locked) {
                munlock(secret_buf, sizeof(secret_buf));
            }

            if (exit_code == HELPER_EXIT_NEED_PIN) {
                tried_non_pin = 1;
                /* Fall through immediately to PIN prompt in this same cycle */
            } else if (exit_code == HELPER_EXIT_CARD_REMOVED) {
                tried_non_pin = 0;
                pcsc_state = probe_module_pcsc_state(&opts, 1);
                if (pcsc_state == FIDO_PCSC_READER_WAITING) {
                    pam_info(pamh, "%s", card_removed_for_locale(locale_buf));
                    continue;
                }
                return PAM_IGNORE;
            } else {
                return PAM_IGNORE;
            }
        }

        char *pin = NULL;
        int prc = pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &pin, "%s", prompt_str);
        if (prc != PAM_SUCCESS || pin == NULL) {
            if (pin != NULL) {
                explicit_bzero(pin, strlen(pin));
                free(pin);
            }
            return PAM_IGNORE;
        }

        size_t pin_len = strlen(pin);
        if (pin_len == 0 || strcmp(pin, PIN_SENTINEL_USE_PASSWORD) == 0) {
            explicit_bzero(pin, pin_len);
            free(pin);
            return PAM_IGNORE;
        }

        if (strcmp(pin, PIN_SENTINEL_CARD_REMOVED) == 0) {
            explicit_bzero(pin, pin_len);
            free(pin);
            tried_non_pin = 0;
            pcsc_state = probe_module_pcsc_state(&opts, 0);
            if (pcsc_state == FIDO_PCSC_NO_READER) {
                return PAM_IGNORE;
            }
            if (pcsc_state == FIDO_PCSC_READER_WAITING) {
                pam_info(pamh, "%s", card_removed_for_locale(locale_buf));
                continue;
            }
            /* FIDO_PCSC_CARD_READY */
            continue;
        }

        char secret_buf[SECRET_BUF_SIZE];
        int locked = (mlock(secret_buf, sizeof(secret_buf)) == 0);
        memset(secret_buf, 0, sizeof(secret_buf));

        size_t total_read = 0;
        int overflow = 0;
        int exit_code = -1;
        int ran_ok = invoke_keyring_helper(
            &opts,
            user,
            locale_buf,
            0,
            pin,
            pin_len,
            secret_buf,
            sizeof(secret_buf),
            &total_read,
            &overflow,
            &exit_code
        );

        explicit_bzero(pin, pin_len);
        free(pin);
        pin = NULL;

        if (!ran_ok) {
            explicit_bzero(secret_buf, sizeof(secret_buf));
            if (locked) {
                munlock(secret_buf, sizeof(secret_buf));
            }
            return PAM_IGNORE;
        }

        int card_removed = 0;
        int pam_rc = PAM_IGNORE;
        if (exit_code == HELPER_EXIT_OK) {
            if (!overflow && total_read > 0 && memchr(secret_buf, '\0', total_read) == NULL) {
                secret_buf[total_read] = '\0';
                if (pam_set_item(pamh, PAM_AUTHTOK, secret_buf) == PAM_SUCCESS) {
                    (void)pam_set_data(pamh, PAM_DATA_AUTHED_KEY, (void *)(uintptr_t)1, NULL);
                    pam_rc = PAM_SUCCESS;
                }
            }
        } else if (exit_code == HELPER_EXIT_WRONG_PIN) {
            secret_buf[total_read] = '\0';
            trim_trailing_newlines(secret_buf, total_read);
            if (secret_buf[0] != '\0') {
                pam_error(pamh, "%s", secret_buf);
            }
            pam_rc = PAM_AUTH_ERR;
        } else if (exit_code == HELPER_EXIT_PIN_BLOCKED) {
            secret_buf[total_read] = '\0';
            trim_trailing_newlines(secret_buf, total_read);
            if (secret_buf[0] != '\0') {
                pam_error(pamh, "%s", secret_buf);
            }
            pam_rc = PAM_IGNORE;
        } else if (exit_code == HELPER_EXIT_CARD_REMOVED) {
            card_removed = 1;
        } else {
            pam_rc = PAM_IGNORE;
        }

        explicit_bzero(secret_buf, sizeof(secret_buf));
        if (locked) {
            munlock(secret_buf, sizeof(secret_buf));
        }

        if (card_removed) {
            tried_non_pin = 0;
            pcsc_state = probe_module_pcsc_state(&opts, 1);
            if (pcsc_state == FIDO_PCSC_READER_WAITING) {
                pam_info(pamh, "%s", card_removed_for_locale(locale_buf));
                continue;
            }
            return PAM_IGNORE;
        }

        return pam_rc;
    }

    return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(
    pam_handle_t *pamh,
    int flags,
    int argc,
    const char **argv
) {
    (void)flags;
    (void)argc;
    (void)argv;

    const void *authed = NULL;
    if (pam_get_data(pamh, PAM_DATA_AUTHED_KEY, &authed) == PAM_SUCCESS && authed != NULL) {
        return PAM_SUCCESS;
    }
    return PAM_IGNORE;
}
