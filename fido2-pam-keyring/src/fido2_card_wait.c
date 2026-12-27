#define _GNU_SOURCE

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <time.h>
#include <unistd.h>

#include "pcsc_fido.h"

#define EXIT_CARD_READY   0
#define EXIT_CARD_REMOVED 0
#define EXIT_ERROR        1
#define EXIT_NO_READER    2
#define EXIT_TIMEOUT      3

#define MAX_WATCH_READERS 32
#define MAX_READER_NAME   256
#define WAIT_SLICE_MS     250

static const char *PNP_READER_NAME = "\\\\?PnP?\\Notification";
static volatile sig_atomic_t g_stop = 0;

static void handle_stop_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static int drain_inotify_events(int inotify_fd, uint32_t *out_mask) {
    if (out_mask != NULL) {
        *out_mask = 0;
    }
    if (inotify_fd < 0) {
        return 0;
    }

    int count = 0;
    uint8_t buf[2048] __attribute__((aligned(__alignof__(struct inotify_event))));
    while (1) {
        ssize_t nr = read(inotify_fd, buf, sizeof(buf));
        if (nr <= 0) {
            break;
        }
        size_t off = 0;
        while (off + sizeof(struct inotify_event) <= (size_t)nr) {
            const struct inotify_event *ev = (const struct inotify_event *)(buf + off);
            if (ev->len > (size_t)nr - off - sizeof(struct inotify_event)) {
                break;
            }
            if (out_mask != NULL) {
                *out_mask |= ev->mask;
            }
            count++;
            off += sizeof(struct inotify_event) + ev->len;
        }
    }
    return count;
}

static int check_hid_ready_with_settle(int inotify_fd, const char *sysfs_dir) {
    uint32_t mask = 0;
    int events = drain_inotify_events(inotify_fd, &mask);
    if (fido_has_physical_hid_device(sysfs_dir)) {
        return 1;
    }
    if (events > 0 && (mask & (IN_CREATE | IN_MOVED_TO | IN_ATTRIB))) {
        /* Allow ~100ms for sysfs device/uevent and device/report_descriptor to settle */
        for (int retry = 0; retry < 5 && !g_stop; retry++) {
            fido_sleep_ms(25);
            (void)drain_inotify_events(inotify_fd, NULL);
            if (fido_has_physical_hid_device(sysfs_dir)) {
                return 1;
            }
        }
    }
    return 0;
}

static int wait_for_fido_card(int timeout_secs, const char *hidraw_sysfs) {
    const char *sysfs_dir =
        (hidraw_sysfs != NULL && hidraw_sysfs[0] != '\0') ? hidraw_sysfs : FIDO_DEFAULT_HIDRAW_SYSFS;

    if (fido_has_physical_hid_device(sysfs_dir)) {
        return EXIT_CARD_READY;
    }

    int64_t deadline = (timeout_secs > 0) ? (now_ms() + (int64_t)timeout_secs * 1000) : 0;

    int inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_fd >= 0) {
        (void)inotify_add_watch(inotify_fd, sysfs_dir, IN_CREATE | IN_MOVED_TO | IN_ATTRIB);
    }

    if (check_hid_ready_with_settle(inotify_fd, sysfs_dir)) {
        if (inotify_fd >= 0) {
            close(inotify_fd);
        }
        return EXIT_CARD_READY;
    }

    SCARDCONTEXT hContext = 0;
    LONG rv = SCardEstablishContext(SCARD_SCOPE_SYSTEM, NULL, NULL, &hContext);
    if (rv != SCARD_S_SUCCESS) {
        int ready = check_hid_ready_with_settle(inotify_fd, sysfs_dir);
        if (inotify_fd >= 0) {
            close(inotify_fd);
        }
        return ready ? EXIT_CARD_READY : EXIT_NO_READER;
    }

    int exit_code = EXIT_ERROR;

    while (!g_stop) {
        if (check_hid_ready_with_settle(inotify_fd, sysfs_dir)) {
            exit_code = EXIT_CARD_READY;
            break;
        }

        if (deadline > 0 && now_ms() >= deadline) {
            exit_code = EXIT_TIMEOUT;
            break;
        }

        DWORD dwReaders = 0;
        rv = SCardListReaders(hContext, NULL, NULL, &dwReaders);
        if (rv != SCARD_S_SUCCESS || dwReaders == 0 || dwReaders > 65536) {
            exit_code = check_hid_ready_with_settle(inotify_fd, sysfs_dir)
                ? EXIT_CARD_READY
                : EXIT_NO_READER;
            break;
        }

        char *mszReaders = calloc((size_t)dwReaders + 2U, 1U);
        if (mszReaders == NULL) {
            exit_code = EXIT_ERROR;
            break;
        }

        rv = SCardListReaders(hContext, NULL, mszReaders, &dwReaders);
        if (rv != SCARD_S_SUCCESS) {
            free(mszReaders);
            exit_code = check_hid_ready_with_settle(inotify_fd, sysfs_dir)
                ? EXIT_CARD_READY
                : EXIT_NO_READER;
            break;
        }

        SCARD_READERSTATE states[MAX_WATCH_READERS + 1];
        memset(states, 0, sizeof(states));
        DWORD reader_count = 0;

        for (const char *r = mszReaders;
             *r != '\0' && reader_count < MAX_WATCH_READERS;
             r += strlen(r) + 1U) {
            states[reader_count].szReader = r;
            states[reader_count].dwCurrentState = SCARD_STATE_UNAWARE;
            reader_count++;
        }

        if (reader_count == 0) {
            free(mszReaders);
            exit_code = check_hid_ready_with_settle(inotify_fd, sysfs_dir)
                ? EXIT_CARD_READY
                : EXIT_NO_READER;
            break;
        }

        DWORD pnp_index = reader_count;
        states[pnp_index].szReader = PNP_READER_NAME;
        states[pnp_index].dwCurrentState = SCARD_STATE_UNAWARE;
        DWORD total_states = reader_count + 1;

        rv = SCardGetStatusChange(hContext, 0, states, total_states);
        if (rv != SCARD_S_SUCCESS) {
            /* Fallback without PnP pseudo-reader if unsupported */
            total_states = reader_count;
            pnp_index = (DWORD)-1;
            rv = SCardGetStatusChange(hContext, 0, states, total_states);
        }
        if (rv != SCARD_S_SUCCESS) {
            free(mszReaders);
            exit_code = check_hid_ready_with_settle(inotify_fd, sysfs_dir)
                ? EXIT_CARD_READY
                : EXIT_NO_READER;
            break;
        }

        int active_readers = 0;
        int card_found = 0;
        for (DWORD i = 0; i < reader_count; i++) {
            DWORD ev = states[i].dwEventState;
            states[i].dwCurrentState = ev & ~SCARD_STATE_CHANGED;
            if (ev & (SCARD_STATE_UNKNOWN | SCARD_STATE_UNAVAILABLE)) {
                continue;
            }
            active_readers++;
            if ((ev & SCARD_STATE_PRESENT) && !(ev & SCARD_STATE_MUTE)) {
                if (fido_reader_has_fido_card(hContext, states[i].szReader, 1)) {
                    card_found = 1;
                    break;
                }
            }
        }

        if (!card_found && check_hid_ready_with_settle(inotify_fd, sysfs_dir)) {
            card_found = 1;
        }

        if (card_found) {
            free(mszReaders);
            exit_code = EXIT_CARD_READY;
            break;
        }

        if (active_readers == 0) {
            free(mszReaders);
            exit_code = EXIT_NO_READER;
            break;
        }

        if (pnp_index != (DWORD)-1) {
            states[pnp_index].dwCurrentState =
                states[pnp_index].dwEventState & ~SCARD_STATE_CHANGED;
        }

        int need_reenum = 0;
        int idle_ticks = 0;
        while (!g_stop && !need_reenum) {
            if (check_hid_ready_with_settle(inotify_fd, sysfs_dir)) {
                card_found = 1;
                exit_code = EXIT_CARD_READY;
                break;
            }

            DWORD wait_ms = WAIT_SLICE_MS;
            if (deadline > 0) {
                int64_t rem = deadline - now_ms();
                if (rem <= 0) {
                    exit_code = EXIT_TIMEOUT;
                    break;
                }
                if (rem < (int64_t)wait_ms) {
                    wait_ms = (DWORD)rem;
                }
            }

            rv = SCardGetStatusChange(hContext, wait_ms, states, total_states);
            if (check_hid_ready_with_settle(inotify_fd, sysfs_dir)) {
                card_found = 1;
                exit_code = EXIT_CARD_READY;
                break;
            }

            if (rv == SCARD_E_TIMEOUT) {
                idle_ticks++;
                if (idle_ticks >= 8) {
                    idle_ticks = 0;
                    DWORD check_len = 0;
                    LONG lrv = SCardListReaders(hContext, NULL, NULL, &check_len);
                    if (lrv != SCARD_S_SUCCESS || check_len == 0) {
                        exit_code = EXIT_NO_READER;
                        break;
                    }
                    if (check_len != dwReaders) {
                        need_reenum = 1;
                    }
                }
                continue;
            }
            if (rv == SCARD_E_CANCELLED ||
                rv == SCARD_E_NO_SERVICE ||
                rv == SCARD_E_SERVICE_STOPPED ||
                rv == SCARD_E_NO_READERS_AVAILABLE) {
                exit_code = EXIT_NO_READER;
                break;
            }
            if (rv != SCARD_S_SUCCESS) {
                need_reenum = 1;
                break;
            }

            idle_ticks = 0;
            if (pnp_index != (DWORD)-1 &&
                (states[pnp_index].dwEventState & SCARD_STATE_CHANGED)) {
                need_reenum = 1;
                break;
            }

            for (DWORD i = 0; i < reader_count; i++) {
                DWORD prev = states[i].dwCurrentState;
                DWORD ev = states[i].dwEventState;
                states[i].dwCurrentState = ev & ~SCARD_STATE_CHANGED;

                if (ev & (SCARD_STATE_UNKNOWN | SCARD_STATE_UNAVAILABLE)) {
                    need_reenum = 1;
                    break;
                }

                int was_present = (prev & SCARD_STATE_PRESENT) != 0;
                int now_present = (ev & SCARD_STATE_PRESENT) != 0;
                int changed = (ev & SCARD_STATE_CHANGED) != 0;

                if (now_present && !(ev & SCARD_STATE_MUTE) && (!was_present || changed)) {
                    if (fido_reader_has_fido_card(hContext, states[i].szReader, 1)) {
                        card_found = 1;
                        break;
                    }
                }
            }

            if (card_found) {
                exit_code = EXIT_CARD_READY;
                break;
            }
        }

        free(mszReaders);
        if (card_found || exit_code == EXIT_NO_READER || exit_code == EXIT_TIMEOUT) {
            break;
        }
    }

    if (inotify_fd >= 0) {
        close(inotify_fd);
    }
    SCardReleaseContext(hContext);
    return exit_code;
}

static int is_in_reader_list(
    char names[][MAX_READER_NAME],
    int count,
    const char *reader
) {
    for (int i = 0; i < count; i++) {
        if (strcmp(names[i], reader) == 0) {
            return 1;
        }
    }
    return 0;
}

static int save_tracked_readers(
    const SCARD_READERSTATE *states,
    const uint8_t *tracked,
    DWORD reader_count,
    char out[][MAX_READER_NAME]
) {
    int count = 0;
    for (DWORD i = 0; i < reader_count && count < MAX_WATCH_READERS; i++) {
        if (!tracked[i]) {
            continue;
        }
        snprintf(out[count], MAX_READER_NAME, "%s", states[i].szReader);
        count++;
    }
    return count;
}

static int watch_for_fido_card_removal(int timeout_secs, const char *hidraw_sysfs) {
    const char *sysfs_dir =
        (hidraw_sysfs != NULL && hidraw_sysfs[0] != '\0') ? hidraw_sysfs : FIDO_DEFAULT_HIDRAW_SYSFS;

    int64_t deadline = (timeout_secs > 0) ? (now_ms() + (int64_t)timeout_secs * 1000) : 0;

    int inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_fd >= 0) {
        (void)inotify_add_watch(
            inotify_fd,
            sysfs_dir,
            IN_DELETE | IN_MOVED_FROM | IN_CREATE | IN_MOVED_TO | IN_ATTRIB
        );
    }

    SCARDCONTEXT hContext = 0;
    int has_pcsc_ctx =
        (SCardEstablishContext(SCARD_SCOPE_SYSTEM, NULL, NULL, &hContext) == SCARD_S_SUCCESS);

    int exit_code = EXIT_ERROR;
    int finished = 0;
    char prev_tracked[MAX_WATCH_READERS][MAX_READER_NAME];
    int prev_tracked_count = 0;

    while (!g_stop && !finished) {
        if (deadline > 0 && now_ms() >= deadline) {
            exit_code = EXIT_TIMEOUT;
            break;
        }

        (void)drain_inotify_events(inotify_fd, NULL);
        int hid_present = fido_has_physical_hid_device(sysfs_dir);

        if (!has_pcsc_ctx) {
            has_pcsc_ctx =
                (SCardEstablishContext(SCARD_SCOPE_SYSTEM, NULL, NULL, &hContext) == SCARD_S_SUCCESS);
        }

        char *mszReaders = NULL;
        DWORD dwReaders = 0;
        SCARD_READERSTATE states[MAX_WATCH_READERS + 1];
        memset(states, 0, sizeof(states));
        DWORD reader_count = 0;
        DWORD pnp_index = (DWORD)-1;
        DWORD total_states = 0;
        int active_readers = 0;
        int tracked_count = 0;
        uint8_t tracked[MAX_WATCH_READERS];
        memset(tracked, 0, sizeof(tracked));

        if (has_pcsc_ctx) {
            LONG rv = SCardListReaders(hContext, NULL, NULL, &dwReaders);
            if (rv == SCARD_E_NO_SERVICE ||
                rv == SCARD_E_SERVICE_STOPPED ||
                rv == SCARD_E_INVALID_HANDLE) {
                SCardReleaseContext(hContext);
                hContext = 0;
                has_pcsc_ctx = 0;
            } else if (rv == SCARD_S_SUCCESS && dwReaders > 0 && dwReaders <= 65536) {
                mszReaders = calloc((size_t)dwReaders + 2U, 1U);
                if (mszReaders == NULL) {
                    exit_code = EXIT_ERROR;
                    break;
                }
                rv = SCardListReaders(hContext, NULL, mszReaders, &dwReaders);
                if (rv == SCARD_S_SUCCESS) {
                    for (const char *r = mszReaders;
                         *r != '\0' && reader_count < MAX_WATCH_READERS;
                         r += strlen(r) + 1U) {
                        states[reader_count].szReader = r;
                        states[reader_count].dwCurrentState = SCARD_STATE_UNAWARE;
                        reader_count++;
                    }
                }
            }

            if (reader_count > 0) {
                pnp_index = reader_count;
                states[pnp_index].szReader = PNP_READER_NAME;
                states[pnp_index].dwCurrentState = SCARD_STATE_UNAWARE;
                total_states = reader_count + 1;

                LONG rv = SCardGetStatusChange(hContext, 0, states, total_states);
                if (rv != SCARD_S_SUCCESS) {
                    total_states = reader_count;
                    pnp_index = (DWORD)-1;
                    rv = SCardGetStatusChange(hContext, 0, states, total_states);
                }

                if (rv == SCARD_S_SUCCESS) {
                    for (DWORD i = 0; i < reader_count; i++) {
                        DWORD ev = states[i].dwEventState;
                        states[i].dwCurrentState = ev & ~SCARD_STATE_CHANGED;
                        if (ev & (SCARD_STATE_UNKNOWN | SCARD_STATE_UNAVAILABLE)) {
                            continue;
                        }
                        active_readers++;
                        if ((ev & SCARD_STATE_PRESENT) && !(ev & SCARD_STATE_MUTE)) {
                            if (prev_tracked_count > 0 &&
                                is_in_reader_list(prev_tracked, prev_tracked_count, states[i].szReader)) {
                                tracked[i] = 1;
                                tracked_count++;
                            }
                        }
                    }

                    if (tracked_count == 0 && active_readers > 0) {
                        for (DWORD i = 0; i < reader_count; i++) {
                            DWORD ev = states[i].dwEventState;
                            if (ev & (SCARD_STATE_UNKNOWN | SCARD_STATE_UNAVAILABLE)) {
                                continue;
                            }
                            if ((ev & SCARD_STATE_PRESENT) && !(ev & SCARD_STATE_MUTE)) {
                                if (fido_reader_has_fido_card(hContext, states[i].szReader, 1)) {
                                    tracked[i] = 1;
                                    tracked_count++;
                                }
                            }
                        }
                        /* If a card is physically seated (e.g. transiently busy/unpowered right after
                         * a wrong-PIN helper disconnect), track present reader(s) rather than falsely
                         * reporting card removal. */
                        if (tracked_count == 0) {
                            for (DWORD i = 0; i < reader_count; i++) {
                                DWORD ev = states[i].dwEventState;
                                if (ev & (SCARD_STATE_UNKNOWN | SCARD_STATE_UNAVAILABLE)) {
                                    continue;
                                }
                                if ((ev & SCARD_STATE_PRESENT) && !(ev & SCARD_STATE_MUTE)) {
                                    tracked[i] = 1;
                                    tracked_count++;
                                }
                            }
                        }
                    }
                } else {
                    reader_count = 0;
                    active_readers = 0;
                    tracked_count = 0;
                }
            }
        }

        hid_present = fido_has_physical_hid_device(sysfs_dir);
        if (tracked_count == 0 && !hid_present) {
            free(mszReaders);
            exit_code = (active_readers > 0) ? EXIT_CARD_REMOVED : EXIT_NO_READER;
            finished = 1;
            break;
        }

        if (tracked_count == 0 && hid_present) {
            /* Only physical USB-HID FIDO2 passkey(s) are present (even with 0 PC/SC readers). */
            free(mszReaders);
            mszReaders = NULL;

            int hid_ticks = 0;
            while (!g_stop) {
                int wait_ms = WAIT_SLICE_MS;
                if (deadline > 0) {
                    int64_t rem = deadline - now_ms();
                    if (rem <= 0) {
                        exit_code = EXIT_TIMEOUT;
                        finished = 1;
                        break;
                    }
                    if (rem < (int64_t)wait_ms) {
                        wait_ms = (int)rem;
                    }
                }

                if (inotify_fd >= 0) {
                    struct pollfd pfd;
                    pfd.fd = inotify_fd;
                    pfd.events = POLLIN;
                    pfd.revents = 0;
                    int pr = poll(&pfd, 1, wait_ms);
                    if (pr < 0 && errno == EINTR) {
                        continue;
                    }
                    (void)drain_inotify_events(inotify_fd, NULL);
                } else {
                    fido_sleep_ms(wait_ms);
                }

                if (!fido_has_physical_hid_device(sysfs_dir)) {
                    /* Re-enumerate in outer loop to check active_readers & any newly inserted card */
                    prev_tracked_count = 0;
                    break;
                }

                hid_ticks++;
                if (has_pcsc_ctx && hid_ticks >= 4) {
                    /* Periodically re-check PC/SC readers in case a smartcard was also inserted */
                    break;
                }
            }
            continue;
        }

        if (pnp_index != (DWORD)-1) {
            states[pnp_index].dwCurrentState =
                states[pnp_index].dwEventState & ~SCARD_STATE_CHANGED;
        }

        int need_reenum = 0;
        int idle_ticks = 0;
        while (!g_stop && !need_reenum) {
            DWORD wait_ms = WAIT_SLICE_MS;
            if (deadline > 0) {
                int64_t rem = deadline - now_ms();
                if (rem <= 0) {
                    exit_code = EXIT_TIMEOUT;
                    finished = 1;
                    break;
                }
                if (rem < (int64_t)wait_ms) {
                    wait_ms = (DWORD)rem;
                }
            }

            LONG rv = SCardGetStatusChange(hContext, wait_ms, states, total_states);
            (void)drain_inotify_events(inotify_fd, NULL);

            if (rv == SCARD_E_TIMEOUT) {
                idle_ticks++;
                if (idle_ticks >= 8) {
                    idle_ticks = 0;
                    DWORD check_len = 0;
                    LONG lrv = SCardListReaders(hContext, NULL, NULL, &check_len);
                    if (lrv != SCARD_S_SUCCESS || check_len == 0) {
                        if (fido_has_physical_hid_device(sysfs_dir)) {
                            prev_tracked_count = 0;
                            need_reenum = 1;
                            break;
                        }
                        exit_code = EXIT_NO_READER;
                        finished = 1;
                        break;
                    }
                    if (check_len != dwReaders) {
                        prev_tracked_count = save_tracked_readers(
                            states, tracked, reader_count, prev_tracked
                        );
                        need_reenum = 1;
                    }
                }
                continue;
            }
            if (rv == SCARD_E_CANCELLED ||
                rv == SCARD_E_NO_SERVICE ||
                rv == SCARD_E_SERVICE_STOPPED ||
                rv == SCARD_E_NO_READERS_AVAILABLE) {
                if (rv == SCARD_E_NO_SERVICE || rv == SCARD_E_SERVICE_STOPPED) {
                    SCardReleaseContext(hContext);
                    hContext = 0;
                    has_pcsc_ctx = 0;
                }
                if (fido_has_physical_hid_device(sysfs_dir)) {
                    prev_tracked_count = 0;
                    need_reenum = 1;
                    break;
                }
                exit_code = EXIT_NO_READER;
                finished = 1;
                break;
            }
            if (rv != SCARD_S_SUCCESS) {
                prev_tracked_count = save_tracked_readers(
                    states, tracked, reader_count, prev_tracked
                );
                need_reenum = 1;
                break;
            }

            idle_ticks = 0;
            if (pnp_index != (DWORD)-1 &&
                (states[pnp_index].dwEventState & SCARD_STATE_CHANGED)) {
                need_reenum = 1;
            }

            for (DWORD i = 0; i < reader_count; i++) {
                DWORD ev = states[i].dwEventState;
                states[i].dwCurrentState = ev & ~SCARD_STATE_CHANGED;

                if (ev & (SCARD_STATE_UNKNOWN | SCARD_STATE_UNAVAILABLE)) {
                    if (tracked[i]) {
                        tracked[i] = 0;
                        tracked_count--;
                    }
                    need_reenum = 1;
                    continue;
                }

                if (tracked[i]) {
                    int still_present = (ev & SCARD_STATE_PRESENT) != 0 &&
                                        (ev & SCARD_STATE_MUTE) == 0;
                    if (!still_present) {
                        tracked[i] = 0;
                        tracked_count--;
                    }
                }
            }

            if (tracked_count == 0) {
                prev_tracked_count = 0;
                need_reenum = 1;
                break;
            }

            if (need_reenum) {
                prev_tracked_count = save_tracked_readers(
                    states, tracked, reader_count, prev_tracked
                );
                break;
            }
        }

        free(mszReaders);
    }

    if (inotify_fd >= 0) {
        close(inotify_fd);
    }
    if (has_pcsc_ctx) {
        SCardReleaseContext(hContext);
    }
    return exit_code;
}

int main(int argc, char **argv) {
    int timeout_secs = 0;
    int check_only = 0;
    int watch_remove = 0;
    const char *hidraw_sysfs = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--check-only") == 0) {
            check_only = 1;
        } else if (strcmp(argv[i], "--watch-remove") == 0) {
            watch_remove = 1;
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            char *endp = NULL;
            long val = strtol(argv[++i], &endp, 10);
            if (endp == NULL || *endp != '\0' || val < 0 || val > 86400) {
                return EXIT_ERROR;
            }
            timeout_secs = (int)val;
        } else if (strcmp(argv[i], "--hidraw-sysfs") == 0 && i + 1 < argc) {
            const char *p = argv[++i];
            if (p[0] != '/') {
                return EXIT_ERROR;
            }
            hidraw_sysfs = p;
        } else {
            return EXIT_ERROR;
        }
    }

    if (check_only && watch_remove) {
        return EXIT_ERROR;
    }

    if (check_only) {
        enum fido_pcsc_state st = fido_probe_device_state(0, hidraw_sysfs);
        if (st == FIDO_PCSC_CARD_READY) {
            return EXIT_CARD_READY;
        }
        if (st == FIDO_PCSC_READER_WAITING) {
            return 1;
        }
        return EXIT_NO_READER;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_stop_signal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    if (watch_remove) {
        return watch_for_fido_card_removal(timeout_secs, hidraw_sysfs);
    }

    return wait_for_fido_card(timeout_secs, hidraw_sysfs);
}
