#ifndef FIDO2_PCSC_FIDO_H
#define FIDO2_PCSC_FIDO_H

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <winscard.h>
#include <wintypes.h>

#define FIDO_DEFAULT_HIDRAW_SYSFS "/sys/class/hidraw"
#define FIDO_VIRTUAL_BRIDGE_VID   0x9999UL
#define FIDO_VIRTUAL_BRIDGE_PID   0x9999UL
#define FIDO_HID_USAGE_PAGE       0xF1D0U
#define FIDO_HID_USAGE_CTAPHID    0x01U

enum fido_pcsc_state {
    FIDO_PCSC_NO_READER = 0,
    FIDO_PCSC_READER_WAITING = 1,
    FIDO_PCSC_CARD_READY = 2,
};

static inline void fido_sleep_ms(long ms) {
    if (ms <= 0) {
        return;
    }
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    (void)nanosleep(&ts, NULL);
}

/*
 * Parse a USB HID 1.11 §6.2.2.2 report descriptor and verify whether it
 * declares Usage Page 0xF1D0 (FIDO Alliance) paired with Usage 0x01 (CTAPHID).
 */
static inline int fido_parse_hid_report_descriptor_is_fido(const uint8_t *buf, size_t len) {
    if (buf == NULL || len == 0) {
        return 0;
    }

    static const size_t short_size_map[4] = { 0U, 1U, 2U, 4U };
    uint32_t current_usage_page = 0;
    int seen_local_usage_01 = 0;
    size_t i = 0;

    while (i < len) {
        uint8_t prefix = buf[i];
        if (prefix == 0xFEU) {
            /* Long item: 0xFE, bDataSize, bLongItemTag, data[bDataSize] */
            if (i + 3U > len) {
                return 0;
            }
            size_t data_sz = (size_t)buf[i + 1U];
            if (i + 3U + data_sz > len) {
                return 0;
            }
            i += 3U + data_sz;
            continue;
        }

        size_t data_sz = short_size_map[prefix & 0x03U];
        if (i + 1U + data_sz > len) {
            return 0;
        }

        uint8_t b_type = (prefix >> 2) & 0x03U;
        uint8_t b_tag = (prefix >> 4) & 0x0FU;
        uint32_t val = 0;
        for (size_t b = 0; b < data_sz; b++) {
            val |= ((uint32_t)buf[i + 1U + b]) << (8U * b);
        }

        if (b_type == 1U && b_tag == 0U) {
            /* Global item: Usage Page */
            current_usage_page = val;
            if (current_usage_page == FIDO_HID_USAGE_PAGE && seen_local_usage_01) {
                return 1;
            }
        } else if (b_type == 2U && b_tag == 0U) {
            /* Local item: Usage */
            if (data_sz == 4U) {
                uint32_t ext_page = (val >> 16) & 0xFFFFU;
                uint32_t ext_usage = val & 0xFFFFU;
                if (ext_page == FIDO_HID_USAGE_PAGE && ext_usage == FIDO_HID_USAGE_CTAPHID) {
                    return 1;
                }
            } else if (val == FIDO_HID_USAGE_CTAPHID) {
                if (current_usage_page == FIDO_HID_USAGE_PAGE) {
                    return 1;
                }
                seen_local_usage_01 = 1;
            }
        } else if (b_type == 0U) {
            /* Main item resets local item state */
            seen_local_usage_01 = 0;
        }

        i += 1U + data_sz;
    }

    return 0;
}

static inline int fido_is_valid_hidraw_name(const char *name) {
    if (name == NULL || strncmp(name, "hidraw", 6) != 0 || name[6] == '\0') {
        return 0;
    }
    for (size_t i = 6; name[i] != '\0'; i++) {
        if (name[i] < '0' || name[i] > '9') {
            return 0;
        }
    }
    return 1;
}

static inline ssize_t fido_read_small_file(const char *path, uint8_t *buf, size_t max_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }
    size_t total = 0;
    while (total < max_len) {
        ssize_t nr = read(fd, buf + total, max_len - total);
        if (nr < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (nr == 0) {
            break;
        }
        total += (size_t)nr;
    }
    close(fd);
    return (ssize_t)total;
}

static inline int fido_parse_uevent_hid_id(
    const char *uevent_text,
    unsigned long *out_vid,
    unsigned long *out_pid
) {
    const char *p = uevent_text;
    while (*p != '\0') {
        const char *line_end = strchr(p, '\n');
        size_t line_len = (line_end != NULL) ? (size_t)(line_end - p) : strlen(p);
        if (line_len > 7U && strncmp(p, "HID_ID=", 7) == 0) {
            char id_buf[64];
            size_t copy_len = line_len - 7U;
            if (copy_len > 0 && p[7U + copy_len - 1U] == '\r') {
                copy_len--;
            }
            if (copy_len > 0 && copy_len < sizeof(id_buf) &&
                isxdigit((unsigned char)p[7U])) {
                memcpy(id_buf, p + 7U, copy_len);
                id_buf[copy_len] = '\0';

                char *end1 = NULL;
                char *end2 = NULL;
                char *end3 = NULL;
                errno = 0;
                (void)strtoul(id_buf, &end1, 16);
                if (errno == 0 && end1 != id_buf && *end1 == ':' &&
                    isxdigit((unsigned char)end1[1])) {
                    unsigned long vid = strtoul(end1 + 1, &end2, 16);
                    if (errno == 0 && end2 != (end1 + 1) && *end2 == ':' &&
                        isxdigit((unsigned char)end2[1])) {
                        unsigned long pid = strtoul(end2 + 1, &end3, 16);
                        if (errno == 0 && end3 != (end2 + 1) && *end3 == '\0') {
                            *out_vid = vid;
                            *out_pid = pid;
                            return 1;
                        }
                    }
                }
            }
        }
        if (line_end == NULL) {
            break;
        }
        p = line_end + 1;
    }
    return 0;
}

static inline int fido_has_physical_hid_device(const char *hidraw_sysfs) {
    const char *sysfs_dir =
        (hidraw_sysfs != NULL && hidraw_sysfs[0] != '\0') ? hidraw_sysfs : FIDO_DEFAULT_HIDRAW_SYSFS;

    DIR *dir = opendir(sysfs_dir);
    if (dir == NULL) {
        return 0;
    }

    int found = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (!fido_is_valid_hidraw_name(ent->d_name)) {
            continue;
        }

        char uevent_path[PATH_MAX];
        int n = snprintf(
            uevent_path,
            sizeof(uevent_path),
            "%s/%s/device/uevent",
            sysfs_dir,
            ent->d_name
        );
        if (n <= 0 || (size_t)n >= sizeof(uevent_path)) {
            continue;
        }

        uint8_t uevent_buf[4096];
        ssize_t uevent_len = fido_read_small_file(uevent_path, uevent_buf, sizeof(uevent_buf) - 1U);
        if (uevent_len <= 0) {
            continue;
        }
        uevent_buf[uevent_len] = '\0';

        unsigned long vid = 0;
        unsigned long pid = 0;
        if (!fido_parse_uevent_hid_id((const char *)uevent_buf, &vid, &pid)) {
            continue;
        }
        if (vid == FIDO_VIRTUAL_BRIDGE_VID && pid == FIDO_VIRTUAL_BRIDGE_PID) {
            continue;
        }

        char rdesc_path[PATH_MAX];
        n = snprintf(
            rdesc_path,
            sizeof(rdesc_path),
            "%s/%s/device/report_descriptor",
            sysfs_dir,
            ent->d_name
        );
        if (n <= 0 || (size_t)n >= sizeof(rdesc_path)) {
            continue;
        }

        uint8_t rdesc_buf[4096];
        ssize_t rdesc_len = fido_read_small_file(rdesc_path, rdesc_buf, sizeof(rdesc_buf));
        if (rdesc_len <= 0) {
            continue;
        }

        if (fido_parse_hid_report_descriptor_is_fido(rdesc_buf, (size_t)rdesc_len)) {
            found = 1;
            break;
        }
    }

    closedir(dir);
    return found;
}

static inline int fido_is_transient_connect_err(LONG rv) {
    return rv == SCARD_W_UNPOWERED_CARD ||
           rv == SCARD_W_RESET_CARD ||
           rv == SCARD_E_SHARING_VIOLATION ||
           rv == SCARD_E_NO_SMARTCARD ||
           rv == SCARD_E_PROTO_MISMATCH;
}

static inline int fido_reader_has_fido_card(
    SCARDCONTEXT hContext,
    const char *reader,
    int retry_powerup
) {
    static const BYTE select_fido_apdu[] = {
        0x00, 0xA4, 0x04, 0x00, 0x08,
        0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01
    };

    int max_attempts = retry_powerup ? 6 : 1;
    for (int attempt = 0; attempt < max_attempts; attempt++) {
        SCARDHANDLE hCard = 0;
        DWORD dwActiveProtocol = 0;
        LONG rv = SCardConnect(
            hContext,
            reader,
            SCARD_SHARE_SHARED,
            SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
            &hCard,
            &dwActiveProtocol
        );
        if (rv != SCARD_S_SUCCESS) {
            if (retry_powerup && attempt + 1 < max_attempts && fido_is_transient_connect_err(rv)) {
                fido_sleep_ms(100);
                continue;
            }
            return 0;
        }

        const SCARD_IO_REQUEST *pioSendPci =
            (dwActiveProtocol == SCARD_PROTOCOL_T1) ? SCARD_PCI_T1 : SCARD_PCI_T0;
        BYTE recvBuf[258];
        DWORD recvLen = sizeof(recvBuf);
        rv = SCardTransmit(
            hCard,
            pioSendPci,
            select_fido_apdu,
            (DWORD)sizeof(select_fido_apdu),
            NULL,
            recvBuf,
            &recvLen
        );
        SCardDisconnect(hCard, SCARD_LEAVE_CARD);

        if (rv == SCARD_S_SUCCESS && recvLen >= 2) {
            BYTE sw1 = recvBuf[recvLen - 2];
            BYTE sw2 = recvBuf[recvLen - 1];
            if ((sw1 == 0x90 && sw2 == 0x00) || sw1 == 0x61) {
                return 1;
            }
            return 0;
        }

        if (retry_powerup && attempt + 1 < max_attempts &&
            (rv == SCARD_W_RESET_CARD ||
             rv == SCARD_W_UNPOWERED_CARD ||
             rv == SCARD_E_NOT_TRANSACTED)) {
            fido_sleep_ms(100);
            continue;
        }
        return 0;
    }

    return 0;
}

static inline enum fido_pcsc_state fido_probe_pcsc_state(int retry_powerup) {
    SCARDCONTEXT hContext = 0;
    LONG rv = SCardEstablishContext(SCARD_SCOPE_SYSTEM, NULL, NULL, &hContext);
    if (rv != SCARD_S_SUCCESS) {
        return FIDO_PCSC_NO_READER;
    }

    DWORD dwReaders = 0;
    rv = SCardListReaders(hContext, NULL, NULL, &dwReaders);
    if (rv != SCARD_S_SUCCESS || dwReaders == 0 || dwReaders > 65536) {
        SCardReleaseContext(hContext);
        return FIDO_PCSC_NO_READER;
    }

    char *mszReaders = calloc((size_t)dwReaders + 2U, 1U);
    if (mszReaders == NULL) {
        SCardReleaseContext(hContext);
        return FIDO_PCSC_NO_READER;
    }

    rv = SCardListReaders(hContext, NULL, mszReaders, &dwReaders);
    if (rv != SCARD_S_SUCCESS) {
        free(mszReaders);
        SCardReleaseContext(hContext);
        return FIDO_PCSC_NO_READER;
    }

    int active_readers = 0;
    enum fido_pcsc_state result = FIDO_PCSC_NO_READER;

    for (const char *reader = mszReaders; *reader != '\0'; reader += strlen(reader) + 1U) {
        SCARD_READERSTATE state;
        memset(&state, 0, sizeof(state));
        state.szReader = reader;
        state.dwCurrentState = SCARD_STATE_UNAWARE;

        rv = SCardGetStatusChange(hContext, 0, &state, 1);
        if (rv != SCARD_S_SUCCESS) {
            continue;
        }
        if (state.dwEventState & (SCARD_STATE_UNKNOWN | SCARD_STATE_UNAVAILABLE)) {
            continue;
        }

        active_readers++;

        if (!(state.dwEventState & SCARD_STATE_PRESENT)) {
            continue;
        }
        if (state.dwEventState & SCARD_STATE_MUTE) {
            continue;
        }

        if (fido_reader_has_fido_card(hContext, reader, retry_powerup)) {
            result = FIDO_PCSC_CARD_READY;
            break;
        }
    }

    if (result != FIDO_PCSC_CARD_READY && active_readers > 0) {
        result = FIDO_PCSC_READER_WAITING;
    }

    free(mszReaders);
    SCardReleaseContext(hContext);
    return result;
}

static inline enum fido_pcsc_state fido_probe_device_state(
    int retry_powerup,
    const char *hidraw_sysfs
) {
    if (fido_has_physical_hid_device(hidraw_sysfs)) {
        return FIDO_PCSC_CARD_READY;
    }
    return fido_probe_pcsc_state(retry_powerup);
}

#endif /* FIDO2_PCSC_FIDO_H */
