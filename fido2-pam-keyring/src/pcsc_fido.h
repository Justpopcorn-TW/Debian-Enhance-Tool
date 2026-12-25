#ifndef FIDO2_PCSC_FIDO_H
#define FIDO2_PCSC_FIDO_H

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <winscard.h>
#include <wintypes.h>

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

#endif /* FIDO2_PCSC_FIDO_H */
