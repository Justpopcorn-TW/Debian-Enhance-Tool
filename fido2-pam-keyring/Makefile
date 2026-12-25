CC ?= gcc
CFLAGS ?= -O2 -fPIC -Wall -Wextra -I/usr/include/PCSC
LDFLAGS ?= -shared -Wl,-z,relro,-z,now
BIN_LDFLAGS ?= -Wl,-z,relro,-z,now
LDLIBS ?= -lpam -lpcsclite
WAIT_LDLIBS ?= -lpcsclite

TARGET := pam_fido2_keyring.so
WAIT_TARGET := fido2-card-wait
SRC := src/pam_fido2_keyring.c
WAIT_SRC := src/fido2_card_wait.c
HDR := src/pcsc_fido.h

.PHONY: all clean

all: $(TARGET) $(WAIT_TARGET)

$(TARGET): $(SRC) $(HDR)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRC) $(LDLIBS)

$(WAIT_TARGET): $(WAIT_SRC) $(HDR)
	$(CC) $(CFLAGS) $(BIN_LDFLAGS) -o $@ $(WAIT_SRC) $(WAIT_LDLIBS)

clean:
	rm -f $(TARGET) $(WAIT_TARGET)
