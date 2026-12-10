CROSS_CC ?= aarch64-unknown-linux-musl-gcc
CFLAGS ?= -Os -static -s -Wall -Wextra

cloak-bridge.aarch64: cloak-bridge.c
	$(CROSS_CC) $(CFLAGS) -o $@ $<

.PHONY: clean
clean:
	rm -f cloak-bridge.aarch64
