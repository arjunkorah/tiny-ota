CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11 -D_POSIX_C_SOURCE=200809L

.PHONY: all test check-shell clean

all: build/ota_daemon

build/ota_daemon: src/ota_daemon.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $<

check-shell:
	dash -n src/ota-install.sh
	@if command -v busybox >/dev/null 2>&1; then busybox sh -n src/ota-install.sh; fi

test: all check-shell
	python3 tests/test_ota.py

clean:
	rm -rf build
