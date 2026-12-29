CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11 -D_POSIX_C_SOURCE=200809L

.PHONY: all check-shell clean

all: build/ota_daemon

build/ota_daemon: src/ota_daemon.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $<

check-shell:
	dash -n src/ota-install.sh

clean:
	rm -rf build
