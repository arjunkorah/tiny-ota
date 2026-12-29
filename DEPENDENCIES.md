# Dependencies

`tiny-ota` has three parts with different dependency footprints: target device runtime, build host packaging, and local CI tests.

## 1. Target device runtime

### C daemon (`src/ota_daemon.c`)
- Standard C11 / POSIX `libc` only (zero third-party C libraries).
- Cross-compiles directly, e.g.:

```sh
make CC=aarch64-linux-gnu-gcc
```

### Installer (`src/ota-install.sh`)
Runs under either `dash` or BusyBox `ash` (`/bin/sh`), plus:
- **Linux kernel / init:**
  - `/proc/sys/kernel/random/boot_id` (used to distinguish trial reboots)
  - `systemd` (`systemctl daemon-reload`, `systemctl restart`, `systemctl is-active --quiet`) for service restarts and `systemd/tiny-ota-recover.service` / `systemd/tiny-ota-confirm.service`
- **Crypto, hashing, and archives:**
  - `openssl` (`dgst -sha256 -verify`)
  - `tar` with USTAR support (`-tf`, `-tvf`, `-xf`; BusyBox `tar` works without GNU `-T`)
  - `sha256sum`
  - `xz` (`xz -t`, `xz -dc`) — only needed if packages use `--xz` payloads
- **Standard utilities / BusyBox applets:**
  - `awk`, `sed`, `grep`, `find` (supports `-mmin -1`), `sort`, `uniq`, `head`, `tail`, `cut`, `tr`, `wc`
  - `df` (supports `-Pk`), `date`, `dirname`, `cp` (`-a`), `mv`, `rm`, `mkdir`, `rmdir`, `chmod`, `chown`, `stat` (`-c %u:%g`), `sync`, `kill`
  - `flock` (optional: if absent, `ota-install.sh` falls back to `mkdir` + PID/stale-reaper locking)

### Debian / Ubuntu package equivalent (reference)
```sh
apt-get install -y dash openssl tar coreutils xz-utils util-linux systemd
```

### Yocto / Buildroot applet checklist
If trimming BusyBox closely on a custom rootfs, make sure these are enabled:
- `CONFIG_ASH` (or `dash`), `CONFIG_TAR`, `CONFIG_SHA256SUM`, `CONFIG_DF`, `CONFIG_STAT` (with format `%u:%g` or GNU `coreutils`), `CONFIG_FIND` with `-mmin`, and standalone `openssl` + `xz` (BusyBox `unxz` alone does not implement `xz -t` / `xz -dc` flags cleanly without checking).

## 2. Build / signing host (`tools/ota_pack.py`)
- Python 3 (standard library only; no `pip` packages required)
- `openssl` CLI (`ecparam -name prime256v1`, `ec -pubout`, `dgst -sha256 -sign` / `-verify`)

## 3. Running the test suite (`make test`)
- `gcc` / `cc` (C11 compiler)
- `python3`
- `dash`
- `busybox` (optional: `tests/test_ota.py` automatically runs the full suite under `busybox sh` as well when `busybox` is on `PATH`)
- `openssl`, `tar`, `xz`
