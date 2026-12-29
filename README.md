# tiny-ota

Signed package updater for small Linux targets. Uses `openssl` (ECDSA P-256) for manifest verification, plain POSIX `sh` for the device installer, and a small C11 TCP framing daemon (`ota_daemon`).

## Layout

- `tools/ota_pack.py` — keygen, tar bundle builder/signer, inspect, verify
- `src/ota-install.sh` — installer, `--verify`, `--recover`, `--confirm`, `--status`
- `src/ota_daemon.c` — loopback TCP receiver (`OTA1` header + CRC32 + `statvfs` check)
- `systemd/` — boot recovery and post-boot confirmation units

## Example

Build a keypair and signed bundle on the host:

```sh
./tools/ota_pack.py keygen keys/
./tools/ota_pack.py build \
  --key keys/ota_signing_key.pem \
  --out app-2.0.1.ota \
  --name app --version 2.0.1 \
  --device demo-board --product 1001 \
  --file build/app:/opt/app/bin/app:0755 \
  --xz /opt/app/bin/app \
  --restart demo-app
```

Install or inspect on the target:

```sh
ota-install.sh app-2.0.1.ota
ota-install.sh --status
```

Exit codes: `0` ok, `1` rejected before modifying target files, `2` rolled back after failure, `3` lock busy or bad arguments.

## Design notes & caveats

- `MANIFEST` and `MANIFEST.sig` are extracted into staging first; payloads are only unpacked after signature verification and member type/name checks pass (`tar -tvf` rejects symlinks and special files).
- Payload extraction avoids GNU `tar -T` because BusyBox 1.30.1 `tar` omits `-T`; validated `payload/*` names are expanded directly instead.
- Compressed `.xz` members are capped with `head -c $((size + 1))` and checked against both declared uncompressed bytes and SHA-256 so corrupted or padded streams fail before hitting target directories.
- Tested under both `dash` and BusyBox `ash` via `make test`.

## Tested targets

| Target | Kernel / Userland | What was verified |
| --- | --- | --- |
| `x86_64` Linux host | `dash`, BusyBox `ash`, OpenSSL 3.x, `gcc` | Full 21-test suite (`make test`) including `ota_daemon` |
| `aarch64` embedded board | Linux 6.12 `PREEMPT_RT`, BusyBox v1.37.0, OpenSSL 3.5.7, GNU tar 1.35, `xz` | Cross-compiled `ota_daemon` end-to-end TCP install + 20 installer checks (`/bin/sh` and `busybox sh`) |
| `armv7l` embedded board (i.MX6UL) | Linux 4.1.38, BusyBox v1.24.1 (`sh`/`tar`/`stat`/`find`/`awk`/`flock`), OpenSSL 1.0.2j (no `xz`) | 10 installer checks (caught and fixed `head -1` -> `head -n 1`, clean rejection without `xz`, rollback, trial boot) |
