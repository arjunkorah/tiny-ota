# tiny-ota

Minimal signed package updater for Embedded Linux (`openssl` ECDSA P-256 + POSIX `sh`).

## Usage

```sh
./tools/ota_pack.py keygen keys/
./tools/ota_pack.py build --key keys/ota_signing_key.pem --out app.ota \
  --name app --version 1.0.0 --device generic-arm64 --product 1001 \
  --file build/app:/opt/app/bin/app:0755
./src/ota-install.sh app.ota
```

Tested under `dash` and BusyBox `ash`/`tar` (`head -n 1`, expanded tar member list).
