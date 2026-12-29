# tiny-ota

Signed package updater for small Linux targets (`openssl` ECDSA P-256 + POSIX `sh` + C11 TCP daemon).

## Build daemon

```sh
make
./build/ota_daemon --port 5050 --installer /usr/local/bin/ota-install.sh
```

## Installer usage

```sh
ota-install.sh app-2.0.1.ota
ota-install.sh --verify app-2.0.1.ota
ota-install.sh --status
```
