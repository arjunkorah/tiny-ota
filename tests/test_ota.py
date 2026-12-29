#!/usr/bin/env python3
"""Integration tests for tiny-ota (ota_pack.py, ota-install.sh, ota_daemon)."""
import io
import lzma
import os
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT_DIR, "tools", "ota_pack.py")
INSTALL = os.path.join(ROOT_DIR, "src", "ota-install.sh")
DAEMON = os.path.join(ROOT_DIR, "build", "ota_daemon")

fails = 0
def check(name, cond, detail=""):
    global fails
    if not cond:
        fails += 1
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({detail})" if not cond and detail else ""))


def retar(pkg, mutate):
    with tarfile.open(pkg) as tf:
        items = {m.name: tf.extractfile(m).read() for m in tf.getmembers() if m.isfile()}
    mutate(items)
    out = pkg + ".mod"
    with tarfile.open(out, "w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in items.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return out


def run_suite(shell_bin):
    W = tempfile.mkdtemp(prefix="tinyota_")
    R = os.path.join(W, "root")
    F = os.path.join(W, "fake")
    K = os.path.join(W, "keys")
    K2 = os.path.join(W, "otherkeys")
    os.makedirs(F)
    os.makedirs(os.path.join(R, "etc", "tiny-ota"))

    subprocess.run([sys.executable, PACK, "keygen", K], check=True, capture_output=True)
    subprocess.run([sys.executable, PACK, "keygen", K2], check=True, capture_output=True)
    shutil.copy(os.path.join(K, "ota_pubkey.pem"), os.path.join(R, "etc", "tiny-ota", "ota_pubkey.pem"))

    TGT = "/opt/app/service.sh"
    open(os.path.join(F, "systemctl"), "w").write(
        '#!/bin/sh\n'
        'case "$1" in\n'
        '  restart) if sh "%s%s" --check 2>/dev/null; then rm -f "%s/down_$2"; else touch "%s/down_$2"; fi ;;\n'
        '  is-active) shift; [ "$1" = "--quiet" ] && shift; [ ! -e "%s/down_$1" ] ;;\n'
        'esac\n' % (R, TGT, F, F, F)
    )
    os.chmod(os.path.join(F, "systemctl"), 0o755)

    def env(extra=None):
        e = dict(os.environ, OTA_ROOT=R, OTA_SYSTEMCTL=os.path.join(F, "systemctl"), OTA_HEALTH_SECONDS="1")
        if extra:
            e.update(extra)
        return e

    def build_pkg(name, ver, content, target=TGT, key=None, extra=()):
        src = os.path.join(W, f"src_{name}_{ver}_{len(os.listdir(W))}")
        out = os.path.join(W, f"{name}_{ver}.ota")
        open(src, "wb").write(content)
        cmd = [
            sys.executable, PACK, "build",
            "--key", key or os.path.join(K, "ota_signing_key.pem"),
            "--out", out, "--name", name, "--version", ver,
            "--device", "generic-arm64", "--product", "1001",
            "--file", f"{src}:{target}:0755", "--restart", "demo-app",
        ] + list(extra)
        subprocess.run(cmd, check=True, capture_output=True)
        return out

    def run_inst(*args, extra=None):
        return subprocess.run([shell_bin, INSTALL, *args], capture_output=True, text=True, env=env(extra))

    def res():
        p = os.path.join(R, "var/lib/tiny-ota/last_result.txt")
        if not os.path.exists(p):
            return {}
        return dict(l.split("=", 1) for l in open(p).read().splitlines() if "=" in l)

    GOOD = b'#!/bin/sh\n[ "$1" = "--check" ] && exit 0\n'
    BAD = b'#!/bin/sh\n[ "$1" = "--check" ] && exit 1\n'

    p1 = build_pkg("app", "1.0.0", GOOD)
    r = run_inst(p1)
    check(f"[{shell_bin}] good install succeeds", r.returncode == 0 and res().get("result") == "OK", r.stderr)

    p2 = build_pkg("app", "1.1.0", GOOD + b"# xz\n", extra=["--xz", TGT])
    r = run_inst(p2)
    check(f"[{shell_bin}] xz payload installs cleanly", r.returncode == 0 and open(R + TGT, "rb").read().endswith(b"# xz\n"))

    pb = build_pkg("app", "2.0.0", BAD)
    r = run_inst(pb)
    check(f"[{shell_bin}] failing health check rolls back", r.returncode == 2 and res().get("result") == "ROLLED_BACK" and open(R + TGT, "rb").read().endswith(b"# xz\n"))

    tamper = retar(p1, lambda m: m.__setitem__("MANIFEST", m["MANIFEST"].replace(b"1.0.0", b"9.9.9")))
    r = run_inst(tamper)
    check(f"[{shell_bin}] tampered manifest rejected", r.returncode == 1 and "signature" in res().get("reason", ""))

    r = run_inst(build_pkg("app", "1.2.0", GOOD, key=os.path.join(K2, "ota_signing_key.pem")))
    check(f"[{shell_bin}] untrusted signing key rejected", r.returncode == 1)

    r = run_inst(build_pkg("app", "1.2.1", GOOD, target="/etc/passwd"))
    check(f"[{shell_bin}] disallowed target path rejected", r.returncode == 1)

    r = run_inst(retar(p2, lambda m: m.__setitem__("payload/1", lzma.compress(b"short"))))
    check(f"[{shell_bin}] xz size mismatch bomb guard rejected", r.returncode == 1 and "size mismatch" in res().get("reason", ""))

    # Symlink member in tar
    sym_pkg = os.path.join(W, "sym.ota")
    shutil.copy(p1, sym_pkg)
    with tarfile.open(sym_pkg, "a") as tf:
        ti = tarfile.TarInfo("payload/9")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    r = run_inst(sym_pkg)
    check(f"[{shell_bin}] symlink tar member rejected", r.returncode == 1 and "symlink" in res().get("reason", ""))

    # Trial boot: confirm after reboot & rollback after max unconfirmed boots
    r = run_inst(build_pkg("app", "3.0.0", GOOD), extra={"OTA_BOOT_ID": "B1"})
    r2 = run_inst("--recover", extra={"OTA_BOOT_ID": "B2"})
    r3 = run_inst("--confirm", extra={"OTA_BOOT_ID": "B2", "OTA_CONFIRM_STEP": "1", "OTA_CONFIRM_STABLE": "1", "OTA_CONFIRM_SECONDS": "3"})
    check(f"[{shell_bin}] trial boot confirm succeeds", r.returncode == 0 and r2.returncode == 0 and r3.returncode == 0 and not os.path.exists(os.path.join(R, "var/lib/tiny-ota/pending_confirm")))

    run_inst(build_pkg("app", "3.1.0", GOOD + b"# v3.1\n"), extra={"OTA_BOOT_ID": "C1"})
    for b in ("C2", "C3", "C4"):
        run_inst("--recover", extra={"OTA_BOOT_ID": b})
    check(f"[{shell_bin}] unconfirmed firmware auto-rolls back", res().get("result") == "ROLLED_BACK" and not open(R + TGT, "rb").read().endswith(b"# v3.1\n"))

    shutil.rmtree(W, ignore_errors=True)


def test_daemon():
    W = tempfile.mkdtemp(prefix="otad_")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()

    hook = os.path.join(W, "hook.sh")
    open(hook, "w").write(f'#!/bin/sh\necho "$1" > "{W}/called"\n')
    os.chmod(hook, 0o755)

    p = subprocess.Popen([DAEMON, "--port", str(port), "--dir", os.path.join(W, "in"), "--installer", hook, "--once"])
    time.sleep(0.15)
    payload = b"HELLO-OTA-PAYLOAD" * 64
    hdr = struct.pack(">III", 0x4F544131, len(payload), zlib.crc32(payload) & 0xFFFFFFFF)
    c = socket.create_connection(("127.0.0.1", port), timeout=3)
    c.sendall(hdr + payload)
    ack = c.recv(1)
    c.close()
    p.wait(timeout=3)
    time.sleep(0.15)
    check("ota_daemon stores file and triggers installer", ack == b"\x06" and os.path.exists(os.path.join(W, "called")) and open(os.path.join(W, "in/incoming.ota"), "rb").read() == payload)
    shutil.rmtree(W, ignore_errors=True)


if __name__ == "__main__":
    run_suite("dash")
    if shutil.which("busybox"):
        W_bb = tempfile.mkdtemp(prefix="bb_")
        bb_sh = os.path.join(W_bb, "sh")
        open(bb_sh, "w").write('#!/bin/sh\nexec busybox sh "$@"\n')
        os.chmod(bb_sh, 0o755)
        run_suite(bb_sh)
        shutil.rmtree(W_bb, ignore_errors=True)
    test_daemon()
    print(f"\nRESULT: {'ALL PASSED' if fails == 0 else f'{fails} FAILED'}")
    sys.exit(1 if fails else 0)
