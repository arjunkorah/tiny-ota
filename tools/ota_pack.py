#!/usr/bin/env python3
"""ota_pack.py - Build, sign, inspect, and verify .ota firmware bundles.

Bundle layout (USTAR tar):
  MANIFEST
  MANIFEST.sig   (ECDSA P-256 SHA-256 signature over MANIFEST)
  payload/1 .. N (raw or xz-compressed files)
"""
import argparse
import hashlib
import io
import lzma
import os
import re
import subprocess
import sys
import tarfile
import tempfile

ALLOWED_PATH_RE = re.compile(r"^/[A-Za-z0-9._/+-]+$")
ALLOWED_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
ALLOWED_VER_RE = re.compile(r"^\d+\.\d+\.\d+(\.\d+)?$")
ALLOWED_SVC_RE = re.compile(r"^[A-Za-z0-9@._-]+$")
ALLOWED_OWNER_RE = re.compile(r"^[a-z_][a-z0-9_-]*:[a-z_][a-z0-9_-]*$")


def run_openssl(args, check=True):
    return subprocess.run(["openssl"] + args, capture_output=True, text=True, check=check)


def cmd_keygen(args):
    os.makedirs(args.out_dir, exist_ok=True)
    priv = os.path.join(args.out_dir, "ota_signing_key.pem")
    pub = os.path.join(args.out_dir, "ota_pubkey.pem")
    run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", priv])
    os.chmod(priv, 0o600)
    run_openssl(["ec", "-in", priv, "-pubout", "-out", pub])
    print(f"Generated ECDSA P-256 keypair in {args.out_dir}")


def parse_file_spec(spec):
    # src:target[:mode]
    parts = spec.split(":")
    if len(parts) not in (2, 3):
        raise ValueError(f"Invalid --file spec '{spec}', expected SRC:TARGET[:MODE]")
    src, target = parts[0], parts[1]
    mode = parts[2] if len(parts) == 3 else ("0755" if os.access(src, os.X_OK) else "0644")
    if not os.path.isfile(src) or os.path.islink(src):
        raise ValueError(f"Source file must be a regular file (not symlink): {src}")
    if ".." in target or not ALLOWED_PATH_RE.match(target):
        raise ValueError(f"Invalid target path: {target}")
    if not re.match(r"^0?[0-7]{3}$", mode):
        raise ValueError(f"Invalid octal mode '{mode}' for {target}")
    return src, target, mode.zfill(4) if len(mode) == 3 else mode


def cmd_build(args):
    if not ALLOWED_NAME_RE.match(args.name):
        raise SystemExit(f"Invalid package name: {args.name}")
    if not ALLOWED_VER_RE.match(args.version):
        raise SystemExit(f"Invalid version '{args.version}', expected M.m.p[.b]")
    if args.min_version and not ALLOWED_VER_RE.match(args.min_version):
        raise SystemExit(f"Invalid min-version '{args.min_version}'")
    if not ALLOWED_NAME_RE.match(args.device):
        raise SystemExit(f"Invalid device identifier: {args.device}")
    if not args.file:
        raise SystemExit("At least one --file SRC:TARGET[:MODE] is required")

    xz_set = set(args.xz or [])
    if_missing_set = set(args.if_missing or [])
    owner_map = {}
    for spec in args.owner or []:
        tgt, _, own = spec.partition("=")
        if not tgt or not ALLOWED_OWNER_RE.match(own):
            raise SystemExit(f"Invalid --owner spec: {spec}")
        owner_map[tgt] = own

    lines = [
        "format=1",
        f"name={args.name}",
        f"version={args.version}",
        f"device={args.device}",
        f"product={args.product}",
    ]
    if args.min_version:
        lines.append(f"min_version={args.min_version}")

    payloads = []
    seen_targets = set()
    for idx, fspec in enumerate(args.file, start=1):
        src, target, mode = parse_file_spec(fspec)
        if target in seen_targets:
            raise SystemExit(f"Duplicate target path: {target}")
        seen_targets.add(target)
        raw = open(src, "rb").read()
        sha = hashlib.sha256(raw).hexdigest()
        member = f"payload/{idx}"
        opts = []
        if target in xz_set:
            blob = lzma.compress(raw, format=lzma.FORMAT_XZ)
            opts.append("enc=xz")
            opts.append(f"size={len(raw)}")
        else:
            blob = raw
        if target in if_missing_set:
            opts.append("if_missing=1")
        if target in owner_map:
            opts.append(f"owner={owner_map[target]}")
        opt_str = (" " + " ".join(opts)) if opts else ""
        lines.append(f"file={target} {mode} {sha} {member}{opt_str}")
        payloads.append((member, blob))

    for svc in args.restart or []:
        if not ALLOWED_SVC_RE.match(svc):
            raise SystemExit(f"Invalid service name: {svc}")
        lines.append(f"restart={svc}")

    manifest_bytes = ("\n".join(lines) + "\n").encode("utf-8")

    with tempfile.TemporaryDirectory() as tmp:
        mpath = os.path.join(tmp, "MANIFEST")
        spath = os.path.join(tmp, "MANIFEST.sig")
        with open(mpath, "wb") as f:
            f.write(manifest_bytes)
        run_openssl(["dgst", "-sha256", "-sign", args.key, "-out", spath, mpath])
        sig_bytes = open(spath, "rb").read()

    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)
    with tarfile.open(args.out, "w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data, mode in [
            ("MANIFEST", manifest_bytes, 0o644),
            ("MANIFEST.sig", sig_bytes, 0o644),
        ] + [(m, b, 0o644) for m, b in payloads]:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(data))

    print(f"Built {args.out} ({len(payloads)} file(s), version {args.version})")


def cmd_show(args):
    with tarfile.open(args.package, "r") as tf:
        m = tf.extractfile("MANIFEST")
        if m is None:
            raise SystemExit("MANIFEST missing")
        sys.stdout.write(m.read().decode("utf-8"))


def cmd_verify(args):
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(args.package, "r") as tf:
            members = tf.getmembers()
            names = [m.name for m in members]
            if len(names) != len(set(names)):
                raise SystemExit("Duplicate tar members")
            for m in members:
                if not (m.isfile() or m.isdir()):
                    raise SystemExit(f"Disallowed tar member type: {m.name}")
                if m.name not in ("MANIFEST", "MANIFEST.sig", "payload") and not re.match(
                    r"^payload/[1-9][0-9]{0,5}$", m.name
                ):
                    raise SystemExit(f"Unexpected tar member: {m.name}")
            manifest = tf.extractfile("MANIFEST").read()
            sig = tf.extractfile("MANIFEST.sig").read()
            mpath = os.path.join(tmp, "MANIFEST")
            spath = os.path.join(tmp, "MANIFEST.sig")
            open(mpath, "wb").write(manifest)
            open(spath, "wb").write(sig)
            r = run_openssl(["dgst", "-sha256", "-verify", args.pub, "-signature", spath, mpath], check=False)
            if r.returncode != 0:
                raise SystemExit("Signature verification failed")
            for line in manifest.decode("utf-8").splitlines():
                if not line.startswith("file="):
                    continue
                parts = line[5:].split()
                target, _mode, want_sha, member = parts[:4]
                opts = dict(p.split("=", 1) for p in parts[4:] if "=" in p)
                raw = tf.extractfile(member).read()
                if opts.get("enc") == "xz":
                    raw = lzma.decompress(raw)
                    if str(len(raw)) != opts.get("size"):
                        raise SystemExit(f"Size mismatch for {target}")
                got_sha = hashlib.sha256(raw).hexdigest()
                if got_sha != want_sha:
                    raise SystemExit(f"SHA-256 mismatch for {target}")
    print("Signature OK and all payload digests verified")


def main():
    ap = argparse.ArgumentParser(description="Build and verify signed .ota bundles")
    sub = ap.add_subparsers(dest="cmd", required=True)

    kg = sub.add_parser("keygen", help="Generate ECDSA P-256 signing keypair")
    kg.add_argument("out_dir")
    kg.set_defaults(func=cmd_keygen)

    bd = sub.add_parser("build", help="Build and sign an .ota bundle")
    bd.add_argument("--key", required=True)
    bd.add_argument("--out", required=True)
    bd.add_argument("--name", required=True)
    bd.add_argument("--version", required=True)
    bd.add_argument("--device", required=True)
    bd.add_argument("--product", type=int, required=True)
    bd.add_argument("--min-version")
    bd.add_argument("--file", action="append", help="SRC:TARGET[:MODE]")
    bd.add_argument("--xz", action="append", default=[], help="Target path to xz-compress")
    bd.add_argument("--if-missing", action="append", default=[], help="Install target only if absent")
    bd.add_argument("--owner", action="append", default=[], help="TARGET=user:group")
    bd.add_argument("--restart", action="append", default=[], help="Systemd unit to restart")
    bd.set_defaults(func=cmd_build)

    sh = sub.add_parser("show", help="Print package MANIFEST")
    sh.add_argument("package")
    sh.set_defaults(func=cmd_show)

    vf = sub.add_parser("verify", help="Verify signature and payload digests")
    vf.add_argument("--pub", required=True)
    vf.add_argument("package")
    vf.set_defaults(func=cmd_verify)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
