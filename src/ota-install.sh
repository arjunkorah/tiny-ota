#!/bin/sh
# ota-install.sh - POSIX-portable (dash / BusyBox ash) signed OTA installer.
#
# Usage:
#   ota-install.sh PACKAGE           verify, backup, install, health check, rollback on failure
#   ota-install.sh --verify PACKAGE  verify signature, manifest, and hashes without modifying target
#   ota-install.sh --recover         boot-time recovery: rollback interrupted install or unconfirmed trials
#   ota-install.sh --confirm         post-boot confirmation: validate services stably, else rollback
#   ota-install.sh --status          show last install result and current firmware version
#
# Exit codes: 0 ok, 1 rejected (no system changes), 2 rolled back, 3 busy/error

ROOT=${OTA_ROOT:-}
SYSTEMCTL=${OTA_SYSTEMCTL:-systemctl}
CONF=$ROOT/etc/tiny-ota
STATE=$ROOT/var/lib/tiny-ota
BACKUPS=${OTA_BACKUPS:-$ROOT/var/backups/tiny-ota}
PUBKEY=${OTA_PUBKEY:-$CONF/ota_pubkey.pem}
HEALTH_SECONDS=${OTA_HEALTH_SECONDS:-15}
KEEP_BACKUPS=${OTA_KEEP_BACKUPS:-3}
MIN_FREE_KB=${OTA_MIN_FREE_KB:-16384}
MAX_PACKAGE_BYTES=${OTA_MAX_BYTES:-268435456}
MAX_FILE_BYTES=${OTA_MAX_FILE_BYTES:-134217728}
MAX_UNPACKED_BYTES=${OTA_MAX_UNPACKED_BYTES:-536870912}

DEFAULT_ALLOWED_PATHS="/opt/app/ /usr/local/bin/ /etc/systemd/system/"
DEFAULT_DENY_PATHS="/etc/tiny-ota/ /usr/local/bin/ota-install.sh /usr/local/bin/ota_daemon /etc/systemd/system/tiny-ota-recover.service /etc/systemd/system/tiny-ota-confirm.service"
DEFAULT_ALLOWED_SERVICES="demo-app tiny-ota-selftest"

conf_val() { sed -n "s/^$1=//p" "$CONF/device.conf" 2>/dev/null | head -n 1; }
THIS_DEVICE=${OTA_DEVICE:-$(conf_val device)}; THIS_DEVICE=${THIS_DEVICE:-generic-arm64}
THIS_PRODUCT=${OTA_PRODUCT:-$(conf_val product)}; THIS_PRODUCT=${THIS_PRODUCT:-1001}

mkdir -p "$STATE" "$BACKUPS" 2>/dev/null
LOG=$STATE/install.log
RESULT=$STATE/last_result.txt

log() { echo "$(date '+%F %T') $*" >> "$LOG"; echo "$*" >&2; }
boot_id() { echo "${OTA_BOOT_ID:-$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)}"; }
kv() { sed -n "s/^$1=//p" "$STATE/pending_confirm" 2>/dev/null | head -n 1; }
current_version() { [ -f "$STATE/current" ] && sed -n 's/^version=//p' "$STATE/current" | head -n 1 || echo 0.0.0; }
ver_num() { echo "$1" | awk -F. '{printf "%.0f", ((($1+0)*1000 + ($2+0))*1000 + ($3+0))*1000 + ($4+0)}'; }
free_dir() { d=$1; while [ ! -d "$d" ] && [ "$d" != / ]; do d=$(dirname "$d"); done; echo "$d"; }
df_line() { ${OTA_DF:-df} -Pk "$(free_dir "$1")" 2>/dev/null | awk 'NR==2 {print $1, $4}'; }

list_or_default() {
    if [ -f "$1" ]; then grep -v '^[[:space:]]*#' "$1" | tr '\n' ' '; else echo "$2"; fi
}
ALLOWED_PATHS=$(list_or_default "$CONF/allowed_paths" "$DEFAULT_ALLOWED_PATHS")
DENY_PATHS=$(list_or_default "$CONF/deny_paths" "$DEFAULT_DENY_PATHS")
ALLOWED_SERVICES=$(list_or_default "$CONF/allowed_services" "$DEFAULT_ALLOWED_SERVICES")

in_list() { for x in $2; do [ "$x" = "$1" ] && return 0; done; return 1; }
opt_get() { for t in $1; do case "$t" in "$2="*) echo "${t#*=}"; return 0 ;; esac; done; return 1; }
payload_src() { if [ "$(opt_get "$2" enc)" = xz ]; then echo "$STAGE/$1.dec"; else echo "$STAGE/$1"; fi; }

payload_name() {
    case "$1" in
        payload/[1-9]*)
            n=${1#payload/}
            case "$n" in *[!0-9]*) return 1 ;; esac
            [ ${#n} -le 6 ]
            ;;
        *) return 1 ;;
    esac
}

path_allowed() {
    case "$1" in /*) ;; *) return 1 ;; esac
    case "$1" in *..*|*[!A-Za-z0-9._/+-]*) return 1 ;; esac
    for d in $DENY_PATHS; do case "$1" in "$d"*) return 1 ;; esac; done
    for a in $ALLOWED_PATHS; do
        case "$a" in
            */) case "$1" in "$a"*) [ "$1" != "$a" ] && return 0 ;; esac ;;
            *) [ "$1" = "$a" ] && return 0 ;;
        esac
    done
    return 1
}

LOCK_MODE=mkdir
lock() {
    if command -v flock >/dev/null 2>&1; then
        exec 9>"$STATE/lock.flock" || exit 3
        flock -n 9 || { log "another install is running: refused"; exit 3; }
        LOCK_MODE=flock
        return 0
    fi
    if ! mkdir "$STATE/lock" 2>/dev/null; then
        old=$(cat "$STATE/lock/pid" 2>/dev/null)
        [ -n "$old" ] || { sleep 1; old=$(cat "$STATE/lock/pid" 2>/dev/null); }
        if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
            log "another install is running (pid $old): refused"; exit 3
        fi
        if [ -d "$STATE/lock.reap" ] && [ -z "$(find "$STATE/lock.reap" -mmin -1 2>/dev/null)" ]; then
            mv "$STATE/lock.reap" "$STATE/lock.reap.dead.$$" 2>/dev/null
            rm -rf "$STATE/lock.reap.dead.$$"
            log "removed stale lock reaper; retry"; exit 3
        fi
        mkdir "$STATE/lock.reap" 2>/dev/null || { log "stale lock cleanup in progress: refused"; exit 3; }
        rm -rf "$STATE/lock"
        mkdir "$STATE/lock" || { rmdir "$STATE/lock.reap" 2>/dev/null; exit 3; }
        echo $$ > "$STATE/lock/pid"
        rmdir "$STATE/lock.reap" 2>/dev/null
        return 0
    fi
    echo $$ > "$STATE/lock/pid"
}
unlock() { [ "$LOCK_MODE" = mkdir ] && rm -rf "$STATE/lock"; return 0; }

STAGE=
PKG=
cleanup_stage() {
    [ -n "$STAGE" ] && rm -rf "$STAGE"
    STAGE=
    [ "${OTA_DELETE_INPUT:-0}" = 1 ] && [ -n "$PKG" ] && [ -f "$PKG" ] && rm -f "$PKG"
    return 0
}

result() {
    [ "${OTA_NO_RESULT:-0}" = 1 ] && { log "RESULT $1: $2 (not recorded)"; return 0; }
    {
        echo "time=$(date '+%F %T')"
        echo "result=$1"
        echo "reason=$2"
        echo "package=${PKG_NAME:-}"
        echo "version=${PKG_VERSION:-}"
    } > "$RESULT"
    log "RESULT $1: $2"
    sync
}

reject() { result REJECTED "$1"; cleanup_stage; unlock; exit 1; }

check_free_before_unpack() {
    set -- $(df_line "$STATE") "$(( ($1 / 1024) * 2 + MIN_FREE_KB ))"
    [ -n "$2" ] && [ "$2" -lt "$3" ] && reject "insufficient free space to stage: need $3 KB, have $2 KB"
    return 0
}

check_free_for_install() {
    : > "$STAGE/space.list"
    while IFS=' ' read -r path mode sum member opts; do
        { [ -e "$ROOT$path" ] || [ -L "$ROOT$path" ]; } && [ "$(opt_get "$opts" if_missing)" = 1 ] && continue
        sz=$(( ( $(wc -c < "$(payload_src "$member" "$opts")") + 1023 ) / 1024 ))
        echo "$(dirname "$ROOT$path") $sz" >> "$STAGE/space.list"
        [ -e "$ROOT$path" ] && echo "$BACKUPS $(( ( $(wc -c < "$ROOT$path") + 1023 ) / 1024 ))" >> "$STAGE/space.list"
    done < "$STAGE/files.list"
    while read -r dir kb; do
        set -- $(df_line "$dir")
        [ -n "$1" ] && echo "$1 $kb $2 $dir"
    done < "$STAGE/space.list" > "$STAGE/space.dev"
    bad=$(awk -v min="$MIN_FREE_KB" '
        { need[$1] += $2; have[$1] = $3; dir[$1] = (dir[$1] == "" ? $4 : dir[$1]) }
        END { for (d in need) if (need[d] + min > have[d]) printf "%s (need %d KB, have %d KB)\n", dir[d], need[d] + min, have[d] }
    ' "$STAGE/space.dev" | head -n 1)
    [ -z "$bad" ] || reject "insufficient free space on $bad"
    return 0
}

SPACE_CHECK=0
verify_package() {
    PKG=$1
    [ -f "$PKG" ] || reject "package file not found"
    size=$(wc -c < "$PKG")
    [ "$size" -le "$MAX_PACKAGE_BYTES" ] || reject "package too large ($size bytes)"
    [ -f "$PUBKEY" ] || reject "missing public key at $PUBKEY"
    [ "$SPACE_CHECK" = 1 ] && check_free_before_unpack "$size"

    STAGE=$STATE/stage
    rm -rf "$STAGE"
    mkdir -p "$STAGE" || reject "cannot create staging directory"
    cp "$PKG" "$STAGE/pkg.ota" 2>/dev/null || reject "cannot copy package into staging"
    PKGCOPY=$STAGE/pkg.ota
    [ "$(wc -c < "$PKGCOPY")" -le "$MAX_PACKAGE_BYTES" ] || reject "package too large"

    names=$(tar -tf "$PKGCOPY" 2>/dev/null) || reject "not a tar archive"
    [ -n "$names" ] || reject "empty package"
    echo "$names" | while IFS= read -r n; do
        case "$n" in
            MANIFEST|MANIFEST.sig|payload/) ;;
            payload/*) payload_name "$n" || exit 1 ;;
            *) exit 1 ;;
        esac
    done || reject "unexpected tar member"
    [ -z "$(echo "$names" | sort | uniq -d)" ] || reject "duplicate tar member"
    tar -tvf "$PKGCOPY" 2>/dev/null | cut -c1 | grep -qv '^[-d]$' && reject "package contains symlink or special file"

    tar -xf "$PKGCOPY" -C "$STAGE" MANIFEST MANIFEST.sig 2>/dev/null || reject "MANIFEST or MANIFEST.sig missing"
    [ -f "$STAGE/MANIFEST" ] && [ -f "$STAGE/MANIFEST.sig" ] && [ ! -L "$STAGE/MANIFEST" ] && [ ! -L "$STAGE/MANIFEST.sig" ] || reject "invalid MANIFEST files"
    openssl dgst -sha256 -verify "$PUBKEY" -signature "$STAGE/MANIFEST.sig" "$STAGE/MANIFEST" >/dev/null 2>&1 || reject "signature verification failed"

    echo "$names" | grep -v '^MANIFEST' | grep -v '^payload/$' > "$STAGE/payload.names"
    if [ -s "$STAGE/payload.names" ]; then
        tar -xf "$PKGCOPY" -C "$STAGE" $(cat "$STAGE/payload.names") 2>/dev/null || reject "cannot extract payloads"
    fi

    PKG_NAME=; PKG_VERSION=; PKG_DEVICE=; PKG_PRODUCT=; PKG_FORMAT=; PKG_MIN=0.0.0; NFILES=0
    : > "$STAGE/files.list"; : > "$STAGE/restart.list"
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            format=*) PKG_FORMAT=${line#format=} ;;
            name=*) PKG_NAME=${line#name=} ;;
            version=*) PKG_VERSION=${line#version=} ;;
            device=*) PKG_DEVICE=${line#device=} ;;
            product=*) PKG_PRODUCT=${line#product=} ;;
            min_version=*) PKG_MIN=${line#min_version=} ;;
            file=*) echo "${line#file=}" >> "$STAGE/files.list"; NFILES=$((NFILES + 1)) ;;
            restart=*) echo "${line#restart=}" >> "$STAGE/restart.list" ;;
            ""|"#"*) ;;
            *) reject "unknown MANIFEST directive: $line" ;;
        esac
    done < "$STAGE/MANIFEST"

    [ "$PKG_FORMAT" = 1 ] || reject "unsupported format '$PKG_FORMAT'"
    case "$PKG_VERSION" in ""|*[!0-9.]*) reject "bad version '$PKG_VERSION'" ;; esac
    case "$PKG_NAME" in ""|*[!A-Za-z0-9._-]*) reject "bad package name" ;; esac
    [ "$PKG_DEVICE" = "$THIS_DEVICE" ] || reject "wrong device '$PKG_DEVICE' (expected '$THIS_DEVICE')"
    [ "$PKG_PRODUCT" = "$THIS_PRODUCT" ] || reject "wrong product '$PKG_PRODUCT' (expected '$THIS_PRODUCT')"
    [ "$(ver_num "$(current_version)")" -ge "$(ver_num "$PKG_MIN")" ] || reject "requires installed version >= $PKG_MIN"
    [ "$NFILES" -ge 1 ] || reject "no payload files declared"

    total_unpacked=0
    while IFS=' ' read -r path mode sum member opts; do
        osz=$(opt_get "$opts" size) || osz=
        if [ -n "$osz" ]; then
            case "$osz" in *[!0-9]*) reject "bad declared size '$osz'" ;; esac
            [ "$osz" -le "$MAX_FILE_BYTES" ] || reject "unpacked file limit exceeded: $path"
            total_unpacked=$((total_unpacked + osz))
        fi
    done < "$STAGE/files.list"
    [ "$total_unpacked" -le "$MAX_UNPACKED_BYTES" ] || reject "total unpacked limit exceeded"
    if [ "$SPACE_CHECK" = 1 ] && [ "$total_unpacked" -gt 0 ]; then
        set -- $(df_line "$STATE") "$(( total_unpacked / 1024 + MIN_FREE_KB ))"
        [ -n "$2" ] && [ "$2" -lt "$3" ] && reject "insufficient free space to decompress payloads"
    fi

    while IFS=' ' read -r path mode sum member opts; do
        path_allowed "$path" || reject "target path not allowed: $path"
        case "$mode" in [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;; *) reject "invalid mode '$mode'" ;; esac
        payload_name "$member" || reject "invalid member name '$member'"
        [ -f "$STAGE/$member" ] || reject "missing member '$member'"
        for t in $opts; do
            case "$t" in
                enc=xz|if_missing=1) ;;
                size=*) ;;
                owner=*) case "${t#owner=}" in [a-z_][a-z0-9_-]*:[a-z_][a-z0-9_-]*) ;; *) reject "invalid owner '$t'" ;; esac ;;
                *) reject "unknown option '$t'" ;;
            esac
        done
        if [ "$(opt_get "$opts" enc)" = xz ]; then
            [ -n "$(opt_get "$opts" size)" ] || reject "xz file missing declared size"
            command -v xz >/dev/null 2>&1 || reject "xz binary unavailable"
            xz -t "$STAGE/$member" >/dev/null 2>&1 || reject "corrupt xz payload for $path"
            osz=$(opt_get "$opts" size)
            xz -dc "$STAGE/$member" 2>/dev/null | head -c $((osz + 1)) > "$STAGE/$member.dec"
            [ "$(wc -c < "$STAGE/$member.dec")" = "$osz" ] || reject "decompressed size mismatch for $path"
            rm -f "$STAGE/$member"
            got=$(sha256sum "$STAGE/$member.dec" | cut -d' ' -f1)
        else
            got=$(sha256sum "$STAGE/$member" | cut -d' ' -f1)
        fi
        [ "$got" = "$sum" ] || reject "sha256 mismatch for $path"
    done < "$STAGE/files.list"

    while IFS= read -r svc; do
        in_list "$svc" "$ALLOWED_SERVICES" || reject "service not allowed: $svc"
    done < "$STAGE/restart.list"
    log "verified $PKG_NAME $PKG_VERSION ($NFILES file(s))"
}

restart_all() {
    [ "${OTA_NO_RESTART:-0}" = 1 ] && return 0
    while IFS= read -r svc; do
        $SYSTEMCTL restart "$svc" >/dev/null 2>&1 || log "restart warning: $svc"
    done < "$1"
}

health_check() {
    [ -s "$STAGE/restart.list" ] || return 0
    i=0
    while :; do
        while IFS= read -r svc; do
            $SYSTEMCTL is-active --quiet "$svc" || { log "health check failed: $svc"; return 1; }
        done < "$STAGE/restart.list"
        i=$((i + 1))
        [ "$i" -ge "$HEALTH_SECONDS" ] && break
        sleep 1
    done
    return 0
}

rollback_from() {
    bd=$1
    log "rolling back from $bd"
    if [ -f "$bd/list" ]; then
        while IFS='|' read -r kind path name; do
            tgt=$ROOT$path
            if [ "$kind" = exists ]; then
                cp -a "$bd/files/$name" "$tgt.ota-restore" && mv -f "$tgt.ota-restore" "$tgt"
            else
                rm -f "$tgt"
            fi
        done < "$bd/list"
    fi
    grep -q '^/etc/systemd/system/' "$bd/list" 2>/dev/null && $SYSTEMCTL daemon-reload >/dev/null 2>&1
    [ -f "$2" ] && restart_all "$2"
}

do_install() {
    SPACE_CHECK=1
    verify_package "$1"
    check_free_for_install
    OLDV=$(current_version)
    OLDNAME=$(sed -n 's/^name=//p' "$STATE/current" 2>/dev/null | head -n 1)
    BD=$BACKUPS/$(date +%Y%m%d-%H%M%S)-v$OLDV-$$
    mkdir -p "$BD/files" || reject "cannot create backup folder"
    : > "$BD/list"
    n=0
    while IFS=' ' read -r path mode sum member opts; do
        n=$((n + 1)); tgt=$ROOT$path
        { [ -e "$tgt" ] || [ -L "$tgt" ]; } && [ "$(opt_get "$opts" if_missing)" = 1 ] && continue
        if [ -e "$tgt" ] || [ -L "$tgt" ]; then
            cp -a "$tgt" "$BD/files/$n" || reject "cannot backup $path"
            echo "exists|$path|$n" >> "$BD/list"
        else
            echo "absent|$path|$n" >> "$BD/list"
        fi
    done < "$STAGE/files.list"
    cp "$STAGE/restart.list" "$BD/restart.list"
    echo "$BD" > "$STATE/installing"
    sync

    fail=
    while IFS=' ' read -r path mode sum member opts; do
        tgt=$ROOT$path
        if { [ -e "$tgt" ] || [ -L "$tgt" ]; } && [ "$(opt_get "$opts" if_missing)" = 1 ]; then continue; fi
        mkdir -p "$(dirname "$tgt")"
        own=$(opt_get "$opts" owner) || own=
        if cp "$(payload_src "$member" "$opts")" "$tgt.ota-new" \
            && { [ ! -e "$tgt" ] || chown "$(stat -c %u:%g "$tgt" 2>/dev/null)" "$tgt.ota-new" 2>/dev/null || [ "$(id -u)" != 0 ]; } \
            && { [ -z "$own" ] || ${OTA_CHOWN:-chown} "$own" "$tgt.ota-new" || [ "$(id -u)" != 0 ]; } \
            && chmod "$mode" "$tgt.ota-new" \
            && mv -f "$tgt.ota-new" "$tgt"; then
            :
        else
            fail="cannot write $path"; break
        fi
    done < "$STAGE/files.list"

    if [ -z "$fail" ]; then
        grep -q '^/etc/systemd/system/' "$STAGE/files.list" && $SYSTEMCTL daemon-reload >/dev/null 2>&1
        restart_all "$STAGE/restart.list"
        health_check || fail="health check failed"
    fi

    if [ -n "$fail" ]; then
        rollback_from "$BD" "$STAGE/restart.list"
        rm -f "$STATE/installing"
        result ROLLED_BACK "$fail"
        cleanup_stage; unlock; exit 2
    fi

    rm -f "$STATE/installing"
    { echo "name=$PKG_NAME"; echo "version=$PKG_VERSION"; echo "time=$(date '+%F %T')"; } > "$STATE/current"
    {
        echo "backup=$BD"
        echo "version=$PKG_VERSION"
        echo "old_name=$OLDNAME"
        echo "old_version=$OLDV"
        echo "installed_boot=$(boot_id)"
        echo "counted_boot="
        echo "boots=0"
    } > "$STATE/pending_confirm"
    { [ -n "$PKGCOPY" ] && mv -f "$PKGCOPY" "$STATE/current.ota" 2>/dev/null; } || cp "$1" "$STATE/current.ota" 2>/dev/null
    sync
    result OK "installed $PKG_NAME $PKG_VERSION"

    ls -1d "$BACKUPS"/*-v* 2>/dev/null | sort -r | tail -n +$((KEEP_BACKUPS + 1)) | while IFS= read -r old; do
        [ "$old" = "$BD" ] || rm -rf "$old"
    done
    cleanup_stage; unlock; exit 0
}

restore_current_record() {
    { echo "name=$(kv old_name)"; echo "version=$(kv old_version)"; echo "time=$(date '+%F %T')"; } > "$STATE/current"
}

do_recover() {
    if [ -f "$STATE/installing" ]; then
        BD=$(cat "$STATE/installing")
        rollback_from "$BD" "$BD/restart.list"
        rm -f "$STATE/installing" "$STATE/pending_confirm"
        rm -rf "$STATE/stage"
        result ROLLED_BACK "interrupted install recovered"
    elif [ -f "$STATE/pending_confirm" ]; then
        inst=$(kv installed_boot); cnt=$(kv counted_boot); boots=$(kv boots); bd=$(kv backup); now=$(boot_id)
        if [ -n "$now" ] && [ "$now" != "$inst" ] && [ "$now" != "$cnt" ]; then
            boots=$((boots + 1))
            sed -e "s/^boots=.*/boots=$boots/" -e "s/^counted_boot=.*/counted_boot=$now/" "$STATE/pending_confirm" > "$STATE/pending_confirm.new" \
                && sync && mv -f "$STATE/pending_confirm.new" "$STATE/pending_confirm"
            if [ "$boots" -gt "${OTA_MAX_TRIAL_BOOTS:-2}" ]; then
                PKG_VERSION=$(kv version)
                rollback_from "$bd" "$bd/restart.list"
                restore_current_record
                result ROLLED_BACK "unconfirmed after $((boots - 1)) boots"
                rm -f "$STATE/pending_confirm"
            fi
        fi
    fi
    unlock; exit 0
}

do_confirm() {
    [ -f "$STATE/pending_confirm" ] || { unlock; exit 0; }
    bd=$(kv backup); ver=$(kv version)
    [ "$(boot_id)" = "$(kv installed_boot)" ] && { unlock; exit 0; }
    step=${OTA_CONFIRM_STEP:-5}; stable=0; waited=0; badsvc=
    while [ "$waited" -lt "${OTA_CONFIRM_SECONDS:-180}" ]; do
        badsvc=
        [ -f "$bd/restart.list" ] && while IFS= read -r svc; do
            $SYSTEMCTL is-active --quiet "$svc" || { badsvc=$svc; break; }
        done < "$bd/restart.list"
        if [ -z "$badsvc" ]; then stable=$((stable + step)); else stable=0; fi
        [ "$stable" -ge "${OTA_CONFIRM_STABLE:-30}" ] && break
        sleep "$step"; waited=$((waited + step))
    done
    if [ "$stable" -ge "${OTA_CONFIRM_STABLE:-30}" ]; then
        log "CONFIRMED $ver"
        echo "confirmed=$(date '+%F %T')" >> "$STATE/current"
        rm -f "$STATE/pending_confirm"
        unlock; exit 0
    fi
    PKG_VERSION=$ver
    rollback_from "$bd" "$bd/restart.list"
    restore_current_record
    result ROLLED_BACK "post-boot confirmation failed (${badsvc:-service down})"
    rm -f "$STATE/pending_confirm"
    unlock; exit 2
}

case "$1" in
    --status)
        cat "$RESULT" 2>/dev/null || echo "no result recorded"
        [ -f "$STATE/current" ] && { echo "--- current:"; cat "$STATE/current"; }
        exit 0
        ;;
    --recover) lock; do_recover ;;
    --confirm) lock; do_confirm ;;
    --verify)
        lock; OTA_NO_RESULT=1; verify_package "$2"
        result VERIFIED "package valid"
        cleanup_stage; unlock; exit 0
        ;;
    "")
        echo "usage: $0 PACKAGE | --verify PACKAGE | --recover | --confirm | --status" >&2
        exit 3
        ;;
    *) lock; do_install "$1" ;;
esac
