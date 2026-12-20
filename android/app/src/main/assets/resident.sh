#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0
# Installed only by the independent Root switch. All input paths and the
# program digest come from the APK. No profile data is evaluated as shell.
set -u
umask 077
PATH=/system/bin:/system/xbin
export PATH
pkg=__PACKAGE__
apk_version=__VERSION_CODE__
case "$pkg" in org.ruleproxy.android|org.ruleproxy.android.debug) ;; *) exit 1 ;; esac
base="/data/adb/$pkg.resident"
pdns_file="$base/private_dns.orig"
entry="/data/adb/service.d/$pkg.sh"
flag="/data/user_de/0/$pkg/no_backup/root-generation"
permit="/data/user_de/0/$pkg/no_backup/root-enabled"
owner="RuleProxy independent root v1 $pkg"
[ "$(id -u)" = 0 ] || exit 1
action=${1:-status}

flush_dns() {
    for net in $(dumpsys dnsresolver 2>/dev/null | awk '
        /^[[:space:]]*[Nn]et[Ii][Dd][[:space:]]*:[[:space:]]*[0-9]+([[:space:]]|$)/ {
            sub(/^[^:]*:[[:space:]]*/, "")
            if ($1 > 0 && $1 <= 65535 && !seen[$1]++) print $1
        }'); do
        case "$net" in ''|*[!0-9]*) continue ;; esac
        # IDnsResolver.flushNetworkCache(netId) only. Legacy network-DNS
        # clearing commands can erase the configured servers themselves.
        service call dnsresolver 11 i32 "$net" >/dev/null 2>&1 || true
    done
}

disable_opportunistic_dns() {
    cur=$(settings get global private_dns_mode 2>/dev/null || true)
    case "$cur" in
        hostname|off) ;;
        *)
            [ -f "$pdns_file" ] || printf '%s\n' "$cur" > "$pdns_file"
            settings put global private_dns_mode off >/dev/null 2>&1 || true
            ;;
    esac
}

restore_opportunistic_dns() {
    [ -f "$pdns_file" ] || return 0
    orig=$(cat "$pdns_file" 2>/dev/null || true)
    rm -f "$pdns_file"
    [ "$(settings get global private_dns_mode 2>/dev/null || true)" = off ] || return 0
    if [ -z "$orig" ] || [ "$orig" = null ]; then
        settings delete global private_dns_mode >/dev/null 2>&1 || true
    else
        settings put global private_dns_mode "$orig" >/dev/null 2>&1 || true
    fi
}

fail() { echo "$1"; exit 1; }
safe_slot() {
    case "$1" in *[!a-f0-9]*|'') return 1 ;; esac
    [ "${#1}" = 32 ]
}
read_slot() {
    id=$(cat "$base/$1" 2>/dev/null) || return 1
    safe_slot "$id" || return 1
    [ -d "$base/$id" ] && [ ! -L "$base/$id" ]
}
atomic() {
    printf '%s\n' "$2" >"$base/.$1.$$" && mv -f "$base/.$1.$$" "$base/$1"
}
entry_owned() {
    [ ! -L "$entry" ] && { [ ! -e "$entry" ] ||
        { [ -f "$entry" ] && [ "$(sed -n '2p' "$entry")" = "# $owner" ]; }; }
}
# Credentials remain in mode-0600 files beneath a root-only directory.
# The DE generation is a revocable switch, with no credentials or app list.
allowed() {
    [ ! -e "$base/stopped" ] && authorized
}
authorized() {
    [ -f "$permit" ] && [ ! -L "$permit" ] || return 1
    read_slot current && [ -f "$flag" ] && [ ! -L "$flag" ] &&
        [ "$(cat "$flag")" = "$id" ] &&
        [ "$(stat -c %u "$flag")" = "$(cat "$base/$id/uid")" ] || return 1
    # Fail closed after uninstall, data reset or UID reuse, even for a single
    # selected package in a longer allow list.
    awk 'NR==FNR {want[$1]=$2; next}
        $1 in want && $2==want[$1] {delete want[$1]}
        END {for (n in want) exit 1}' "$base/$id/apps" /data/system/packages.list
}
busy() { grep -q '[[:space:]]@asteriskd[.]control$' /proc/net/unix; }
ours() {
    read_slot active || return 1
    d="$base/$id"
    pid=$(cat "$base/pid" 2>/dev/null) || return 1
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$d/asteriskd" ] || return 1
    snapshot=$("$d/asteriskd" status 2>/dev/null) || return 1
    case "$snapshot" in
        *'"owner":"asteriskmeta"'*'"supervisorPid":'"$pid,"*) return 0 ;;
        *) return 1 ;;
    esac
}
running() {
    ours || return 1
    case "$snapshot" in *'"phase":"running"'*) return 0 ;; *) return 1 ;; esac
}
tun_free() {
    [ ! -e /sys/class/net/rp0 ] || return 1
    for family in 4 6; do
        rules=$(ip -"$family" rule show) || return 1
        echo "$rules" | awk -F: '$1+0>=8879 && $1+0<=8889 {exit 1}' || return 1
        [ -z "$(ip -"$family" route show table 28879 2>/dev/null)" ] || return 1
    done
    ! iptables -t nat -S mihomo-output >/dev/null 2>&1
}
# Android mksh sets close-on-exec on descriptors above 2. Pass a duplicated
# standard descriptor to toybox flock, keeping the same open file in mksh.
monitor_active() { ! flock -n 1 >"$base/watch.lock"; }
# Older supervisors have no readiness marker. New generations are not
# usable until their own DNS setup has completed, including after a crash.
ready_for_apps() {
    running && { [ ! -e "$d/require-ready" ] ||
        [ "$(cat "$d/dns-ready" 2>/dev/null)" = "$pid" ]; }
}
report() {
    if ready_for_apps; then
        # A published update can coexist with an older, still-live slot.
        # Only the running slot identifies the actual rules in use.
        if [ ! -f "$d/apk-version" ] || [ -L "$d/apk-version" ] ||
            [ "$(cat "$d/apk-version")" != "$apk_version" ]; then
            echo RP_OLD_RUNTIME
        fi
        echo RP_RUNNING
        cat "$d/control"
    elif monitor_active; then
        echo RP_STARTING
    elif [ -e "$base/stopped" ]; then
        echo RP_STOPPED
    elif [ -f "$base/failure" ]; then
        cat "$base/failure"
    elif busy; then
        echo RP_BUSY
    else
        echo RP_IDLE
    fi
}
reject() { atomic failure "$1"; exit 1; }

# No background polling once asteriskd is ready. wait(1) immediately reports
# supervisor exit. Never retry denied permissions, failed admission or a
# conflicting route. Only a previously working generation is recoverable.
watch_session() {
    exec 9>"$base/watch.lock"
    flock -n 1 >&9 || exit 0
    # The app can withdraw its grant even if su was revoked later. App data
    # removal also deletes this flag. No periodic package or filesystem scan.
    [ -f "$permit" ] || exit 0
    command -v inotifyd >/dev/null || reject RP_FILES
    inotifyd "$base/manager.sh" "$permit:DMw" </dev/null 9>&- &
    observer=$!
    cleanup_watch() {
        if [ "$(readlink "/proc/$observer/exe" 2>/dev/null)" = "$(readlink -f /system/bin/inotifyd)" ]; then
            kill -TERM "$observer" 2>/dev/null
        fi
        restore_opportunistic_dns
        flush_dns
    }
    trap cleanup_watch EXIT
    backoff=1
    while allowed; do
        generation=$id
        slot="$base/$generation"
        busy && reject RP_BUSY
        mode=$(cat "$slot/mode")
        if [ "$mode" = TUN ] && ! tun_free; then reject RP_CONFLICT; fi
        (cd "$slot" && sha256sum -c checksums >/dev/null) || reject RP_FILES
        [ ! -e "$base/stopped" ] && [ -f "$permit" ] || exit 0
        rm -f "$slot/dns-ready" || reject RP_FILES
        atomic active "$generation" || reject RP_FILES
        : > "$slot/asteriskd.log"
        "$slot/asteriskd" "$1" --config "$slot/daemon.json" < /dev/null >"$slot/launcher.log" 2>&1 9>&- &
        child=$!
        atomic pid "$child" || exit 1
        ready=no
        for n in $(seq 1 125); do
            [ -e "/proc/$child/exe" ] || break
            if running && [ "$pid" = "$child" ]; then
                disable_opportunistic_dns
                flush_dns
                printf '%s\n' "$pid" >"$slot/dns-ready.tmp" &&
                    mv -f "$slot/dns-ready.tmp" "$slot/dns-ready" || break
                ready=yes
                break
            fi
            [ ! -f "$base/stopped" ] || break
            sleep .2
        done
        if [ "$ready" != yes ] || [ -e "$base/stopped" ]; then
            if ours && [ "$pid" = "$child" ]; then "$slot/asteriskd" shutdown >/dev/null
            elif [ "$(readlink "/proc/$child/exe")" = "$slot/asteriskd" ]; then kill -TERM "$child"
            fi
        fi
        since=$(date +%s)
        wait "$child"
        rm -f "$base/pid"
        flush_dns
        [ ! -e "$base/stopped" ] || exit 0
        [ "$ready" = yes ] || reject RP_SPAWN
        [ $(( $(date +%s) - since )) -lt 60 ] || backoff=1
        # The supervisor has released its resources. No control of foreign
        # processes, and no restart after an explicit stop during backoff.
        n=0
        while [ "$n" -lt "$backoff" ]; do
            [ ! -e "$base/stopped" ] || exit 0
            sleep 1
            n=$((n+1))
        done
        backoff=$((backoff*2))
        [ "$backoff" -le 60 ] || backoff=60
    done
}

publish() {
    slot="$base/$2"
    src=$3
    libs=$4
    boot=$5
    safe_slot "$2" && [ ! -e "$slot" ] || fail RP_FILES
    [ ! -L /data/adb/service.d ] && entry_owned || fail RP_FILES
    case "$boot" in yes|no|enable) ;; *) fail RP_FILES ;; esac
    # Stage privately and validate both the manager and the complete file set
    # before replacing the single pointer used on the next launch.
    mkdir "$slot" || fail RP_FILES
    (
        # This subshell is the left side of ||, where errexit alone cannot
        # reliably stop a partially staged publication.
        cd "$slot" || exit 1
        cp "$src/manager.sh" manager.sh || exit 1
        printf '%s  manager.sh\n' "$6" | sha256sum -c - >/dev/null || exit 1
        for binary in asteriskd mihomo; do
            cp "$libs/lib$binary.so" "$binary" && chmod 700 "$binary" || exit 1
        done
        for item in uid apps mode daemon.json config.yaml control; do
            [ -f "$src/$item" ] && [ ! -L "$src/$item" ] || exit 1
            cp "$src/$item" "$item" && chmod 600 "$item" || exit 1
        done
        for item in geoip.dat geosite.dat country.mmdb GeoLite2-ASN.mmdb; do
            [ -f "$7/$item" ] && [ ! -L "$7/$item" ] || exit 1
            cp "$7/$item" "$item" || exit 1
        done
        grep -qxE 'TUN|TPROXY' mode || exit 1
        printf '%s\n' "$apk_version" > apk-version || exit 1
        : > require-ready || exit 1
        sha256sum config.yaml daemon.json control uid apps mode apk-version asteriskd mihomo \
            geoip.dat geosite.dat country.mmdb GeoLite2-ASN.mmdb > checksums || exit 1
        chmod 700 manager.sh || exit 1
        mv -f manager.sh "$base/manager.sh"
    ) || { rm -rf "$slot"; fail RP_FILES; }
    if [ "$boot" = no ]; then
        rm -f "$entry" || fail RP_FILES
    else
        mkdir -p /data/adb/service.d || fail RP_FILES
        temp="/data/adb/service.d/.$pkg.$$"
        printf '%s\n' '#!/system/bin/sh' "# $owner" \
            "exec /system/bin/sh '$base/manager.sh' boot" >"$temp" &&
            chmod 700 "$temp" && mv -f "$temp" "$entry" || fail RP_FILES
    fi
    atomic current "$2" || fail RP_FILES
    if [ "$boot" = enable ]; then rm -f "$base/stopped" "$base/failure"; fi
    # A live process owns its previous generation until it exits.
    active=$(cat "$base/active" 2>/dev/null)
    for path in "$base"/*; do
        old=${path##*/}
        safe_slot "$old" && [ "$old" != "$2" ] && [ "$old" != "$active" ] || continue
        [ ! -L "$path" ] && rm -rf "$path"
    done
    echo RP_PUBLISHED
}
shutdown_session() {
    atomic stopped manual || fail RP_FILES
    # Shutdown requires both an exact executable and the supervisor's own
    # root-only socket snapshot. A different Asterisk client is left alone.
    if ours; then "$d/asteriskd" shutdown >/dev/null 2>&1; fi
    for n in $(seq 1 150); do
        monitor_active || break
        sleep .2
    done
    if monitor_active || ours; then fail RP_UNCONFIRMED; fi
    if read_slot active && [ "$(cat "$base/$id/mode")" = TUN ] && ! tun_free; then
        fail RP_UNCONFIRMED
    fi
    restore_opportunistic_dns
    flush_dns
    rm -f "$base/failure"
    echo RP_STOPPED
}

[ ! -L /data/adb ] && [ ! -L "$base" ] || fail RP_FILES
if [ ! -d "$base" ]; then
    case "$action" in
        publish)
            mkdir -p /data/adb && mkdir "$base" && chmod 700 "$base" &&
                printf '%s\n' "$owner" >"$base/owner" || fail RP_FILES ;;
        status|stop) echo RP_IDLE; exit 0 ;;
        remove) [ ! -e "$entry" ] || fail RP_FILES; echo RP_REMOVED; exit 0 ;;
        *) fail RP_FILES ;;
    esac
fi
[ "$(stat -c %u "$base")" = 0 ] && [ "$(cat "$base/owner")" = "$owner" ] || fail RP_FILES
case "$action" in
    w)
        # Closing the existing permit writable is a notification only. No
        # data or arguments from the app are interpreted, and a withdrawn
        # grant cannot start a session or cause any other root action.
        [ "${2:-}" = "$permit" ] && [ -f "$permit" ] && [ ! -L "$permit" ] &&
            [ ! -e "$base/stopped" ] && ready_for_apps &&
            [ "$(cat "$d/mode")" = TPROXY ] && flush_dns
        exit 0 ;;
    *D*|*M*|x)
        # inotifyd receives the event and path. Only a withdrawal of this
        # exact permission can request a graceful stop, never a start.
        [ "${2:-}" = "$permit" ] && [ ! -e "$permit" ] || exit 0
        atomic stopped withdrawn || exit 1
        if ours; then "$d/asteriskd" shutdown >/dev/null 2>&1; fi
        exit 0 ;;
    watch) watch_session "$2"; exit $? ;;
    status) report; exit 0 ;;
    boot)
        # Both Magisk and KernelSU/APatch run service.d asynchronously. Wait
        # only for the system package registry. Never open credential storage.
        for n in $(seq 1 120); do
            [ "$(getprop sys.boot_completed)" != 1 ] || break
            sleep 1
        done
        [ "$(getprop sys.boot_completed)" = 1 ] || exit 0 ;;
esac
exec 8>"$base/control.lock"
flock -x 1 >&8 || fail RP_FILES
case "$action" in
    publish) publish "$@" ;;
    stop) shutdown_session ;;
    remove)
        entry_owned && [ ! -L /data/adb/service.d ] || fail RP_FILES
        shutdown_session
        rm -f "$entry" && rm -rf "$base" || fail RP_FILES
        echo RP_REMOVED ;;
    start|boot)
        if [ "$action" = boot ]; then
            [ -f "$entry" ] && entry_owned && allowed || exit 0
        else
            authorized || fail RP_CHANGED
        fi
        if monitor_active || running; then report; exit 0; fi
        busy && fail RP_BUSY
        rm -f "$base/failure"
        if [ "$action" = start ]; then rm -f "$base/stopped"; fi
        setsid /system/bin/sh "$base/manager.sh" watch "$action" \
            </dev/null >"$base/watch.log" 2>&1 8>&- &
        # Release control immediately so Stop can interrupt startup.
        exec 8>&-
        [ "$action" = start ] || exit 0
        for n in $(seq 1 135); do
            if ready_for_apps; then report; exit 0; fi
            [ -e "$base/failure" ] || [ -e "$base/stopped" ] || { sleep .2; continue; }
            break
        done
        report ;;
    *) fail RP_FILES ;;
esac
