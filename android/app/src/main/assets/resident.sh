#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0
# Installed only by the independent Root switch. All input paths and the
# program digest come from the APK. No profile data is evaluated as shell.
set -u
umask 077
PATH=/system/bin:/system/xbin
export PATH
# The directory watch only handles atomic replacement of the Android package
# registry. Do not perform status reads or run utilities for unrelated files.
case "${1:-}" in
    m|y) [ "${2:-}" = /data/system ] && [ "${3:-}" = packages.list ] || exit 0 ;;
esac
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

# ROOT_DNS_HELPERS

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
has_permit() {
    [ -f "$permit" ] && [ ! -L "$permit" ] || return 1
    read_slot current && [ -f "$flag" ] && [ ! -L "$flag" ] &&
        [ "$(cat "$flag")" = "$id" ] &&
        [ "$(stat -c %u "$flag")" = "$(cat "$base/$id/uid")" ] || return 1
}
authorized() {
    has_permit || return 1
    # Fail closed after uninstall, data reset or UID reuse, even for a single
    # selected package in a longer allow list.
    awk 'NR==FNR {if ($2!="-") want[$1]=$2; next}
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
        sum=$(sha256sum "$d/apps") || fail RP_FILES
        echo "RP_SCOPE ${sum%% *}"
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

# A package may arrive after service.d starts, even when the dashboard is
# gone. Notify only our own non-exported receiver, never pass names or UIDs
# over IPC. The app must resolve identities, pins and browser hosts afresh.
# A notification cannot arm a generation or start a stopped supervisor.
notify_scope() {
    [ ! -e "$base/stopped" ] && has_permit || return 0
    current=$id
    ready_for_apps && [ "$id" = "$current" ] || return 0
    awk 'NR==FNR {want[$1]=$2; next}
        $1 in want {if (want[$1]!=$2) changed=1; delete want[$1]}
        END {for (n in want) if (want[n]!="-") changed=1; exit !changed}' \
        "$d/apps" /data/system/packages.list || return 0
    am broadcast --user 0 --exclude-stopped-packages -a org.ruleproxy.CHECK_SCOPE \
        -n "$pkg/org.ruleproxy.ScopeRefresh" >/dev/null 2>&1 || true
}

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
    # Toybox 0.8.6 skips the first mask character. Repeat it so both
    # parsers see the same bits. On Android the installed side of a
    # rename reports 'y', despite inotifyd --help documenting 'm'.
    if read_slot current && [ "$(wc -l <"$base/$id/apps")" -gt 1 ]; then
        inotifyd "$base/manager.sh" "$permit:DDMw" /data/system:yym </dev/null 9>&- &
    else
        inotifyd "$base/manager.sh" "$permit:DDMw" </dev/null 9>&- &
    fi
    observer=$!
    cleanup_watch() {
        if [ "$(readlink "/proc/$observer/exe" 2>/dev/null)" = "$(readlink -f /system/bin/inotifyd)" ]; then
            kill -TERM "$observer" 2>/dev/null
        fi
        tun_dns_release || atomic failure RP_UNCONFIRMED
        restore_opportunistic_dns
        flush_dns
    }
    trap cleanup_watch EXIT
    backoff=1
    while allowed; do
        generation=$id
        slot="$base/$generation"
        busy && reject RP_BUSY
        tun_dns_release || reject RP_UNCONFIRMED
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
                # Never declare success if the permit / registry watch
                # failed to start. The same cleanup handles a revoked grant.
                kill -0 "$observer" 2>/dev/null || break
                tun_dns_start "$mode" "$slot" || break
                disable_opportunistic_dns
                flush_dns
                printf '%s\n' "$pid" >"$slot/dns-ready.tmp" &&
                    mv -f "$slot/dns-ready.tmp" "$slot/dns-ready" || break
                ready=yes
                # Close the gap between publication and starting the observer.
                if grep -q ' -$' "$slot/apps"; then notify_scope 9>&-; fi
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
        tun_dns_release || reject RP_UNCONFIRMED
        rm -f "$base/pid"
        flush_dns
        [ ! -e "$base/stopped" ] || exit 0
        [ "$ready" = yes ] || reject RP_SPAWN
        # A new, committed slot supersedes this one. A batch of restored
        # packages must not accumulate crash backoff (up to a minute).
        # Recheck Stop, permit and every mapping at the top of the loop.
        if has_permit && [ "$id" != "$generation" ]; then
            backoff=1
            continue
        fi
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
        for item in uid apps mode tun-dns daemon.json config.yaml control; do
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
        sha256sum config.yaml daemon.json control uid apps mode tun-dns apk-version asteriskd mihomo \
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
    tun_dns_release || fail RP_UNCONFIRMED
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
    m|y) notify_scope; exit 0 ;;
    w)
        # Closing the existing permit writable is a notification only. No
        # data or arguments from the app are interpreted, and a withdrawn
        # grant cannot start a session or cause any other root action.
        [ "${2:-}" = "$permit" ] && [ -f "$permit" ] && [ ! -L "$permit" ] &&
            [ ! -e "$base/stopped" ] && ready_for_apps &&
            grep -qxE 'TUN|TPROXY' "$d/mode" && flush_dns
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
        [ "$(getprop sys.boot_completed)" = 1 ] || exit 0
        # packages.list can still be rotating after boot_completed. Only
        # wait for a missing mapping, never relax an identity or hold Stop.
        for n in $(seq 1 20); do
            [ ! -e "$base/stopped" ] && has_permit || exit 0
            authorized && break
            sleep 1
        done ;;
esac
exec 8>"$base/control.lock"
flock -x 1 >&8 || fail RP_FILES
case "$action" in
    publish) publish "$@" ;;
    refresh)
        # Publish has already committed the replacement and the app's
        # generation marker. Retire only this live child. The existing watch
        # loop checks both the permit and Stop again before recovering.
        allowed && [ "$id" = "${2:-}" ] && monitor_active || fail RP_CHANGED
        if ready_for_apps && [ "$id" != "$2" ]; then
            "$d/asteriskd" shutdown >/dev/null 2>&1 || fail RP_UNCONFIRMED
        fi
        echo RP_STARTING ;;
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
