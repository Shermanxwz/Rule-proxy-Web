#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0
# One authorized shell for this service. Only the parent supplies paths and routing identifiers.
set -u
umask 077
dir=$1
libs=$2
home=$3
daemon="$dir/asteriskd"
pdns_file="$dir/private_dns.orig"
[ "$(id -u)" = 0 ] || exit 1
echo RP_AUTH
IFS= read -r request && [ "$request" = start ] || exit 1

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

# Android 13+ DnsResolver defaults to OPPORTUNISTIC Private DNS (DoH3/DoT),
# bypassing port-53 DNS hijacking on public resolvers. Temporarily switch
# opportunistic mode to off while preserving explicit Strict ("hostname") DNS.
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

# AsteriskMETA and RuleProxy share the abstract control socket. Never address a
# supervisor until both its executable and the PID in its snapshot match.
same_owner() {
    [ "$(readlink "/proc/$1/exe" 2>/dev/null)" = "$daemon" ] || return 1
    snapshot=$("$daemon" status 2>/dev/null) || return 1
    case "$snapshot" in
        *'"owner":"asteriskmeta"'*'"supervisorPid":'"$1,"*) return 0 ;;
        *) return 1 ;;
    esac
}
socket_busy() {
    grep -q '[[:space:]]@asteriskd[.]control$' /proc/net/unix
}
if socket_busy; then
    for old in $(pidof asteriskd 2>/dev/null); do
        if same_owner "$old"; then
            "$daemon" shutdown >/dev/null || break
            for tick in $(seq 1 50); do
                [ ! -d "/proc/$old" ] && break
                sleep .1
            done
            break
        fi
    done
    if socket_busy; then echo RP_BUSY; exit 2; fi
fi

# Mihomo reconciles its reserved rule range on start. Leave any existing
# process or conflicting route untouched. On shutdown require the range back.
tun_free() {
    [ ! -e /sys/class/net/rp0 ] || return 1
    for family in 4 6; do
        rules=$(ip -"$family" rule show) || return 1
        echo "$rules" | awk -F: -v start="$1" '$1+0>=start && $1+0<=start+10 {exit 1}' || return 1
        [ -z "$(ip -"$family" route show table "$2" 2>/dev/null)" ] || return 1
    done
    ! iptables -t nat -S mihomo-output >/dev/null 2>&1
}
if [ "$4" = TUN ] && ! tun_free "$5" "$6"; then echo RP_CONFLICT; exit 2; fi

echo RP_FILES
set -e
mkdir -p "$dir"
chmod 700 "$dir"
cd "$dir"
for binary in mihomo asteriskd; do
    cp "$libs/lib$binary.so" "$binary.new"
    chmod 700 "$binary.new"
    mv -f "$binary.new" "$binary"
done
for item in geoip.dat geosite.dat country.mmdb GeoLite2-ASN.mmdb daemon.json config.yaml; do
    cp "$home/$item" "$item.new"
    mv -f "$item.new" "$item"
done
: > error.log
: > asteriskd.log
set +e
"$daemon" start --config "$dir/daemon.json" </dev/null >launcher.log 2>&1 &
pid=$!
echo RP_SPAWN
# EOF also requests shutdown if Android kills the app without calling onDestroy.
listener=
for tick in $(seq 1 110); do
    if same_owner "$pid"; then
        case "$snapshot" in
            *'"phase":"running"'*)
                disable_opportunistic_dns
                flush_dns
                # Wait for either the parent's flush/stop/EOF or the supervisor,
                # even with the display asleep and statistics disabled.
                exec 3<&0
                (
                    while IFS= read -r request <&3; do
                        [ "$request" = flush ] || break
                        flush_dns
                    done
                    if same_owner "$pid"; then "$daemon" shutdown >/dev/null 2>&1; fi
                ) &
                listener=$!
                exec 3<&-
                echo RP_READY
                break ;;
            *'"phase":"failed"'*) break ;;
        esac
    fi
    [ -d "/proc/$pid" ] || break
    sleep .2
done
if [ -n "$listener" ]; then
    wait "$pid"
    result=$?
    # Ask the console to close the pipe. Signalling a shell job can also
    # interrupt mksh itself before it has acknowledged route cleanup.
    echo RP_CHILD_EXIT
    wait "$listener" 2>/dev/null
elif same_owner "$pid"; then
    "$daemon" shutdown >/dev/null 2>&1
elif [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$daemon" ]; then
    # The child may still be starting and have no control socket.
    kill -TERM "$pid"
fi
if [ -z "$listener" ]; then
    wait "$pid"
    result=$?
fi
restore_opportunistic_dns
if [ ! -e "/proc/$pid/exe" ] && ! socket_busy; then
    rm -f config.yaml daemon.json
    if [ "$4" != TUN ] || tun_free "$5" "$6"; then
        flush_dns
        echo RP_EXIT
    fi
fi
echo RP_LOG
echo "supervisor exit=$result"
for log in launcher.log asteriskd.log error.log; do
    tail -c 4608 "$log" 2>/dev/null
    echo
done
exit "$result"
