#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0
# One authorized shell for this service. Only the parent supplies the three paths.
set -u
umask 077
dir=$1
libs=$2
home=$3
daemon="$dir/asteriskd"
[ "$(id -u)" = 0 ] || exit 1
echo RP_AUTH
IFS= read -r request && [ "$request" = start ] || exit 1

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
for tick in $(seq 1 110); do
    if same_owner "$pid"; then
        case "$snapshot" in
            *'"phase":"running"'*) echo RP_READY; IFS= read -r request; break ;;
            *'"phase":"failed"'*) break ;;
        esac
    fi
    [ -d "/proc/$pid" ] || break
    sleep .2
done
if same_owner "$pid"; then
    "$daemon" shutdown >/dev/null 2>&1
elif [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$daemon" ]; then
    # The child may still be starting and have no control socket.
    kill -TERM "$pid"
fi
wait "$pid"
result=$?
if [ ! -e "/proc/$pid/exe" ] && ! socket_busy; then
    echo RP_EXIT
    rm -f config.yaml daemon.json
fi
echo RP_LOG
echo "supervisor exit=$result"
for log in launcher.log asteriskd.log error.log; do
    tail -c 4608 "$log" 2>/dev/null
    echo
done
exit "$result"
