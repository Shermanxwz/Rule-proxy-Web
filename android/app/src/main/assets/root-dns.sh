# SPDX-License-Identifier: GPL-3.0
# Embedded in both root programs from the signed APK. No external shell source.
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

# On Android, sing-tun's DNS hijack only sees packets routed to rp0. A
# router advertised via DHCP is normally in route-exclude-address. Intercept
# just the missing DNS packets, leaving LAN, localhost, other UIDs and the
# core's own resolver sockets alone. Apply one no-flush NAT transaction per
# family. Only numeric metadata from the controller is accepted.
tun_dns_rules() (
    tool=$1
    chain=$2
    action=$3
    shift 3
    case "$chain" in ''|*[!0-9_]*) exit 1 ;; esac
    chain=RP_TDNS_$chain
    {
        echo '*nat'
        if [ "$action" = add ]; then
            port=$1; scope=$2; shift 2
            echo "-N $chain"
            echo "-A $chain -o lo -j RETURN"
            echo "-A $chain -m owner --gid-owner 3005 -j RETURN"
            test_uid='--uid-owner'
            if [ "$scope" = except ]; then test_uid='! --uid-owner'; fi
            for app_uid do
                for proto in udp tcp; do
                    echo "-A $chain -p $proto -m owner $test_uid $app_uid -j REDIRECT --to-ports $port"
                done
            done
        fi
        for proto in udp tcp; do
            jump="OUTPUT ! -o rp0 -p $proto --dport 53 -j $chain"
            if [ "$action" = add ]; then
                echo "-I OUTPUT 1 ${jump#OUTPUT }"
            else
                echo "-D $jump"
            fi
        done
        if [ "$action" = del ]; then
            echo "-F $chain"
            echo "-X $chain"
        fi
        echo COMMIT
    } | "$tool-restore" -n -w 3
)

tun_dns_release() {
    for tool in iptables ip6tables; do
        receipt="$pdns_file.$tool"
        [ -f "$receipt" ] || continue
        chain_id=$(cat "$receipt") || return 1
        case "$chain_id" in ''|*[!0-9_]*) return 1 ;; esac
        # A hard reboot drops the kernel rules before the persisted receipt.
        # Only a successful table read proves absence. Keep the receipt on
        # permission/lock errors rather than losing our cleanup handle.
        table=$("$tool" -w 3 -t nat -S) || return 1
        case "
$table
" in
            *"
-N RP_TDNS_$chain_id
"*) tun_dns_rules "$tool" "$chain_id" del || return 1 ;;
        esac
        rm -f "$receipt" || return 1
    done
}

tun_dns_start() (
    [ "$1" = TUN ] || exit 0
    IFS=' ' read -r port stack scope ids < "$2/tun-dns" || exit 1
    [ "$port" != off ] || exit 0
    case "$port" in ''|*[!0-9]*) exit 1 ;; esac
    [ "$port" -gt 1023 ] && [ "$port" -le 65535 ] || exit 1
    case "$stack" in 4|6) ;; *) exit 1 ;; esac
    case "$ids" in ''|*[!0-9\ ]*) exit 1 ;; esac
    set -- $ids
    [ "$#" -ge 1 ] || exit 1
    case "$scope" in only) ;; except) [ "$#" = 1 ] || exit 1 ;; *) exit 1 ;; esac
    for app_uid do
        [ "$app_uid" -ge 0 ] && [ "$app_uid" -le 2147483647 ] || exit 1
    done
    chain_id=$$_$port
    for tool in iptables ip6tables; do
        if [ "$tool" = ip6tables ]; then
            [ "$stack" = 6 ] || continue
            # Some Android kernels omit CONFIG_IP6_NF_NAT. Preserve the
            # native IPv6 TUN path on these devices.
            "$tool" -t nat -S OUTPUT >/dev/null 2>&1 || continue
        fi
        receipt="$pdns_file.$tool"
        [ ! -e "$receipt" ] && printf '%s\n' "$chain_id" > "$receipt.tmp" || exit 1
        # Publish the cleanup handle before enabling redirects. A crash at
        # either edge of the atomic install is recoverable on the next start.
        mv -f "$receipt.tmp" "$receipt" || exit 1
        if ! tun_dns_rules "$tool" "$chain_id" add "$port" "$scope" "$@"; then
            rm -f "$receipt"
            exit 1
        fi
    done
)
