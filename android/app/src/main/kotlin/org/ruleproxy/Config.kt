// Copyright 2026, AsteriskMETA contributors
// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import java.net.ServerSocket
import java.net.InetAddress
import java.net.DatagramSocket
import java.util.UUID

internal const val TUN_RULE_PRIORITY = 8879
internal const val TUN_ROUTE_TABLE = 28879
internal const val AID_DNS = 1051
internal const val AID_DNS_TETHER = 1052

internal enum class Mode(val title: String) {
    TPROXY("TPROXY ROOT"), TUN("TUN ROOT"), VPN("VPN Service")
}

internal data class Policy(
    val mode: Mode, val ipv6: Boolean, val prefer6: Boolean,
    val apps: Set<String>?, val uids: List<Int>, val self: Int, val sharing: List<String>,
    val strictPrivateDns: Boolean = false
)

internal class Ports {
    private val taken = mutableSetOf<Int>()
    private fun reserve(): Int {
        repeat(30) {
            val p = ServerSocket(0,1,InetAddress.getByName("0.0.0.0")).use { it.localPort }
            if (taken.add(p) && runCatching { DatagramSocket(p).close() }.isSuccess) return p
        }
        error("No free ports")
    }
    val api = reserve()
    val mixed = reserve()
    val probe = reserve()
    val transparent = reserve()
    val token = UUID.randomUUID().toString()
    val password = UUID.randomUUID().toString()
    val bridge = UUID.randomUUID().toString()
}

private val defaultBootstrapDns = listOf("223.5.5.5", "119.29.29.29", "1.1.1.1")
private val proxyServerBootstrapDns = listOf(
    "https://223.5.5.5/dns-query",
    "https://1.12.12.12/dns-query",
    "https://1.1.1.1/dns-query"
)
private val proxiedDohNameservers = listOf(
    "https://1.1.1.1/dns-query#$SELECT",
    "https://8.8.8.8/dns-query#$SELECT"
)

private fun rewriteDnsDetour(entry: String): String {
    val hash = entry.indexOf('#')
    if (hash < 0) return entry
    val base = entry.substring(0, hash)
    val params = entry.substring(hash + 1).split('&').map { part ->
        if ('=' in part || part.isBlank() || part.equals("DIRECT", ignoreCase = true) || part == SELECT) part
        else SELECT
    }
    return "$base#${params.joinToString("&")}"
}

private fun rewriteDnsList(value: Any?): List<String>? =
    (value as? List<*>)?.mapNotNull { (it as? String)?.let(::rewriteDnsDetour) }?.takeIf { it.isNotEmpty() }

internal fun compileDns(raw: Map<*, *>?, policy: Policy): Map<String, Any> {
    if (raw == null || raw.isEmpty()) {
        return linkedMapOf(
            "enable" to true,
            "ipv6" to policy.ipv6,
            "enhanced-mode" to "redir-host",
            "default-nameserver" to defaultBootstrapDns,
            "nameserver" to proxiedDohNameservers,
            "proxy-server-nameserver" to proxyServerBootstrapDns,
            "use-system-hosts" to false
        )
    }
    val out = linkedMapOf<String, Any>()
    for ((k, v) in raw.entries) {
        if (k is String && v != null) out[k] = v
    }
    if (out["enable"] == false) return out

    rewriteDnsList(out["nameserver"])?.let { out["nameserver"] = it }
    rewriteDnsList(out["fallback"])?.let { out["fallback"] = it }
    (out["nameserver-policy"] as? Map<*, *>)?.let { policyMap ->
        val rewritten = linkedMapOf<String, Any>()
        for ((k, v) in policyMap.entries) {
            val domain = k as? String ?: continue
            when (v) {
                is String -> rewritten[domain] = rewriteDnsDetour(v)
                is List<*> -> rewriteDnsList(v)?.let { rewritten[domain] = it }
            }
        }
        if (rewritten.isNotEmpty()) out["nameserver-policy"] = rewritten
    }

    // Without Zygisk netd cache isolation, Android shares one system DNS cache
    // across selected and unselected UIDs (including NetworkMonitor UID 1073).
    // Running fake-ip in Root per-app mode hands 198.18.0.0/16 addresses to
    // unselected UIDs that bypass the proxy and blackhole network validation.
    val rootPerApp = policy.mode != Mode.VPN && policy.apps != null
    val wasFakeIp = (out["enhanced-mode"] as? String).equals("fake-ip", ignoreCase = true)
    if (rootPerApp && wasFakeIp) {
        out["enhanced-mode"] = "redir-host"
        out.remove("fake-ip-range")
        out.remove("fake-ip-range6")
        out.remove("fake-ip-filter")
        out.remove("fake-ip-filter-mode")
        val nameservers = (out["nameserver"] as? List<*>)?.filterIsInstance<String>().orEmpty()
        val fallbacks = (out["fallback"] as? List<*>)?.filterIsInstance<String>().orEmpty()
        if (fallbacks.isEmpty() && (nameservers.isEmpty() || !nameservers.all { "#$SELECT" in it })) {
            out["nameserver"] = proxiedDohNameservers
        }
    }

    if ((out["default-nameserver"] as? List<*>)?.isNotEmpty() != true) {
        out["default-nameserver"] = defaultBootstrapDns
    }
    if ((out["proxy-server-nameserver"] as? List<*>)?.isNotEmpty() != true) {
        out["proxy-server-nameserver"] = proxyServerBootstrapDns
    }
    if ("respect-rules" !in out) {
        out["respect-rules"] = true
    }
    if ("nameserver" !in out || (out["nameserver"] as? List<*>)?.isNotEmpty() != true) {
        out["nameserver"] = proxiedDohNameservers
    }
    return out
}

internal fun Profile.runtime(p: Ports, policy: Policy): Fields {
    val groups = source.entriesFor("proxy-groups")
    val candidates = listOf(active) + (names - active)
    fun selector(name: String) = mapOf("type" to "select","name" to name,"hidden" to (name == PROBE),
        "proxies" to candidates, "default-selected" to active)
    val listeners = mutableListOf<Fields>(
        mapOf("name" to PROBE, "type" to "http", "port" to p.probe, "listen" to "127.0.0.1",
            "proxy" to PROBE, "users" to listOf(mapOf("username" to "probe", "password" to p.password)))
    )
    val tun = policy.mode == Mode.TUN
    if (policy.mode == Mode.TPROXY) listeners.add(mapOf("name" to "RPTransparent","type" to "tproxy",
        "port" to p.transparent,"listen" to if (policy.ipv6) "::" else "0.0.0.0","udp" to true))
    // Only the primary tun listener is closed by Mihomo's shutdown path.
    val tunnel = if (tun) buildMap<String,Any> {
        put("enable",true)
        put("iproute2-rule-index",TUN_RULE_PRIORITY)
        put("iproute2-table-index",TUN_ROUTE_TABLE)
        put("device","rp0")
        put("stack","mixed")
        put("auto-route",true)
        put("auto-redirect",true)
        put("auto-detect-interface",true)
        put("mtu",1500)
        put("inet6-address",if (policy.ipv6) listOf("fdfe:dcba:9876::1/126") else emptyList())
        put("dns-hijack",if (policy.ipv6) listOf("0.0.0.0:53","[::]:53") else listOf("0.0.0.0:53"))
        put("route-exclude-address",RootDefaultBypassPrivateCidrs.filter { policy.ipv6 || ':' !in it })
        put("include-interface",listOf("lo")+policy.sharing)
        put("exclude-uid",listOf(policy.self))
        if (policy.apps != null) {
            put("include-uid",(policy.uids + listOf(0,AID_DNS,AID_DNS_TETHER) - policy.self).distinct().sorted())
        }
    } else null
    val dns = compileDns(source["dns"] as? Map<*, *>, policy)
    val rules = (source["rules"] as? List<*>)?.map { it as String }.orEmpty()
    val routing = buildList {
        if (!tun && dns["enable"] != false) {
            val inbound = if (policy.mode == Mode.VPN) "IN-TYPE,SOCKS5" else "IN-NAME,RPTransparent"
            for (protocol in listOf("TCP","UDP")) add("AND,(($inbound),(NETWORK,$protocol),(DST-PORT,53)),$DNS")
        }
        // In Root modes, Android 13+ DnsResolver defaults to OPPORTUNISTIC Private DNS and
        // upgrades DHCP DNS servers (e.g. 223.5.5.5 or 8.8.8.8) to DoT (:853) or DoH3 (UDP :443),
        // bypassing port-53 DNS hijacking. Rejecting opportunistic DoT/DoH3 from system resolver
        // UIDs forces immediate fallback to port 53 while preserving Strict Private DNS ("hostname").
        if (policy.mode != Mode.VPN && !policy.strictPrivateDns && dns["enable"] != false) {
            val resolverUids = "OR,((UID,0),(UID,$AID_DNS),(UID,$AID_DNS_TETHER))"
            add("AND,(($resolverUids),(DST-PORT,853)),REJECT")
            add("AND,(($resolverUids),(NETWORK,UDP),(DST-PORT,443)),REJECT")
        }
        for (rule in rules) {
            val fields = rule.split(',').map { it.trim() }.toMutableList()
            var target = fields.lastIndex
            while (target>0 && fields[target] in listOf("no-resolve","src")) target--
            require(target>0)
            if (fields[target] !in listOf("DIRECT","REJECT","REJECT-DROP","PASS")) fields[target] = SELECT
            add(fields.joinToString(","))
        }
        if (rules.none { it.startsWith("MATCH,",true) }) add("MATCH,$SELECT")
    }
    return linkedMapOf<String,Any>(
        "mixed-port" to p.mixed, "allow-lan" to false, "bind-address" to "127.0.0.1",
        "authentication" to listOf("bridge:${p.bridge}"),
        "external-controller" to "127.0.0.1:${p.api}", "secret" to p.token,
        "mode" to "rule", "profile" to mapOf("store-selected" to false),
        "log-level" to "error", "unified-delay" to true,"ipv6" to policy.ipv6,
        "geodata-mode" to rules.any { it.contains("GEOIP",true) }, "geodata-loader" to "memconservative",
        "sniffer" to mapOf("enable" to true, "force-dns-mapping" to true, "parse-pure-ip" to true,
            "sniff" to mapOf("HTTP" to mapOf("ports" to listOf(80,"8080-8880")),
                "TLS" to mapOf("ports" to listOf(443,853)),"QUIC" to mapOf("ports" to listOf(443)))),
        "dns" to dns, "listeners" to listeners, "rules" to routing,
        "proxies" to (proxies.map {
            if (it.name in names && policy.prefer6 && policy.ipv6) it + ("ip-version" to "ipv6-prefer") else it
        } + listOf(mapOf("name" to DNS,"type" to "dns"))),
        "proxy-groups" to (groups + listOf(selector(PROBE),selector(SELECT)))
    ).apply { if (tunnel!=null) put("tun",tunnel) }
}
