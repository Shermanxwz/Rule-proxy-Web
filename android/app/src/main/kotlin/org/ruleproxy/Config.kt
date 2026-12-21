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
    val strictPrivateDns: Boolean = false,
    val packageUids: Map<String,Int> = emptyMap(),
    val nodes: Map<Int,String> = emptyMap(),
    val browsers: Map<Int,Map<WebSite,String?>> = emptyMap()
)

// ReDroid fallback only. Android's VPN has already selected the traffic.
// Accept an unpinned UID in global mode, never RuleProxy or another user.
internal fun Policy.socketOwners(): (Int)->Boolean {
    val allowed=if (apps==null) null else uids.toSet()
    return { uid -> uid>0 && uid!=self && uid/100000==self/100000 && (allowed==null || uid in allowed) }
}

// A router's DNS address is often inside a bypassed LAN. Keep the DNS scope
// and the TUN scope identical, even after a package gets a different UID.
private fun Policy.tunUids() = (uids + listOf(0,AID_DNS,AID_DNS_TETHER)).toSortedSet().apply {
    remove(self)
}.toList()

internal fun Policy.tunDnsSpec(p: Ports, dns: Map<*,*>): String {
    if (mode!=Mode.TUN || dns["enable"]==false) return "off\n"
    val scope = if (apps==null) "except $self" else "only ${tunUids().joinToString(" ")}"
    return "${p.transparent} ${if (ipv6) 6 else 4} $scope\n"
}

// Resolve the exact selection once, including packages restored from another
// device. Only current PackageManager answers are eligible. A removed package,
// a cross-user UID or an alias of RuleProxy must never widen the whitelist.
internal fun resolveSelection(
    apps: Set<String>, owner: String, self: Int,
    uid: (String)->Int?, info: (String)->Int?
): Map<String,Int> = buildMap {
    for (pkg in apps) {
        if (pkg==owner || pkg.isBlank()) continue
        val current=uid(pkg) ?: info(pkg) ?: continue
        if (current>=0 && current!=self && current/100000==self/100000) put(pkg,current)
    }
}

internal class Ports {
    private val taken = mutableSetOf<Int>()
    private fun reserve(): Int {
        repeat(30) {
            val p = ServerSocket(0,1,InetAddress.getByName("0.0.0.0")).use { it.localPort }
            if (taken.add(p) && runCatching { DatagramSocket(p).close() }.isSuccess) return p
        }
        error("No free ports")
    }
    private val browserPorts=mutableMapOf<Int,Int>()
    fun browserPort(uid: Int): Int = browserPorts.getOrPut(uid) { reserve() }
    private val appPorts=mutableMapOf<String,Int>()
    fun appPort(node: String): Int = appPorts.getOrPut(node) { reserve() }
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

// A fallback-filter domain can only use the fallback list. Adding an endpoint
// to nameserver alone cannot rescue it. Keep every query on the same proxy,
// with the same resolver operator, including when Android switches app scope.
private val alternateDot = Regex(
    """tls://(8\.8\.8\.8|8\.8\.4\.4|dns\.google|1\.1\.1\.1|1\.0\.0\.1|cloudflare-dns\.com)(?::853)?/?""",
    RegexOption.IGNORE_CASE
)

private fun List<String>.withSecureDnsRecovery(): List<String> {
    if (size != 1) return this
    val source = single()
    // Do not reinterpret DIRECT, local resolvers, nonstandard ports, transport
    // options, hostname overrides or an existing multi-resolver configuration.
    if (source.substringAfter('#', "") != SELECT) return this
    val match = alternateDot.matchEntire(source.substringBefore('#')) ?: return this
    return this + "https://${match.groupValues[1]}/dns-query#$SELECT"
}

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

    for (key in listOf("nameserver", "fallback")) {
        rewriteDnsList(out[key])?.let { out[key] = it.withSecureDnsRecovery() }
    }
    (out["nameserver-policy"] as? Map<*, *>)?.let { policyMap ->
        val rewritten = linkedMapOf<String, Any>()
        for ((k, v) in policyMap.entries) {
            val domain = k as? String ?: continue
            when (v) {
                is String -> {
                    val paths = listOf(rewriteDnsDetour(v)).withSecureDnsRecovery()
                    rewritten[domain] = paths.singleOrNull() ?: paths
                }
                is List<*> -> rewriteDnsList(v)?.let { rewritten[domain] = it.withSecureDnsRecovery() }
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
    val appRoutes=AppRoutes(this,policy,p)
    val webPorts=policy.browsers.values.flatMap { it.keys }.map { it.port }.distinct()
        .filter { it!=80 && it!=443 }
    val groups = source.entriesFor("proxy-groups")
    val candidates = listOf(active) + (names - active)
    fun selector(name: String) = mapOf("type" to "select","name" to name,"hidden" to (name == PROBE),
        "proxies" to candidates, "default-selected" to active)
    val listeners = mutableListOf<Fields>(
        mapOf("name" to PROBE, "type" to "http", "port" to p.probe, "listen" to "127.0.0.1",
            "proxy" to PROBE, "users" to listOf(mapOf("username" to "probe", "password" to p.password)))
    )
    listeners.addAll(appRoutes.listeners)
    val tun = policy.mode == Mode.TUN
    if (policy.mode == Mode.TPROXY) listeners.add(mapOf("name" to "RPTransparent","type" to "tproxy",
        "port" to p.transparent,"listen" to if (policy.ipv6) "::" else "0.0.0.0","udp" to true))
    val dns = compileDns(source["dns"] as? Map<*, *>, policy)
    // Use DNS-only sockets on loopback. Normal LAN traffic still bypasses rp0.
    if (tun && dns["enable"]!=false) {
        for (family in if (policy.ipv6) listOf(4,6) else listOf(4)) {
            listeners.add(mapOf("name" to "RPLocalDns$family", "type" to "tunnel",
                "listen" to if (family==4) "127.0.0.1" else "::1", "port" to p.transparent,
                "network" to listOf("tcp","udp"), "target" to "127.0.0.1:53", "proxy" to DNS))
        }
    }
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
        // Never combine an allow list with an out-of-range exclusion. sing-tun
        // can then admit every UID between our own UID and the next selected one.
        if (policy.apps == null) {
            put("exclude-uid",listOf(policy.self))
        } else {
            put("include-uid",policy.tunUids())
        }
    } else null
    val rules = (source["rules"] as? List<*>)?.map { it as String }.orEmpty()
    // Imported DNS adapters are resolvers, not selectable proxy nodes.
    val dnsAliases=proxies.filter { it["type"]=="dns" }.map { it.name }.toSet()
    val routing = buildList {
        if (!tun && dns["enable"] != false) {
            val inbound = if (policy.mode == Mode.VPN) "IN-TYPE,SOCKS5" else "IN-NAME,RPTransparent"
            for (protocol in listOf("TCP","UDP")) add("AND,(($inbound),(NETWORK,$protocol),(DST-PORT,53)),$DNS")
        }
        // Defence-in-depth for Root modes: reject stray opportunistic DoT (:853) without
        // NETLINK_SOCK_DIAG UID lookups (which fail on unconnected dual-stack resolver sockets)
        // while preserving explicit Strict Private DNS ("hostname").
        if (policy.mode != Mode.VPN && !policy.strictPrivateDns && dns["enable"] != false) {
            add("DST-PORT,853,REJECT")
        }
        for (rule in rules) {
            val fields = rule.split(',').map { it.trim() }.toMutableList()
            var target = fields.lastIndex
            while (target>0 && fields[target] in listOf("no-resolve","src")) target--
            require(target>0)
            fields[target] = when (val action = fields[target]) {
                "DIRECT","REJECT","REJECT-DROP","PASS" -> action
                in dnsAliases -> if (dns["enable"]!=false) DNS else action
                else -> appRoutes.target
            }
            add(fields.joinToString(","))
        }
        if (rules.none { it.startsWith("MATCH,",true) }) add("MATCH,${appRoutes.target}")
    }
    return linkedMapOf<String,Any>(
        "mixed-port" to p.mixed, "allow-lan" to false, "bind-address" to "127.0.0.1",
        "authentication" to listOf("bridge:${p.bridge}"),
        "external-controller" to "127.0.0.1:${p.api}", "secret" to p.token,
        "mode" to "rule", "profile" to mapOf("store-selected" to false),
        "log-level" to "error", "unified-delay" to true,"ipv6" to policy.ipv6,
        "geodata-mode" to rules.any { it.contains("GEOIP",true) }, "geodata-loader" to "memconservative",
        "sniffer" to mapOf("enable" to true, "force-dns-mapping" to true, "parse-pure-ip" to true,
            "sniff" to mapOf("HTTP" to mapOf("ports" to (listOf(80,"8080-8880") + webPorts.filterNot { it in 8080..8880 })),
                "TLS" to mapOf("ports" to (listOf(443,853)+webPorts).distinct()),"QUIC" to mapOf("ports" to (listOf(443)+webPorts)))),
        "dns" to dns, "listeners" to listeners, "rules" to routing,
        "proxies" to (proxies.map {
            if (it.name in names && policy.prefer6 && policy.ipv6) it + ("ip-version" to "ipv6-prefer") else it
        } + listOf(mapOf("name" to DNS,"type" to "dns")) + listOfNotNull(appRoutes.adapter.takeIf { appRoutes.enabled })),
        "proxy-groups" to (groups + listOf(selector(PROBE),selector(SELECT)) + appRoutes.groups)
    ).apply {
        if (tunnel!=null) put("tun",tunnel)
        if (appRoutes.enabled) {
            put("sub-rules",mapOf(appRoutes.target to appRoutes.path))
            if (policy.mode!=Mode.VPN) put("find-process-mode","strict")
        }
    }
}
