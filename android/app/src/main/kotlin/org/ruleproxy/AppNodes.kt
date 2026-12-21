// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import org.json.JSONObject

// Only package names and node names are durable. UIDs are properties of
// the current installation and must be re-resolved before each start.
internal fun readAppNodes(raw: String): Map<String,String> {
    if (raw.isBlank()) return emptyMap()
    val json=JSONObject(raw)
    return json.keys().asSequence().associateWith { json.getString(it) }
}

// A shared UID or identical browser origin has only one usable route. A
// change in Selected apps must update any existing pin on a dormant peer
// too, without selecting the peer or giving a new app an unsolicited pin.
internal fun editAppNodes(
    saved: Map<String,String>, scope: Set<String>?, peers: Set<String>, node: String?
): Map<String,String> {
    if (scope!=null && peers.none { it in scope }) return saved
    val next=saved.toMutableMap()
    for (pkg in peers) {
        if (node==null) next.remove(pkg)
        else if (scope==null || pkg in scope || pkg in saved) next[pkg]=node
    }
    return next
}

internal fun nodeAssignments(
    saved: Map<String,String>, packages: Map<String,Int>, names: Collection<String>
): Map<Int,String> = buildMap {
    if (saved.isEmpty()) return@buildMap
    val available=names.toSet()
    for ((pkg,node) in saved) {
        val uid=packages[pkg] ?: continue
        if (node !in available) throw UserError("$pkg 指定的节点已移除，请重新选择或改为默认",
            "The node for $pkg was removed. Choose another or use the default.")
        if (uid<=0 || uid==AID_DNS || uid==AID_DNS_TETHER) throw UserError(
            "系统解析服务不能单独指定节点","Cannot assign a node to the system resolver.")
        val before=put(uid,node)
        if (before!=null && before!=node) throw UserError("共享 UID 的应用需使用同一节点，请在接管范围内重新选择",
            "Apps with a shared UID must use one node. Pick it again in App scope.")
    }
}

private const val BY_APP="RuleProxyApp"

// Rematch just the proxy actions. This leaves DNS, explicit DIRECT and
// REJECT rules, the speed-test listener and user rule order untouched.
// The one-member selectors keep untrusted node names out of the rule grammar.
internal class AppRoutes(profile: Profile, policy: Policy, ports: Ports) {
    val groups=mutableListOf<Fields>()
    val listeners=mutableListOf<Fields>()
    val path=mutableListOf<String>()
    val enabled=policy.nodes.isNotEmpty()
    val target=if (enabled) BY_APP else SELECT
    val adapter: Fields=mapOf("name" to BY_APP,"type" to "rematch","target-sub-rule" to BY_APP)

    init {
        if (enabled) {
            val occupied=(profile.proxies+profile.source.entriesFor("proxy-groups")).map { it.name }.toMutableSet()
            val entries=policy.nodes.entries.groupBy({ it.value },{ it.key })
            var next=0
            fun alias(): String {
                var tag: String
                do { tag="$BY_APP${++next}" } while (!occupied.add(tag))
                return tag
            }
            val tags=entries.mapValues { (node,ids) ->
                require(node in profile.names && ids.all { it in policy.uids && it!=policy.self && it>0 })
                val tag=alias()
                groups+=mapOf("name" to tag,"type" to "select","hidden" to true,"proxies" to listOf(node))
                tag
            }
            fun inbound(tag: String, port: Int): String {
                listeners+=mapOf("name" to tag,"type" to "socks","udp" to true,
                    "port" to port,"listen" to "127.0.0.1",
                    "users" to listOf(mapOf("username" to "bridge","password" to ports.bridge)))
                return "IN-NAME,$tag"
            }
            fun route(condition: String, node: String?) {
                val target=node?.let(tags::getValue) ?: SELECT
                path+="$condition,$target"
                // Mihomo skips UDP-incompatible adapters. A second matching
                // rule stops the packet from falling through to another exit.
                path+="$condition,REJECT"
            }
            // Match sites before the browser's ordinary per-app rule. A
            // browser has its own VPN inlet even if it shares a pinned node.
            for ((uid,sites) in policy.browsers) {
                require(uid in policy.uids && uid!=policy.self && uid>0)
                val match=if (policy.mode==Mode.VPN) inbound(alias(),ports.browserPort(uid)) else "UID,$uid"
                for ((site,node) in sites) {
                    // Reverse DNS may name a shared IP even on unrelated UDP
                    // connections. A web route is scoped to the launch port.
                    require(webSite("https://${site.host}:${site.port}")==site)
                    route("AND,(($match),(DST-PORT,${site.port}),(DOMAIN,${site.host}))",node)
                }
                policy.nodes[uid]?.let { route(match,it) }
            }
            for ((node,ids) in entries) {
                val ordinary=ids.filterNot { it in policy.browsers }
                if (ordinary.isEmpty()) continue
                val match=if (policy.mode==Mode.VPN) inbound(tags.getValue(node),ports.appPort(node))
                    else "UID,"+ordinary.sorted().joinToString("/")
                route(match,node)
            }
            path+="MATCH,$SELECT"
            path+="MATCH,REJECT"
        }
    }
}
