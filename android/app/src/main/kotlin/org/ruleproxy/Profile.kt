// Copyright 2026, AsteriskMETA contributors
// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import org.json.JSONArray
import org.json.JSONObject
import org.snakeyaml.engine.v2.api.Load
import org.snakeyaml.engine.v2.api.LoadSettings

internal typealias Fields = Map<String, Any>
internal const val SELECT = "RuleProxySelected"
internal const val PROBE = "RuleProxySpeedtest"
internal const val DNS = "RuleProxyDNS"
internal const val LIMIT = 4 * 1024 * 1024
internal const val CONFLICT = "同步冲突 · 请明确选择上传或拉取 / Sync conflict"

internal fun JSONArray.strings() = List(length()) { get(it) as String }

// Android's JSONObject escapes forward slashes. The core's YAML parser rejects that
// optional JSON escape. Keep paired backslashes intact, including in regex rules.
internal fun String.yamlText(): String {
    if ("\\/" !in this) return this
    val output = StringBuilder(length)
    var escapes = 0
    for (c in this) {
        if (c == '/' && escapes % 2 == 1) output.setLength(output.length-1)
        output.append(c)
        escapes = if (c == '\\') escapes+1 else 0
    }
    return output.toString()
}

private fun parse(source: String): Fields {
    require(source.toByteArray().size in 1..LIMIT / 2)
    val settings = LoadSettings.builder().setAllowDuplicateKeys(false).setMaxAliasesForCollections(32)
        .setCodePointLimit(LIMIT / 2).build()
    var count = 0
    fun normalize(item: Any?, depth: Int): Any {
        require(depth < 64 && ++count < 100000)
        return when (item) {
            is Map<*, *> -> item.entries.associate { entry ->
                val key = entry.key as String
                require(key.lowercase() !in setOf("exec","script","command","socket-path","private-key-file",
                    "certificate-file","client-key-file","client-cert-file","ca-file","plugin","plugin-opts",
                    "dialer-proxy","interface-name","routing-mark","file","socket"))
                key to normalize(entry.value, depth+1)
            }
            is List<*> -> item.map { normalize(it, depth+1) }
            is String, is Number, is Boolean -> item
            else -> error("Unexpected YAML value")
        }
    }
    val root = Load(settings).loadFromString(source) as Map<*, *>
    require(root.keys.none { it in listOf("proxy-providers","rule-providers","script","sub-rules","tunnels") })
    val data = root.filterKeys { it in listOf("proxies","proxy-groups","rules","dns") }
    @Suppress("UNCHECKED_CAST")
    val portable = normalize(data, 0) as Fields
    val filtered = portable.toMutableMap()
    filtered["proxies"] = portable.entriesFor("proxies").map { proxy ->
        val kind = (proxy.getValue("type") as String).lowercase()
        if (kind in setOf("direct","reject","reject-drop","pass","dns","compatible"))
            mapOf("name" to proxy.name,"type" to kind)
        else proxy + ("type" to kind)
    }
    if ("dns" in portable) {
        val dns = portable.getValue("dns") as Map<*, *>
        filtered["dns"] = dns.filterKeys { it != "listen" }
    }
    return filtered
}

@Suppress("UNCHECKED_CAST")
internal fun Fields.entriesFor(key: String) = this[key] as? List<Fields> ?: emptyList()
internal val Fields.name get() = getValue("name") as String

internal data class Profile(val source: Fields, val order: List<String>, val selected: String?) {
    val proxies = source.entriesFor("proxies")
    val nodes = proxies.filter { it["type"] !in setOf("direct","reject","reject-drop","pass","dns","compatible") }
    val names = nodes.map { it.name }
    val sorted = (order.filter { it in names } + names).distinct()
    val active get() = selected?.takeIf { it in names } ?: sorted.first()

    init {
        val groups = source.entriesFor("proxy-groups")
        val all = (proxies + groups).map { it.name }
        require(all.distinct().size == all.size && names.isNotEmpty())
        require(all.none { it.isBlank() || it.length > 200 || it in listOf(SELECT, PROBE, DNS,"RuleProxyApp") ||
            it.uppercase() in setOf("DIRECT","GLOBAL","REJECT","REJECT-DROP","PASS","PASS-RULE","COMPATIBLE") })
        nodes.forEach {
            require(it["type"] in listOf("anytls","http","hysteria","hysteria2","mieru","shadowtls","snell",
                "socks5","ssh","ss","ssr","trojan","tuic","vless","vmess","wireguard"))
            require((it["server"] as String).isNotBlank() && (it["port"] as Int) in 1..65535)
            if (it["type"]=="vless") require((it["uuid"] as String).isNotBlank())
        }
        groups.forEach { group ->
            require(group["type"] in setOf("select","url-test","fallback","load-balance") && "use" !in group)
            (group["proxies"] as? List<*>)?.forEach {
                require(it in all || it in listOf("DIRECT","REJECT","REJECT-DROP","GLOBAL","PASS","PASS-RULE","COMPATIBLE"))
            }
        }
        if ("rules" in source) require((source["rules"] as List<*>).all { it is String && ',' in it })
    }

    // JSON is a YAML subset. Quote even strings such as "on" and "001" for PyYAML.
    fun json(): JSONObject {
        val yaml = JSONObject(source).toString(2).yamlText()
        require(yaml.toByteArray().size <= LIMIT / 2)
        return JSONObject().put("version",1).put("yaml",yaml).put("order",JSONArray(sorted))
            .put("selected",selected?.takeIf { it in names })
    }

    fun options(other: Profile?, dns: Boolean, selection: Boolean): Profile {
        val fields = if (dns) source else (source - "dns") + other?.source.orEmpty().filterKeys { it == "dns" }
        val pick = if (selection) selected else other?.selected
        return copy(source = fields, selected = pick?.takeIf { it in names })
    }

    companion object {
        fun imported(raw: String): Profile = Profile(parse(raw), emptyList(), null).let { it.copy(selected=it.active) }

        fun decode(data: String): Profile {
            require(data.toByteArray().size <= LIMIT)
            val doc = strictObject(data)
            require(doc.get("version") == 1 && doc.keys().asSequence().all { it in setOf("version","order","yaml","selected") })
            val order = doc.getJSONArray("order").strings()
            val profile = Profile(parse(doc.getString("yaml")),order,if (doc.has("selected")) doc.getString("selected") else null)
            require(order.distinct() == order && order.all { it in profile.names })
            require(profile.selected == null || profile.selected in profile.names)
            return profile
        }

        fun merge(base: Profile?, local: Profile, remote: Profile): Profile {
            fun <T> choose(b: T, l: T, r: T): T = when {
                l == r || b == r -> l
                b == l -> r
                else -> error(CONFLICT)
            }
            val data = linkedMapOf<String,Any>()
            for (key in listOf("proxies","proxy-groups")) {
                fun index(p: Profile?) = p?.source.orEmpty().entriesFor(key).associateBy { it.name }
                val b = index(base)
                val l = index(local)
                val r = index(remote)
                val items = (l.keys + r.keys).mapNotNull { choose(b[it], l[it], r[it]) }
                if (items.isNotEmpty()) data[key] = items
            }
            for (key in listOf("rules","dns")) {
                choose(base?.source?.get(key),local.source[key],remote.source[key])?.let { data[key] = it }
            }
            val common = base?.sorted.orEmpty().intersect(local.sorted.toSet()).intersect(remote.sorted.toSet())
            fun shared(p: Profile?) = p?.sorted.orEmpty().filter { it in common }
            val first = choose(shared(base),shared(local),shared(remote))
            val order = if (first == shared(local)) local.sorted + remote.sorted else remote.sorted + local.sorted
            return Profile(data,order.distinct(),choose(base?.selected,local.selected,remote.selected))
        }
    }
}
