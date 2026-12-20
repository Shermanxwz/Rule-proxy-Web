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

internal class UserError(val zh: String, val en: String, val rootStage: String?=null) : IllegalArgumentException("$zh / $en")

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

private fun isNonEmptyValue(value: Any?): Boolean = when (value) {
    null -> false
    is Map<*, *> -> value.isNotEmpty()
    is Collection<*> -> value.isNotEmpty()
    is String -> value.isNotBlank()
    else -> true
}

private fun parsePort(value: Any?): Int? = when (value) {
    is Int -> value
    is Long -> value.toInt().takeIf { it.toLong() == value }
    is Number -> value.toInt().takeIf { value.toDouble() == it.toDouble() }
    is String -> value.trim().toIntOrNull()
    else -> null
}

private fun parse(source: String): Fields {
    if (source.toByteArray().size !in 1..LIMIT / 2)
        throw UserError("配置为空或超过 2 MB 上限", "Profile is empty or exceeds 2 MB")
    val settings = LoadSettings.builder().setAllowDuplicateKeys(false).setMaxAliasesForCollections(32)
        .setCodePointLimit(LIMIT / 2).build()
    var count = 0
    val blockedKeys = setOf("exec","script","command","socket-path","private-key-file",
        "certificate-file","client-key-file","client-cert-file","ca-file","plugin","plugin-opts",
        "dialer-proxy","interface-name","routing-mark","file","socket")
    fun normalize(item: Any?, depth: Int): Any {
        require(depth < 64 && ++count < 100000)
        return when (item) {
            is Map<*, *> -> buildMap {
                for ((rawKey, rawVal) in item.entries) {
                    val key = rawKey as? String ?: throw UserError("YAML 键名必须是字符串", "YAML keys must be strings")
                    if (key.lowercase() in blockedKeys)
                        throw UserError("配置包含不支持的本地或链式字段：$key", "Unsupported local or chained field: $key")
                    if (rawVal != null) put(key, normalize(rawVal, depth + 1))
                }
            }
            is List<*> -> item.mapNotNull { it?.let { child -> normalize(child, depth + 1) } }
            is String, is Number, is Boolean -> item
            else -> throw UserError("YAML 包含不支持的值类型", "Unsupported YAML value")
        }
    }
    val loaded = try {
        Load(settings).loadFromString(source)
    } catch (_: Exception) {
        throw UserError("YAML 语法无效，请检查配置文件", "Invalid YAML syntax")
    }
    val root = loaded as? Map<*, *>
        ?: throw UserError("YAML 顶层必须是键值对", "YAML root must be a mapping")
    for (unsupported in listOf("proxy-providers","rule-providers","script","sub-rules","tunnels")) {
        if (isNonEmptyValue(root[unsupported]))
            throw UserError("暂不支持包含 $unsupported 的配置", "Profiles with $unsupported are not supported")
    }
    val data = root.filter { (k, v) -> k in listOf("proxies","proxy-groups","rules","dns") && v != null }
    @Suppress("UNCHECKED_CAST")
    val portable = normalize(data, 0) as Fields
    val filtered = portable.toMutableMap()
    filtered["proxies"] = portable.entriesFor("proxies").map { proxy ->
        val rawType = proxy["type"] as? String
            ?: throw UserError("代理节点缺少 type 字段", "Proxy entry is missing type")
        val kind = rawType.lowercase()
        if (proxy["name"] !is String)
            throw UserError("代理节点缺少 name 字段", "Proxy entry is missing name")
        if (kind in setOf("direct","reject","reject-drop","pass","dns","compatible"))
            mapOf("name" to proxy.name,"type" to kind)
        else {
            val normalizedPort = parsePort(proxy["port"])
            if (normalizedPort != null) proxy + ("type" to kind) + ("port" to normalizedPort)
            else proxy + ("type" to kind)
        }
    }
    if ("dns" in portable) {
        val dns = portable.getValue("dns") as? Map<*, *>
            ?: throw UserError("dns 字段格式无效", "Invalid dns section")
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
    private val nameSet = names.toSet()
    val sorted = (order.filter { it in nameSet } + names).distinct()
    val active get() = selected?.takeIf { it in nameSet } ?: sorted.first()

    fun reordered(newOrder: List<String>): Profile {
        require(newOrder.size == names.size && newOrder.toSet() == nameSet)
        // Older documents may have no explicit selection. Pin their effective
        // selection before changing the first row.
        return copy(order = newOrder.toList(), selected = active)
    }

    init {
        val groups = source.entriesFor("proxy-groups")
        val all = (proxies + groups).map { it.name }
        if (names.isEmpty()) throw UserError("配置中未找到可用代理节点", "No usable proxy nodes found")
        if (all.distinct().size != all.size) throw UserError("存在重名的节点或代理组", "Duplicate proxy or group names")
        if (all.any { it.isBlank() || it.length > 200 || it in listOf(SELECT, PROBE, DNS,"RuleProxyApp") ||
            it.uppercase() in setOf("DIRECT","GLOBAL","REJECT","REJECT-DROP","PASS","PASS-RULE","COMPATIBLE") })
            throw UserError("节点或代理组名称无效或与内置名称冲突", "Invalid or reserved proxy/group name")
        val allowedTypes = setOf("anytls","http","hysteria","hysteria2","mieru","shadowtls","snell",
            "socks5","ssh","ss","ssr","trojan","tuic","vless","vmess","wireguard")
        nodes.forEach {
            val type = it["type"] as? String
            if (type !in allowedTypes)
                throw UserError("不支持的节点协议：${type ?: "未知"}", "Unsupported proxy type: ${type ?: "unknown"}")
            val server = it["server"] as? String
            val port = parsePort(it["port"])
            if (server.isNullOrBlank() || port == null || port !in 1..65535)
                throw UserError("节点 ${it.name} 缺少有效的服务器或端口", "Invalid server or port on ${it.name}")
            if (type == "vless" && (it["uuid"] as? String).isNullOrBlank())
                throw UserError("VLESS 节点 ${it.name} 缺少 uuid", "VLESS node ${it.name} is missing uuid")
        }
        groups.forEach { group ->
            if (group["type"] !in setOf("select","url-test","fallback","load-balance") || "use" in group)
                throw UserError("代理组 ${group.name} 使用了不支持的类型或 provider", "Unsupported group type or provider in ${group.name}")
            (group["proxies"] as? List<*>)?.forEach {
                if (it !in all && it !in listOf("DIRECT","REJECT","REJECT-DROP","GLOBAL","PASS","PASS-RULE","COMPATIBLE"))
                    throw UserError("代理组 ${group.name} 引用了不存在的成员", "Group ${group.name} references an unknown member")
            }
        }
        if ("rules" in source) {
            val rules = source["rules"] as? List<*>
                ?: throw UserError("rules 字段必须是列表", "rules must be a list")
            if (!rules.all { it is String && ',' in it })
                throw UserError("存在格式无效的规则项", "Invalid rule entry")
        }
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
