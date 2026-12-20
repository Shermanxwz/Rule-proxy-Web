// Copyright 2026, AsteriskMETA contributors
// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

// Mihomo accepts a host/prefix, while asteriskd validates the canonical network.
// Adapted from AsteriskMETA's RootConfigBuildContext for the bundled Mihomo.
internal fun fakeDnsPool(value: Any?): String {
    fun invalid(): Nothing = throw UserError(
        "fake-ip-range 需为 IPv4 网段，前缀长度为 1 至 30",
        "Set fake-ip-range to an IPv4 CIDR with a prefix between 1 and 30.")
    val range = when (value) {
        null -> "198.18.0.1/16"
        is String -> value
        else -> invalid()
    }
    val prefix = range.substringAfter('/',"").toIntOrNull()?.takeIf { it in 1..30 } ?: invalid()
    val segments = range.substringBefore('/').split('.')
    if (segments.size != 4) invalid()
    var address = 0L
    for (part in segments) {
        val octet = part.toIntOrNull()?.takeIf { it in 0..255 && it.toString()==part } ?: invalid()
        address = (address shl 8) or octet.toLong()
    }
    val network = address and (-1L shl (32-prefix))
    return listOf(24,16,8,0).joinToString(".") { ((network ushr it) and 255L).toString() } + "/$prefix"
}

// asteriskd v2.5.3 requires closed schema-v7 objects including disabled fields.
internal fun daemonConfig(dir: String, policy: Policy, ports: Ports, dns: Map<*,*>): JSONObject {
    require(policy.mode != Mode.VPN)
    val tproxy = policy.mode == Mode.TPROXY
    val whitelist = tproxy && policy.apps != null
    val fake = tproxy && !whitelist && dns["enable"]!=false &&
        (dns["enhanced-mode"] as? String).equals("fake-ip", ignoreCase = true)
    val rule = mapOf("enabled" to false,"ssids" to emptyList<String>(),"bssids" to emptyList<String>())
    val control = mapOf("enabled" to false,
        "schedule" to mapOf("enabled" to false,"startCron" to "","stopCron" to ""),
        "wifi" to mapOf("enabled" to false,"connectStart" to rule,"connectStop" to rule,
            "disconnectStart" to rule,"disconnectStop" to rule),
        "keyguard" to mapOf("enabled" to false,"lockStart" to false,"lockStop" to false,
            "unlockStart" to false,"unlockStop" to false))
    // asteriskd appends UIDs 0 and 1052 (AID_DNS_TETHER) internally in whitelist mode;
    // include 1051 (AID_DNS) so netd/DnsResolver queries (including DoT 853) never bypass TPROXY.
    val uids = if (whitelist) {
        (policy.uids + AID_DNS - setOf(0, AID_DNS_TETHER, policy.self)).distinct().sorted()
    } else emptyList()
    val appPolicy = mapOf("mode" to if (whitelist) "whitelist" else "global",
        "uids" to uids,
        "bypassUids" to if (tproxy) listOf(policy.self) else emptyList(),
        "directCidrPathV4" to JSONObject.NULL,"directCidrPathV6" to JSONObject.NULL)
    val network = mapOf("enableIpv6" to policy.ipv6,"disableSystemIpv6" to false,
        "enableLocalDns" to (tproxy && dns["enable"]!=false),"enableFakeDns" to fake,
        "enableFakeIcmp" to false,
        "fakeDnsIpv4Pool" to if (fake) fakeDnsPool(dns["fake-ip-range"]) else JSONObject.NULL,
        "ignoredInterfaces" to emptyList<String>(), "virtualInterfaces" to emptyList<String>(),
        "hotspotInterfaces" to policy.sharing,"proxyPrivateCidrs" to emptyList<String>(),
        "bypassPrivateCidrs" to if (tproxy) RootDefaultBypassPrivateCidrs else emptyList(),
        "appPolicy" to appPolicy)
    return JSONObject(mapOf("schemaVersion" to 7,"owner" to "asteriskmeta","coreType" to "mihomo",
        "coreExecutablePath" to "$dir/mihomo","coreConfigPath" to "$dir/config.yaml",
        "statePath" to "$dir/state.json","logPath" to "$dir/asteriskd.log",
        "mode" to if (tproxy) "tproxy" else "tun",
        "core" to mapOf("workingDirectory" to dir,"readinessTimeoutMilliseconds" to 20000,"ageSecretKey" to JSONObject.NULL),
        "network" to network,
        "modeOptions" to mapOf("transparentPort" to if (tproxy) ports.transparent else JSONObject.NULL,
            "tunnelName" to if (tproxy) JSONObject.NULL else "rp0"),
        "matcher" to JSONObject.NULL,"helper" to JSONObject.NULL,"serviceControl" to control,
        "dnsEnhancement" to JSONObject.NULL,"runtimeEventReceiver" to JSONObject.NULL))
}

internal fun suExecutable(available: (String) -> Boolean): String =
    listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/system_ext/bin/su", "/vendor/bin/su")
        .firstOrNull(available) ?: "su"

internal fun rootFailure(stage: String, log: String = ""): UserError = when {
    stage == "RP_CHANGED" -> UserError("应用或配置已更改，请检查所选应用并重新同步","Apps or profile changed. Check selected apps and sync again.")
    stage == "RP_UNCONFIRMED" -> UserError("Root 停止未确认，已禁止自动恢复，请检查守护进程和路由","Automatic recovery disabled. Verify the supervisor and routes before starting again.")
    stage == "RP_CONFLICT" -> UserError("TUN 接口或路由已被占用，请先停止其他代理","TUN interface or route in use. Stop the other proxy first.")
    stage == "RP_BUSY" -> UserError("已有其他 Root 代理在运行，请先停止它", "Stop the other root proxy first")
    stage == "RP_FILES" -> UserError("Root 运行文件准备失败，请检查存储空间和权限", "Root setup failed. Check storage and permissions.")
    stage == "RP_AUTH" -> UserError("Root 会话中断，请重新授权", "Root session ended. Check authorization.")
    stage == "RP_SPAWN" || stage == "RP_READY" -> when {
        log.contains("Table does not exist", true) || log.contains("apply_rules",true) ->
            UserError("系统无法安装透明代理规则，请检查内核模块或使用 VPN Service","Cannot install proxy rules. Check kernel support or use VPN Service.")
        log.contains("invalid config", true) || log.contains("config_invalid", true) ||
            log.contains("invalid runtime configuration", true) -> UserError("Root 配置校验失败，请查看核心诊断日志", "Root configuration rejected. Check diagnostics.")
        log.contains("address already in use",true) -> UserError("代理端口已被占用，请重试", "Proxy port in use. Try again.")
        log.contains("permission denied", true) || log.contains("not permitted", true) ->
            UserError("系统限制了 Root 网络操作，请检查授权或使用 VPN Service", "Root networking blocked. Check permissions or use VPN Service.")
        else -> UserError("Root 路由未就绪，请查看核心诊断日志或使用 VPN Service", "Root routing unavailable. Check diagnostics or use VPN Service.")
    }
    stage == "timeout" -> UserError("Root 授权超时，请在管理器中允许 RuleProxy", "Root request timed out. Allow RuleProxy in your root manager.",stage)
    stage == "denied" -> UserError("未获 Root 授权，请在管理器中允许 RuleProxy", "Grant RuleProxy root access in your root manager.",stage)
    else -> UserError("未找到可用的 su，请检查 Root 环境或使用 VPN Service", "No usable su. Check root setup or choose VPN Service.",stage)
}

internal fun android.content.Context.rootProgram(file: String): String {
    fun asset(name: String)=assets.open(name).bufferedReader().use { it.readText() }
    return asset(file).replace("# ROOT_DNS_HELPERS",asset("root-dns.sh"))
}

// No second su request on rejection, shutdown or failure. Only a fixed start/flush/stop
// handshake crosses stdin. Database fields and YAML never enter shell commands.
internal class RootSession(private val app: RootService) {
    private val dir = "/data/adb/${app.packageName}"
    private val stdinLock = Any()
    private var process: Process? = null
    val supervisorShell get() = process
    private var reader: Thread? = null
    @Volatile private var stage = "denied"
    @Volatile private var launched = false
    @Volatile private var exited = false
    @Volatile private var log = ""

    private fun readStatus(p: Process) {
        p.inputStream.bufferedReader().use { input ->
            while (true) {
                when (val line = input.readLine() ?: break) {
                    "RP_AUTH", "RP_FILES", "RP_BUSY", "RP_CONFLICT", "RP_READY" -> stage = line
                    "RP_SPAWN" -> { launched = true; stage = line }
                    "RP_CHILD_EXIT" -> synchronized(stdinLock) { runCatching { p.outputStream.close() } }
                    "RP_EXIT" -> exited = true
                    "RP_LOG" -> { log = input.readText().takeLast(16000); break }
                }
            }
        }
    }

    suspend fun start(policy: Policy, ports: Ports, dns: Map<*,*>) {
        val home = Store.home
        File(home,"daemon.json").persist(daemonConfig(dir,policy,ports,dns).toString().toByteArray())
        File(home,"tun-dns").persist(policy.tunDnsSpec(ports,dns).toByteArray())
        val args = listOf(dir, app.applicationInfo.nativeLibraryDir, home.path)
        require(args.all { it.startsWith("/") && '\'' !in it && '\n' !in it })
        val script = app.rootProgram("root-session.sh")
        val su = suExecutable { File(it).canExecute() }
        val p = try {
            ProcessBuilder(su, "-c", "set -- " + args.joinToString(" ") { "'$it'" } +
                " ${policy.mode.name} $TUN_RULE_PRIORITY $TUN_ROUTE_TABLE\n" + script)
                .redirectErrorStream(true).start()
        } catch (_: java.io.IOException) { throw rootFailure("missing") }
        process = p
        reader = kotlin.concurrent.thread(isDaemon = true, name = "root-status") {
            runCatching { readStatus(p) }
        }
        val deadline = android.os.SystemClock.elapsedRealtime() + 35000
        while (stage != "RP_AUTH") {
            ensureAlive()
            if (android.os.SystemClock.elapsedRealtime() >= deadline) throw rootFailure("timeout")
            kotlinx.coroutines.delay(80)
        }
        synchronized(stdinLock) {
            p.outputStream.apply { write("start\n".toByteArray()); flush() }
        }
    }

    fun flushDns(): Boolean = synchronized(stdinLock) {
        val p = process ?: return false
        if (!p.isAlive || exited || stage != "RP_READY") return false
        runCatching {
            p.outputStream.apply { write("flush\n".toByteArray()); flush() }
            true
        }.getOrDefault(false)
    }

    fun ensureAlive() {
        if (process?.isAlive != true || exited) {
            reader?.join(1000)
            throw rootFailure(stage,log)
        }
    }

    fun ready(): Boolean {
        ensureAlive()
        return stage == "RP_READY"
    }

    fun failure() = rootFailure(stage,log)

    fun stop() {
        val p = process ?: return
        synchronized(stdinLock) { runCatching { p.outputStream.close() } }
        if (!p.waitFor(if (launched) 32L else 5L,TimeUnit.SECONDS) && !launched) p.destroy()
        reader?.join(1000)
        if (launched) {
            runCatching { Store.log.writeText(log) }
            check(exited)
        }
    }
}
