// Copyright 2026, AsteriskMETA contributors
// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

// asteriskd v2.4.3 requires closed schema-v7 objects including disabled fields.
internal fun daemonConfig(dir: String, policy: Policy, ports: Ports, dns: Map<*,*>): JSONObject {
    require(policy.mode != Mode.VPN)
    val tproxy = policy.mode == Mode.TPROXY
    val fake = tproxy && dns["enhanced-mode"]=="fake-ip"
    val rule = mapOf("enabled" to false,"ssids" to emptyList<String>(),"bssids" to emptyList<String>())
    val control = mapOf("enabled" to false,
        "schedule" to mapOf("enabled" to false,"startCron" to "","stopCron" to ""),
        "wifi" to mapOf("enabled" to false,"connectStart" to rule,"connectStop" to rule,
            "disconnectStart" to rule,"disconnectStop" to rule),
        "keyguard" to mapOf("enabled" to false,"lockStart" to false,"lockStop" to false,
            "unlockStart" to false,"unlockStop" to false))
    val whitelist = tproxy && policy.apps != null
    val appPolicy = mapOf("mode" to if (whitelist) "whitelist" else "global",
        "uids" to if (whitelist) policy.uids else emptyList(),
        "bypassUids" to if (tproxy) listOf(policy.self) else emptyList(),
        "directCidrPathV4" to JSONObject.NULL,"directCidrPathV6" to JSONObject.NULL)
    val network = mapOf("enableIpv6" to policy.ipv6,"disableSystemIpv6" to false,
        "enableLocalDns" to (tproxy && dns["enable"]!=false),"enableFakeDns" to fake,
        "fakeDnsIpv4Pool" to if (fake) (dns["fake-ip-range"] ?: "198.18.0.0/16") else JSONObject.NULL,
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

internal class RootSession(private val app: RootService) {
    private val dir = "/data/adb/${app.packageName}"
    private val daemon = "$dir/asteriskd"
    private val libs = app.applicationInfo.nativeLibraryDir
    private val home = Store.home
    private fun shell(command: String): String {
        val process = ProcessBuilder("su","-c",command).redirectErrorStream(true).start()
        try {
            check(process.waitFor(35,TimeUnit.SECONDS) && process.exitValue()==0)
            return process.inputStream.bufferedReader().readText()
        } finally { if (process.isAlive) process.destroy() }
    }

    private fun ownsProcess() = """
        owned=0
        for pid in $(pidof asteriskd 2>/dev/null || :); do
          if [ "$(readlink /proc/${'$'}pid/exe)" = "$daemon" ]; then owned=1; fi
        done
    """.trimIndent()

    fun start(policy: Policy, ports: Ports, dns: Map<*,*>) {
        File(home,"daemon.json").persist(daemonConfig(dir,policy,ports,dns).toString().toByteArray())
        shell("""
            set -eu
            umask 077
            ${ownsProcess()}
            if [ "${'$'}owned" = 1 ]; then $daemon shutdown >/dev/null; fi
            if grep -q '[[:space:]]@asteriskd[.]control$' /proc/net/unix; then exit 2; fi
            mkdir -p '$dir'
            chmod 700 '$dir'
            cd '$dir'
            cp '$libs/libmihomo.so' mihomo
            cp '$libs/libasteriskd.so' asteriskd
            chmod 700 mihomo asteriskd
            for item in ${(geoFiles + listOf("config.yaml","daemon.json")).joinToString(" ")}; do
              cp '$home/'"${'$'}item" "${'$'}item.new"
              mv -f "${'$'}item.new" "${'$'}item"
            done
            $daemon start --config '$dir/daemon.json' </dev/null >>'$dir/launcher.log' 2>&1 &
        """.trimIndent())
    }
    fun ready(): Boolean = runCatching {
        val response = shell("$daemon status")
        response.contains("\"owner\":\"asteriskmeta\"") && response.contains("\"phase\":\"running\"")
    }.getOrDefault(false)

    fun stop() {
        shell("""
            set -eu
            ${ownsProcess()}
            if [ "${'$'}owned" = 1 ]; then
              $daemon status | grep -q '"owner":"asteriskmeta"'
              $daemon shutdown >/dev/null
            fi
        """.trimIndent())
    }

    fun diagnostics(): String = shell("tail -n 100 '$dir/error.log' 2>/dev/null || tail -n 30 '$dir/launcher.log'")
}
