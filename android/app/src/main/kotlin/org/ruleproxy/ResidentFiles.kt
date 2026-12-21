// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.os.Process
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.TimeUnit
import org.json.JSONObject

internal const val INDEPENDENT="independent-root"
internal fun independentEnabled(mode: Mode, options: Set<String>)=mode!=Mode.VPN && INDEPENDENT in options

internal enum class RootState { IDLE, STOPPED, STARTING, RUNNING, PUBLISHED, REMOVED }
internal class RootReport(val state: RootState,val control: Control?=null,val oldRuntime: Boolean=false,
                          val scopeHash: String?=null)

// '-' represents a selected name without a current UID. It cannot match
// traffic. Never turn a restored string into an extra manifest record.
internal fun scopeManifest(owner: String, uid: Int, requested: Set<String>, packages: Map<String,Int>)=buildString {
    appendLine("$owner $uid")
    for (name in (requested+packages.keys).sorted()) {
        if (name==owner || !name.matches(Regex("[A-Za-z0-9_.]+"))) continue
        val current=packages[name]
        require(current==null || current>=0 && current!=uid && current/100000==uid/100000)
        appendLine("$name ${current ?: "-"}")
    }
}

private fun String.digest()=MessageDigest.getInstance("SHA-256").digest(toByteArray())
    .joinToString("") { "%02x".format(it) }

internal fun parseRootReport(lines: List<String>): RootReport {
    val tag=lines.lastOrNull { it.startsWith("RP_") } ?: throw rootFailure("denied")
    return when (tag) {
        "RP_RUNNING" -> {
            val values=lines.getOrNull(lines.lastIndexOf(tag)+1)?.split(' ').orEmpty()
            fun port(i: Int)=values[i].toIntOrNull()?.takeIf { it in 1..65535 } ?: throw rootFailure("RP_FILES")
            if (values.size!=4 || !listOf(values[1],values[3]).all { it.matches(Regex("[a-f0-9-]{36}")) })
                throw rootFailure("RP_FILES")
            RootReport(RootState.RUNNING,Control(port(0),values[1],port(2),values[3]),
                lines.getOrNull(lines.lastIndexOf(tag)-1)=="RP_OLD_RUNTIME",
                lines.lastOrNull { it.startsWith("RP_SCOPE ") }?.substringAfter(' ')
                    ?.takeIf { it.matches(Regex("[0-9a-f]{64}")) })
        }
        "RP_STARTING" -> RootReport(RootState.STARTING)
        "RP_IDLE" -> RootReport(RootState.IDLE)
        "RP_STOPPED" -> RootReport(RootState.STOPPED)
        "RP_PUBLISHED" -> RootReport(RootState.PUBLISHED)
        "RP_REMOVED" -> RootReport(RootState.REMOVED)
        else -> {
            val reason=rootFailure(tag)
            throw UserError(reason.zh,reason.en,tag)
        }
    }
}

// Called on IO, under the console lock. Only immutable, app-generated paths
// and a program digest cross su. Shell output is private, never logged.
internal object ResidentFiles {
    private val app get()=Store.app
    private val script by lazy {
        require(app.packageName in setOf("org.ruleproxy.android","org.ruleproxy.android.debug"))
        app.rootProgram("resident.sh")
            .replace("__PACKAGE__",app.packageName)
            .replace("__VERSION_CODE__",BuildConfig.VERSION_CODE.toString())
    }
    private val flags get()=app.createDeviceProtectedStorageContext().noBackupFilesDir
    private val marker get()=File(flags,"root-generation")
    private val permit get()=File(flags,"root-enabled")
    val enabled get()=permit.isFile
    fun authorize() {
        if (!permit.exists()) permit.persist("enabled".toByteArray())
    }
    // Reuse the live supervisor's existing observer. No O_CREAT, truncation,
    // token bytes or new su request, including if Stop races this notification.
    fun signalDnsRefresh() {
        runCatching {
            val flags=OsConstants.O_WRONLY or OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC or OsConstants.O_NONBLOCK
            Os.close(Os.open(permit.path,flags,0))
        }
    }
    fun revoke() {
        if (permit.exists() && !permit.delete()) throw rootFailure("RP_FILES")
        invalidate()
    }
    val configured get()=marker.isFile
    fun invalidate() {
        if (marker.exists() && !marker.delete()) throw rootFailure("RP_FILES")
    }

    fun request(vararg args: String): RootReport {
        require(args.all { it.isNotBlank() && '\'' !in it && '\n' !in it })
        val su=suExecutable { File(it).canExecute() }
        val child=try {
            ProcessBuilder(su,"-c","set -- "+args.joinToString(" ") { "'$it'" }+"\n"+script)
                .redirectErrorStream(true).start()
        } catch (_: java.io.IOException) { throw rootFailure("missing") }
        child.outputStream.close()
        if (!child.waitFor(70,TimeUnit.SECONDS)) {
            child.destroy()
            throw rootFailure("timeout")
        }
        val lines=child.inputStream.bufferedReader().use { it.readLines() }
        val report=parseRootReport(lines)
        if (child.exitValue()!=0) throw rootFailure("RP_FILES")
        return report
    }

    fun scopeHash(bindings: AppBindings)=scopeManifest(app.packageName,Process.myUid(),
        Store.routedPackages,bindings.packages).digest()

    fun publish(boot: Boolean, rearm: Boolean=false, refresh: AppBindings?=null, current: ()->Boolean={ true }) {
        val policy=Store.policy(refresh ?: Store.bindings(),refreshResident=refresh!=null)
        if (policy.mode==Mode.VPN || policy.self !in 10000..99999)
            throw UserError("独立守护仅支持机主用户的 Root 模式","Independent mode requires the device owner's root profile.")
        val profile=Store.profile ?: throw UserError("请先导入配置","Import a profile first.")
        val ports=Ports()
        val config=profile.runtime(ports,policy)+Targets.overrides
        val generation=UUID.randomUUID().toString().replace("-","")
        val dir="/data/adb/${app.packageName}.resident/$generation"
        val source=File(app.noBackupFilesDir,"root-stage")
        if (source.exists()) check(source.deleteRecursively())
        check(source.mkdir())
        try {
            for (name in geoFiles) {
                val target=File(Store.home,name)
                if (!target.isFile) app.assets.open(name).use { target.persist(it.readBytes()) }
            }
            val uid=Process.myUid()
            val apps=scopeManifest(app.packageName,uid,Store.routedPackages,policy.packageUids)
            fun put(name: String,value: String)=File(source,name).persist(value.toByteArray())
            put("mode",policy.mode.name)
            put("tun-dns",policy.tunDnsSpec(ports,config.getValue("dns") as Map<*,*>))
            put("apps",apps)
            put("uid",uid.toString())
            put("config.yaml",JSONObject(config).toString().yamlText())
            put("daemon.json",daemonConfig(dir,policy,ports,config.getValue("dns") as Map<*,*>).toString())
            put("control","${ports.api} ${ports.token} ${ports.probe} ${ports.password}\n")
            put("manager.sh",script)
            val digest=script.digest()
            val action=if (!boot) "no" else if (rearm) "enable" else "yes"
            if (!current()) return
            val result=request("publish",generation,source.path,app.applicationInfo.nativeLibraryDir,
                action,digest,Store.home.path)
            check(result.state==RootState.PUBLISHED)
            // The commit point is the matching, non-sensitive generation.
            // If either side is missing or stale, a boot must do nothing.
            if (current()) {
                marker.persist(generation.toByteArray())
                if (refresh!=null && current()) request("refresh",generation)
            }
        } finally {
            source.deleteRecursively()
        }
    }
}
