// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.content.Context
import android.content.SharedPreferences
import android.os.Bundle
import android.os.Process
import android.util.AtomicFile
import java.io.File
import java.time.LocalDate
import java.net.NetworkInterface
import java.util.UUID
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean
import androidx.compose.runtime.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import okhttp3.Request
import org.json.JSONObject

internal val geoFiles = listOf("geoip.dat","geosite.dat","country.mmdb","GeoLite2-ASN.mmdb")
internal fun File.persist(bytes: ByteArray) {
    val file = AtomicFile(this)
    val output = file.startWrite()
    try {
        output.write(bytes)
        file.finishWrite(output)
    } catch (e: Throwable) {
        file.failWrite(output)
        throw e
    }
}

internal data class Stats(val down: Long=0, val up: Long=0, val connections: Int=0, val today: Long=0,
                          val memory: Long=0, val v4: String="—", val v6: String="—")

internal fun initialOptions(saved: Set<String>, configured: Boolean): Set<String> =
    if (configured) saved else saved + setOf("dns","selection")

internal object Store {
    lateinit var app: Context
    lateinit var prefs: SharedPreferences
    val scope = CoroutineScope(SupervisorJob()+Dispatchers.Main.immediate)
    val home get() = File(app.filesDir,"core").apply { mkdirs() }
    val log get() = File(app.filesDir,"error.log")
    private val profiles get() = File(app.filesDir,"profiles").apply { mkdirs() }
    private val baseline get() = File(app.filesDir,"last-sync.json")
    var profile by mutableStateOf<Profile?>(null)
    var files by mutableStateOf(listOf<String>())
    var active by mutableStateOf("")
    var core by mutableStateOf<Core?>(null)
    var starting by mutableStateOf(false)
    var recovering by mutableStateOf(false)
    var waiting by mutableStateOf(false)
    var stopping by mutableStateOf(false)
    var attaching by mutableStateOf(false)
    var alwaysOn by mutableStateOf(false)
    var lockdown by mutableStateOf(false)
    var working by mutableStateOf(false)
    var message by mutableStateOf("")
    var status by mutableStateOf("")
    var stats by mutableStateOf(Stats())
    var trend by mutableStateOf(emptyList<Pair<Long,Long>>())
    val results = mutableStateMapOf<String,Measurement>()
    var progress by mutableStateOf("")
    private var probes: Job? = null
    private var generation = 0
    var mode by mutableStateOf(Mode.TPROXY)
    var apps by mutableStateOf(emptySet<String>())
    var pendingApps by mutableStateOf(emptySet<String>())
    val routedPackages get()=requestedPackages(if (all) null else apps,appNodes.keys)
    var appNodes by mutableStateOf(emptyMap<String,String>())
        private set
    var all by mutableStateOf(false)
    var options by mutableStateOf(setOf<String>())
    val independent get() = independentEnabled(mode,options)
    var theme by mutableStateOf(0)
    var english by mutableStateOf(false)
    val checkRoot get() = independent && Resident.uncertain
    val idle get() = !attaching && !starting && !recovering && !waiting && !stopping && core==null && !checkRoot
    val canStop get() = !stopping && (core!=null || recovering || waiting || starting)
    fun text(zh: String, en: String) = if (english) en else zh
    fun pref(name: String) = prefs.getString(name,"").orEmpty()
    private fun file(id: String) = File(profiles,"$id.json")
    fun title(id: String) = pref("name.$id")
    // Bindings are local to this profile. Never put package names in the
    // shared YAML or override the user's separate WebDAV app backup.
    private fun loadNodes() {
        appNodes=if(active.isEmpty()) emptyMap() else readAppNodes(pref("nodes.$active"))
    }

    fun assignNode(members: Set<String>, node: String?) {
        if (!idle || working || active.isEmpty() || members.isEmpty()) return
        if (node!=null && node !in profile?.names.orEmpty()) return
        // Selecting an app can change the roster even if its old pin is unchanged.
        appNodes=editAppNodes(appNodes,if (all) null else apps,members,node)
        savePrefs()
    }
    private fun read(id: String) = Profile.decode(AtomicFile(file(id)).readFully().decodeToString())

    @Synchronized fun init(ctx: Context) {
        if (::app.isInitialized) return
        app = ctx.applicationContext
        prefs = app.getSharedPreferences("private",Context.MODE_PRIVATE)
        mode = Mode.entries.getOrNull(prefs.getInt("mode",0)) ?: Mode.TPROXY
        all = prefs.getBoolean("all",false)
        apps = prefs.getStringSet("apps",emptySet())!!.toSet()
        options = initialOptions(prefs.getStringSet("options",setOf("ipv6","stats"))!!.toSet(),pref("url").isNotEmpty())
        theme = prefs.getInt("theme",0)
        english = prefs.getBoolean("english",false)
        stats=Stats(today=readToday())
        active = pref("active")
        files = profiles.listFiles().orEmpty().filter { it.extension=="json" }.map { it.nameWithoutExtension }.sorted()
        if (active in files) profile = runCatching { read(active) }.getOrNull()
        loadNodes()
        Resident.restore()
        app.updateBootReceiver()
        if (mode==Mode.VPN && VPN_BOOT in options && prefs.getBoolean("needs-vpn-consent",false))
            showConsentReminder()
    }

    // Only the main process owns SharedPreferences. Each service gets a
    // one-time input snapshot and opens the existing profile in private storage.
    fun initEngine(context: Context, input: Bundle) {
        app=context.applicationContext
        mode=Mode.valueOf(checkNotNull(input.getString("mode")))
        all=input.getBoolean("all")
        apps=input.getStringArray("apps").orEmpty().toSet()
        appNodes=readAppNodes(input.getString("nodes").orEmpty())
        options=input.getStringArray("options").orEmpty().toSet()
        english=input.getBoolean("english")
        active=checkNotNull(input.getString("id"))
        profile=read(active)
        stats=Stats(today=input.getLong("today"))
    }

    fun refreshEngineProfile() { profile=read(active) }

    // The running engine alone checkpoints the daily total. Both processes
    // can read it without cross-process SharedPreferences caches.
    private val usage get()=File(app.noBackupFilesDir,"daily-usage")
    fun readToday(): Long {
        val day=LocalDate.now().toString()
        val value=runCatching { AtomicFile(usage).readFully().decodeToString() }.getOrNull()
        if (value!=null) return if (value.startsWith("$day ")) value.substringAfter(' ').toLongOrNull() ?: 0L else 0L
        return if (pref("day")==day) prefs.getLong("today",0L) else 0L
    }
    fun saveUsage(day: String, total: Long) {
        runCatching { usage.persist("$day $total".toByteArray()) }
    }

    fun showConsentReminder() {
        message=text("开机未连接，请点启动重新授权 VPN","Auto connect paused. Tap Start to approve VPN access.")
    }

    fun savePrefs(syncRoot: Boolean=true) {
        // Selection controls capture, not storage. Pins outside the current
        // scope are dormant and must survive preference writes and restarts.
        val encoded=if (appNodes.isEmpty()) "" else JSONObject(appNodes).toString()
        val nodesChanged=active.isNotEmpty() && encoded!=pref("nodes.$active")
        val refresh=independent && syncRoot && (nodesChanged || all!=prefs.getBoolean("all",false) ||
            apps!=prefs.getStringSet("apps",emptySet()) || mode.ordinal!=prefs.getInt("mode",0) ||
            (options.intersect(Resident.routeOptions)!=prefs.getStringSet("options",emptySet())!!.intersect(Resident.routeOptions)))
        val edit=prefs.edit()
        if (nodesChanged) {
            if (encoded.isEmpty()) edit.remove("nodes.$active") else edit.putString("nodes.$active",encoded)
        }
        edit.putInt("mode",mode.ordinal).putBoolean("all",all).putStringSet("apps",apps)
            .putStringSet("options",options).putInt("theme",theme).putBoolean("english",english).apply()
        if (bootEnabled(mode,options)) app.rememberStartupBoot()
        app.updateBootReceiver()
        EngineLink.preferences()
        if (refresh) Resident.changed()
        if (mode!=Mode.VPN || VPN_BOOT !in options) {
            app.clearRenewal()
            if (mode!=Mode.VPN && idle) app.endSession()
        }
    }

    // A cold PackageManager may be able to enumerate an installed application
    // before the single-package UID lookup works. Never use a UID from storage
    // or include uninstalled packages in this fallback.
    fun bindings(): AppBindings {
        val pm=app.packageManager
        val self=Process.myUid()
        val scope=if (all) null else apps
        val flags=android.content.pm.PackageManager.MATCH_DIRECT_BOOT_AWARE or
            android.content.pm.PackageManager.MATCH_DIRECT_BOOT_UNAWARE
        val installed by lazy {
            runCatching { pm.getInstalledApplications(flags).associate { it.packageName to it.uid } }
                .getOrDefault(emptyMap())
        }
        return resolveAppBindings(scope,appNodes,pm::webApp,pm::declaredHost) { packages ->
            resolveSelection(packages,app.packageName,self,
                uid={ pkg -> runCatching { pm.getPackageUid(pkg,flags) }.getOrNull() },
                info={ pkg ->
                    try { pm.getApplicationInfo(pkg,flags).uid }
                    catch (_: android.content.pm.PackageManager.NameNotFoundException) { installed[pkg] }
                    catch (_: RuntimeException) {
                        installed[pkg] ?: throw UserError("无法确认应用身份，请检查读取应用列表权限后重试",
                            "Could not verify application identities. Check app-list permissions and try again.")
                    }
                })
        }
    }

    fun policy(routes: AppBindings=bindings(),refreshResident: Boolean=false): Policy {
        val self=Process.myUid()
        val bindings=routes.packages
        val selected=if (all) null else bindings.keys
        // A previously running independent Root session may lose its
        // last app. Retire stale UIDs while keeping a non-null allow-list
        // with just the platform resolver UIDs until an app returns.
        val keepScope=refreshResident && independent && mode!=Mode.VPN && apps.isNotEmpty()
        if (selected!=null && selected.isEmpty() && !keepScope)
            throw UserError("所选应用尚未就绪，请检查安装状态和读取应用列表权限",
                "Selected apps unavailable. Check installation and app-list access.")
        val uids=bindings.values.distinct().sorted()
        val prefixes = buildList {
            if ("wifi" in options) addAll(listOf("wlan","ap","swlan","softap"))
            if ("usb" in options) addAll(listOf("rndis","usb","ncm"))
            if ("bt" in options) add("bt-pan")
            if ("ethernet" in options) add("eth")
        }
        val sharing = if (mode == Mode.TUN) NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            .map { it.name }.filter { n -> prefixes.any { n.startsWith(it) } } else prefixes.map { "$it+" }
        val strictPrivateDns = runCatching {
            android.provider.Settings.Global.getString(app.contentResolver,"private_dns_mode")
        }.getOrNull().equals("hostname",ignoreCase=true)
        val nodes=nodeAssignments(appNodes,bindings,profile?.names.orEmpty())
        if (nodes.isNotEmpty() && mode==Mode.VPN && android.os.Build.VERSION.SDK_INT<29)
            throw UserError("VPN 指定节点需要 Android 10 或更高版本，请改为默认",
                "Per-app nodes in VPN require Android 10 or later. Choose Default.")
        return Policy(mode,"ipv6" in options,"prefer" in options,selected,uids,self,sharing,strictPrivateDns,bindings,nodes,routes.browsers)
    }

    private fun install(data: Profile, id: String, name: String, subscription: String="") {
        check(id==active || idle)
        file(id).persist(data.json().toString().toByteArray())
        prefs.edit().putString("name.$id",name).putString("active",id).putString("usage.$id",subscription).apply()
        if (id !in files) files = files+id
        active=id
        profile=data
        loadNodes()
        if (independent) Resident.changed()
    }

    suspend fun add(name: String, yaml: String, usage: String="") {
        val parsed = Profile.imported(yaml)
        // DocumentsUI can deliver a tiny file before the new service binding
        // has reported its first state. Never infer that a blind binding is idle.
        withContext(Dispatchers.Main.immediate) {
            val reported = withTimeoutOrNull(8_000L) {
                snapshotFlow { attaching }.first { !it }
                EngineLink.statusKnown
            }
            if (reported != true) throw UserError(
                "暂时无法确认代理状态，请返回应用后重试", "Could not verify proxy status. Reopen the app and try again.")
            if (!idle) throw UserError("请先停止代理再导入配置", "Stop the proxy before importing a profile.")
        }
        install(parsed,UUID.randomUUID().toString(),name,usage)
        clear()
    }

    fun activate(id: String) {
        check(idle && id in files)
        val data = read(id)
        prefs.edit().putString("active",id).apply()
        active=id
        profile=data
        loadNodes()
        clear()
        if (independent) Resident.changed()
    }

    // Only remove the explicitly confirmed local document. Never switch to
    // another node, alter the source file or issue a WebDAV operation.
    fun removeLocal(id: String) = task {
        withContext(Dispatchers.Main.immediate) {
            check(id in files && idle && !independent && !Resident.publishing && EngineLink.statusKnown)
        }
        val local = file(id)
        AtomicFile(local).delete()
        if (local.exists()) throw java.io.IOException("Local profile removal failed")
        withContext(Dispatchers.Main.immediate) {
            val edit = prefs.edit().remove("name.$id").remove("usage.$id").remove("nodes.$id")
            if (active==id) {
                edit.remove("active")
                active=""
                appNodes=emptyMap()
                profile=null
                clear()
            }
            files=files-id
            edit.apply()
        }
    }

    fun choose(node: String) = task {
        val current = checkNotNull(profile)
        require(node in current.names && !starting)
        val live=core
        live?.switch(node)
        install(current.copy(selected=node),active,title(active),pref("usage.$active"))
        EngineLink.preferences()
        if (live!=null && independent && current.active!=node) {
            live.refreshResolver()
            if (live===core && !stopping) ResidentFiles.signalDnsRefresh()
        }
    }
    fun order(names: List<String>, saved: () -> Unit) = task {
        val current = checkNotNull(profile)
        val next = current.reordered(names)
        // Presentation order is not a routing change. Persist just this
        // document, without rearming or restarting an independent Root session.
        file(active).persist(next.json().toString().toByteArray())
        withContext(Dispatchers.Main.immediate) {
            profile = next
            saved()
        }
    }

    fun task(onFailure: () -> Unit = {}, block: suspend () -> Unit) {
        if (working) return
        working=true
        message=""
        scope.launch {
            try { withContext(Dispatchers.IO) { block() } }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) {
                onFailure()
                message = when {
                    e is UserError -> text(e.zh, e.en)
                    e is java.io.IOException -> text("网络或文件读取失败，请检查链接、网络或存储权限","Network or file read failed")
                    else -> text("操作失败，请检查配置、网络或权限","Check your profile, network and permissions")
                }
                if (BuildConfig.DEBUG) android.util.Log.e("RuleProxy",e.javaClass.simpleName,e)
            } finally { working=false }
        }
    }

    var accountRevision by mutableIntStateOf(0)
        private set

    fun saveDav(url: String, user: String, pass: String) {
        status=""
        Dav(url,user,pass)
        if (url!=pref("url") || user!=pref("user")) baseline.delete()
        prefs.edit().putString("url",url).putString("user",user).putString("pass",pass).apply()
        accountRevision++
        status=text("已保存","Saved")
    }
    fun forget() {
        options=initialOptions(options,false)
        prefs.edit().remove("url").remove("user").remove("pass").putStringSet("options",options).apply()
        baseline.delete()
        message=""
        accountRevision++
        status=text("已清除","Cleared")
    }
    fun sync(action: String) = task(onFailure = {
        status=if (action=="check") text("连接测试失败","Connection test failed") else text("上次同步失败","Last sync failed")
    }) {
        status=if (action=="check") text("正在测试连接…","Testing connection…") else text("正在同步…","Syncing…")
        val dav = Dav(pref("url"),pref("user"),pref("pass"))
        if (action=="check") {
            status=if (davOperation { dav.checkConnection() }) text("连接成功 · 云端配置有效","Connected · profile verified")
                else text("连接成功 · 目录中暂无配置","Connected · no profile yet")
            return@task
        }
        if (action=="backup" || action=="restore") {
            if (action=="restore") {
                check(idle)
                val saved = davOperation { dav.apps(null) }
                check(idle)
                apps = saved
                savePrefs()
            } else davOperation { dav.apps(apps) }
        } else {
            check(idle || action=="push")
            val old = if (action=="merge" && baseline.exists()) try { Profile.decode(baseline.readText()) }
                catch (_: Exception) { throw UserError("合并基线无效，请先拉取或上传","Invalid baseline. Pull or push first.") }
                else null
            val (next,remote) = davOperation { dav.sync(action,old,profile,"dns" in options,"selection" in options) }
            if (action!="push") {
                check(idle)
                install(next,active.ifEmpty { UUID.randomUUID().toString() },title(active).ifBlank { text("来自 WebDAV 的配置","WebDAV profile") },pref("usage.$active"))
                clear()
            }
            baseline.persist(remote.json().toString().toByteArray())
        }
        status=when(action) {
            "pull" -> text("已拉取并验证","Pulled and verified")
            "push" -> text("已上传并回读验证","Uploaded and verified")
            "merge" -> text("已合并并验证","Merged and verified")
            "backup" -> text("已备份并验证应用名单","App list backed up and verified")
            else -> text("已恢复应用名单","App list restored")
        }
    }

    fun fetch(url: String) = task {
        val request = try {
            Request.Builder().url(url).build()
        } catch (_: Exception) {
            throw UserError("订阅链接格式无效", "Invalid subscription URL")
        }
        if (!request.isHttps) throw UserError("订阅链接必须使用 HTTPS", "Subscription URL must use HTTPS")
        direct.newCall(request).execute().use {
            if (!it.isSuccessful) throw UserError("订阅下载失败（HTTP ${it.code}）", "Subscription download failed (HTTP ${it.code})")
            val usage = it.header("Subscription-Userinfo").orEmpty()
            val value = it.bounded(LIMIT/2).decodeToString(throwOnInvalidSequence=true)
            add(text("订阅","Subscription")+" "+(files.size+1),value,usage)
        }
    }
    fun geo() = task {
        check(idle)
        val repo = "https://api.github.com/repos/MetaCubeX/meta-rules-dat/releases/latest"
        val client = direct.newBuilder().followRedirects(true).build()
        fun bytes(url: String) = client.newCall(Request.Builder().url(url).build()).execute().use {
            check(it.isSuccessful && it.request.isHttps)
            it.bounded(48*1024*1024)
        }
        val items = JSONObject(bytes(repo).decodeToString()).getJSONArray("assets")
        for (name in geoFiles) {
            val item = (0 until items.length()).map { items.getJSONObject(it) }.single { it.getString("name")==name }
            val data = bytes(item.getString("browser_download_url"))
            val hash = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }
            require(item.getString("digest")=="sha256:$hash")
            File(home,name).persist(data)
        }
        message=text("GEO 已更新","GEO updated")
        if (independent) Resident.changed()
    }

    fun clear() {
        generation++
        cancel()
        results.clear()
    }
    fun cancel() {
        core?.cancel()
        probes?.cancel()
    }
    fun test(speed: Boolean, names: List<String>) {
        if (probes?.isCompleted==false) return
        val api = core ?: return
        val rev = generation
        val nodesByName = profile?.nodes?.associateBy { it.name }.orEmpty()
        val useVpnProtect = mode == Mode.VPN && !independent
        val prefer6Override = if ("prefer" in options && "ipv6" in options) "ipv6-prefer" else null
        api.cancelled.set(false)
        val gate = Semaphore(if (speed) 1 else 8)
        var done=0
        probes=scope.launch {
            progress="0 / ${names.size}"
            try {
                coroutineScope {
                    names.map { name -> launch {
                        gate.withPermit {
                            val value = withContext(Dispatchers.IO) {
                                runCatching {
                                    if (speed) api.speed(
                                        name = name,
                                        node = nodesByName[name],
                                        tcpProber = if (useVpnProtect) { host, port, ipVersion ->
                                            EngineLink.probeTcpBlocking(host, port, ipVersion) { api.cancelled.get() }
                                        } else null,
                                        ipVersionOverride = prefer6Override,
                                    ) else Measurement(api.delay(name))
                                }.getOrDefault(Measurement(null))
                            }
                            ensureActive()
                            if (api === core && rev==generation) {
                                results[name] = if (speed) value else results[name]?.copy(delay=value.delay) ?: value
                                progress="${++done} / ${names.size}"
                            }
                        }
                    } }.joinAll()
                }
            } finally { progress="" }
        }
    }
}
