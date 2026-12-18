// Copyright 2026, AsteriskMETA contributors
// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.app.*
import android.content.*
import android.net.*
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import engine.network.PrivateAddressRoutes
import engine.vpn.VpnDefaults
import engine.vpn.hevtun.HevTunNative
import java.io.File
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.time.LocalDate
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.*
import org.json.JSONObject

internal fun Context.command(stop: Boolean=false, boot: Boolean=false) {
    if (Store.stopping || !stop && (Store.starting || Store.core!=null)) return
    val vpn=Store.mode==Mode.VPN
    val service=if (vpn) Tunnel::class.java else RootService::class.java
    val request=Intent(this,service).setAction(when {
        stop -> "stop"
        boot -> "boot"
        else -> "start"
    })
    // A boot request can complete without a dashboard bound to receive the reply.
    if (stop) Store.stopping=true else if (!boot) Store.starting=true
    try {
        if (stop) startService(request) else startForegroundService(request)
    } catch (_: Exception) {
        Store.starting=false
        Store.stopping=false
        Store.message=Store.text("服务启动受限，请检查系统后台限制","Service unavailable. Check background restrictions.")
    }
}

class RootService : Service() {
    private val reporter=EngineReporter()
    private val cycle=Cycle(this,reporter)
    override fun onBind(intent: Intent?): IBinder? =
        if (intent?.action==WATCH_ENGINE) reporter.binder else null
    override fun onUnbind(intent: Intent?): Boolean {
        reporter.detach()
        return super.onUnbind(intent)
    }
    override fun onStartCommand(intent: Intent?,flags: Int,startId: Int) = cycle.accept(intent)
    override fun onDestroy() { cycle.destroy(); super.onDestroy() }
}

class Tunnel : VpnService() {
    private val reporter=EngineReporter(this)
    private val cycle=Cycle(this,reporter)
    override fun onBind(intent: Intent?): IBinder? =
        if (intent?.action==WATCH_ENGINE) reporter.binder else super.onBind(intent)

    override fun onUnbind(intent: Intent?): Boolean {
        if (intent?.action==WATCH_ENGINE) reporter.detach()
        return super.onUnbind(intent)
    }

    override fun onStartCommand(intent: Intent?,flags: Int,startId: Int) = cycle.accept(intent)
    override fun onRevoke() {
        // Android can invoke this on a Binder thread. Serialize shutdown with
        // onStartCommand and cancel any in-flight reconnect before releasing TUN.
        Store.scope.launch { cycle.stop() }
    }
    override fun onDestroy() { cycle.destroy(); super.onDestroy() }

    internal fun managed()=Build.VERSION.SDK_INT>=29 && runCatching { isAlwaysOn }.getOrDefault(false)
    internal fun locked()=Build.VERSION.SDK_INT>=29 && runCatching { isLockdownEnabled }.getOrDefault(false)

    internal fun establish(policy: Policy): ParcelFileDescriptor {
        val b = Builder().setSession("RuleProxy").setMtu(VpnDefaults.MTU)
            .setConfigureIntent(panelIntent())
            .addAddress("172.19.0.1",30).addDnsServer(VpnDefaults.IPV4_DNS)
        // Keep the virtual resolver in the tunnel even though LANs bypass it.
        b.addRoute(VpnDefaults.IPV4_DNS,32)
        PrivateAddressRoutes.ipv4.forEach { b.addRoute(it.address,it.prefixLength) }
        if (policy.ipv6) {
            b.addAddress("fdfe:dcba:9876::1",126)
            PrivateAddressRoutes.ipv6.forEach { b.addRoute(it.address,it.prefixLength) }
        }
        if (policy.apps==null) b.addDisallowedApplication(packageName) else {
            require(policy.apps.isNotEmpty())
            policy.apps.forEach { b.addAllowedApplication(it) }
        }
        return try {
            b.establish() ?: throw UserError("VPN 授权已失效，请重新启动","VPN permission expired. Start again.")
        } catch (_: IllegalStateException) {
            throw UserError("系统未能创建 VPN 接口，请检查 VPN 占用和 TUN 支持","Cannot create VPN interface. Check other VPNs and TUN support.")
        } catch (_: SecurityException) {
            throw UserError("系统拒绝创建 VPN，请检查 VPN 授权","VPN creation denied. Check VPN permission.")
        }
    }
}

private fun Service.panelIntent(): PendingIntent =
    PendingIntent.getActivity(this,0,Intent(this,MainActivity::class.java),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

private class EngineLost : IOException()

private class Cycle(private val service: Service, private val reporter: EngineReporter) {
    private val vpn=service as? Tunnel
    private val requested get()=service.resumeMarker(vpn!=null)
    private fun clearRequest() {
        if (vpn!=null) vpn.endSession() else requested.delete()
    }
    private var job: Job?=null
    private var daemon: RootSession?=null
    private var process: Process?=null
    private var descriptor: ParcelFileDescriptor?=null
    private var bridgeStarted=false
    private var ownsFiles=false
    private val connectivity get()=service.getSystemService(ConnectivityManager::class.java)
    private val changes=object : ConnectivityManager.NetworkCallback() {
        private fun changed() {
            Store.scope.launch {
                Store.clear()
                reporter.invalidate()
                reporter.publish()
            }
        }
        override fun onAvailable(network: Network) = changed()
        override fun onLost(network: Network) = changed()
    }
    private var lastNotification: Pair<String,String>?=null
    private val openPanel by lazy { service.panelIntent() }

    private fun notification(initial: Boolean=false) {
        val stats=Store.stats
        val message=when {
            Store.recovering -> Store.text("正在恢复连接…","Reconnecting…")
            Store.starting -> Store.text("正在连接…","Connecting…")
            "stats" in Store.options -> "↓ ${size(stats.down)}/s   ↑ ${size(stats.up)}/s   ·   ${size(stats.today)}"
            else -> Store.mode.title
        }
        val title=if (initial) "RuleProxy" else "RuleProxy · ${Store.profile?.active.orEmpty()}"
        val pair=title to message
        if (!initial && pair==lastNotification) return
        val manager=service.getSystemService(NotificationManager::class.java)
        if (initial) manager.createNotificationChannel(NotificationChannel("service","RuleProxy",NotificationManager.IMPORTANCE_LOW))
        else if (!manager.areNotificationsEnabled()) return
        val note=Notification.Builder(service,"service")
            .setSmallIcon(android.R.drawable.stat_sys_upload_done).setOnlyAlertOnce(true).setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE).setVisibility(Notification.VISIBILITY_PRIVATE)
            .setContentIntent(openPanel).setContentTitle(title).setContentText(message)
            .setShowWhen(false).build()
        if (initial) service.startForeground(87,note) else runCatching { manager.notify(87,note) }
        lastNotification=pair
    }

    private fun reject(issue: String?=null): Int {
        if (job==null) {
            clearRequest()
            Store.starting=false
            Store.stopping=false
            Store.recovering=false
            issue?.let { Store.message=it }
            reporter.report(issue)
            reporter.publish()
            service.stopSelf()
        }
        return Service.START_NOT_STICKY
    }

    fun accept(intent: Intent?): Int {
        val start=when {
            intent==null -> EngineStart.RECREATE
            intent.action=="stop" -> EngineStart.STOP
            intent.action=="start" -> EngineStart.MANUAL
            intent.action=="boot" -> EngineStart.BOOT
            intent.action==VpnService.SERVICE_INTERFACE || intent.action==null -> EngineStart.SYSTEM
            else -> EngineStart.UNKNOWN
        }
        val consent=vpn==null || start!=EngineStart.STOP && vpn.prepared()
        when (engineDecision(start,job!=null,Store.stopping,requested.isFile,consent,vpn!=null)) {
            EngineDecision.STOP -> { stop(); return Service.START_NOT_STICKY }
            EngineDecision.REJECT -> return reject(if (!consent) Store.text(
                "VPN 授权已失效，请重新启动","Tap Start to approve VPN access.") else null)
            EngineDecision.KEEP -> { reporter.publish(); return Service.START_STICKY }
            EngineDecision.CONNECT -> Unit
        }
        Store.starting=true
        Store.stopping=false
        Store.recovering=start==EngineStart.RECREATE
        Store.message=""
        reporter.report(null)
        try {
            // Promote immediately, before decoding the profile, opening assets
            // or waiting for the application's preferences process.
            notification(initial=true)
            vpn?.resumeMarker()?.createNewFile()
        } catch (_: Exception) {
            service.stopForeground(Service.STOP_FOREGROUND_REMOVE)
            return reject(Store.text("无法启动前台服务，请检查系统限制","Foreground service unavailable. Check system settings."))
        }
        reporter.publish()
        job=Store.scope.launch {
            var failure: String?=null
            try {
                withContext(Dispatchers.IO) { maintain(start) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (BuildConfig.DEBUG) android.util.Log.e("RuleProxy","Lifecycle",e)
                failure=if (e is UserError) Store.text(e.zh,e.en)
                    else Store.text("启动或运行失败，请检查模式、应用和核心日志","Check mode, app selection and core log")
            } finally {
                withContext(NonCancellable) {
                    Store.stopping=true
                    reporter.publish()
                    withContext(Dispatchers.IO) {
                        clearRequest()
                        runCatching { connectivity.unregisterNetworkCallback(changes) }
                        releaseEngine()
                        runCatching { descriptor?.close() }
                        descriptor=null
                        daemon?.let { root ->
                            runCatching { root.stop() }.onFailure {
                                val warning=Store.text("Root 退出未确认，请检查核心诊断日志","Root shutdown unconfirmed. Check diagnostics.")
                                failure=listOfNotNull(failure,warning).joinToString("\n")
                            }
                        }
                        daemon=null
                        if (ownsFiles) {
                            ownsFiles=false
                            File(Store.home,"config.yaml").delete()
                            File(Store.home,"bridge.yaml").delete()
                            File(Store.home,"daemon.json").delete()
                        }
                    }
                    resetStats()
                    failure?.let { Store.message=it }
                    service.stopForeground(Service.STOP_FOREGROUND_REMOVE)
                    job=null
                    Store.starting=false
                    Store.recovering=false
                    Store.stopping=false
                    reporter.report(failure)
                    reporter.publish()
                    service.stopSelf()
                }
            }
        }
        return Service.START_STICKY
    }

    fun stop() {
        clearRequest()
        if (job==null) { reject(); return }
        Store.stopping=true
        reporter.publish()
        job?.cancel()
    }

    // A short-lived dashboard binding alone never owns a session.
    fun destroy() {
        if (job!=null) stop()
    }

    private fun resetStats() {
        Store.clear()
        Store.core=null
        Store.trend=emptyList()
        Store.stats=Stats(today=Store.stats.today)
    }

    private fun releaseEngine() {
        if (bridgeStarted) {
            runCatching { HevTunNative.stopService() }
            bridgeStarted=false
        }
        process?.let {
            it.destroy()
            if (!it.waitFor(3,TimeUnit.SECONDS)) {
                it.destroyForcibly()
                it.waitFor(2,TimeUnit.SECONDS)
            }
        }
        process=null
    }

    private suspend fun maintain(start: EngineStart) {
        val recovery=Recovery()
        val input=service.inputs(start) ?: throw UserError(
            "请检查代理模式、配置和启动选项","Check the engine, profile and startup preferences.")
        Store.initEngine(service,input)
        if (vpn==null && start==EngineStart.RECREATE) {
            // Only a previously authorized, working Root session may resume.
            if (requested.readText()!=Store.mode.name) return
            delay(1500)
        }
        val policy=Store.policy()
        require((policy.mode==Mode.VPN)==(vpn!=null))
        val home=Store.home
        for (name in geoFiles) {
            val target=File(home,name)
            if (!target.exists()) service.assets.open(name).use { target.persist(it.readBytes()) }
        }
        connectivity.registerDefaultNetworkCallback(changes)
        while (true) {
            currentCoroutineContext().ensureActive()
            if (vpn!=null && !vpn.prepared()) throw revoked()
            try {
                runEngine(policy,recovery)
                return
            } catch (e: IOException) {
                currentCoroutineContext().ensureActive()
                if (vpn==null) {
                    // No retry on denied su, rejected startup, ambiguous routing
                    // state or an unconfirmed shutdown. The old shell must
                    // acknowledge cleanup before another Root request.
                    if (e !is EngineLost || !recovery.wasOnline || !requested.isFile) throw e
                    val previous=checkNotNull(daemon)
                    previous.stop()
                    daemon=null
                } else if (!vpn.prepared()) throw revoked()
                val wait=recovery.retryAfter(SystemClock.elapsedRealtime()) ?: throw e
                withContext(Dispatchers.Main) {
                    Store.recovering=true
                    Store.starting=true
                    resetStats()
                    reporter.invalidate()
                    reporter.publish()
                    notification()
                }
                // Hold the VPN descriptor while replacing the failed bridge
                // and core. No new system VPN, permission prompt or bypass.
                releaseEngine()
                delay(wait)
                Store.refreshEngineProfile()
            }
        }
    }

    private fun revoked()=UserError("VPN 授权已失效，请重新启动","Tap Start to approve VPN access.")

    private suspend fun runEngine(policy: Policy, recovery: Recovery) {
        val ports=Ports()
        val core=Core(ports)
        val profile=checkNotNull(Store.profile)
        val config=profile.runtime(ports,policy) + Targets.overrides
        val home=Store.home
        val file=File(home,"config.yaml")
        ownsFiles=true
        file.persist(JSONObject(config).toString().yamlText().toByteArray())
        currentCoroutineContext().ensureActive()
        if (vpn!=null) {
            val path=File(service.applicationInfo.nativeLibraryDir,"libmihomo.so")
            process=ProcessBuilder(path.path,"-d",home.path,"-f",file.path).directory(home)
                .redirectErrorStream(true).redirectOutput(Store.log).start()
        } else {
            daemon=RootSession(service as RootService)
            daemon!!.start(policy,ports,config.getValue("dns") as Map<*,*>)
        }
        val deadline=SystemClock.elapsedRealtime()+25_000
        while (true) {
            delay(150)
            if (SystemClock.elapsedRealtime()>=deadline) throw daemon?.failure() ?: EngineLost()
            if (process?.isAlive==false) throw EngineLost()
            if (daemon?.ready()!=false && runCatching { core.info("version") }.isSuccess) break
        }
        currentCoroutineContext().ensureActive()
        if (vpn!=null) {
            if (!vpn.prepared()) throw revoked()
            if (descriptor==null) descriptor=vpn.establish(policy)
            val bridge=File(home,"bridge.yaml")
            bridge.persist(bridgeConfig(ports,policy.ipv6).toByteArray())
            bridgeStarted=HevTunNative.startService(bridge.path,checkNotNull(descriptor).fd)
            if (!bridgeStarted) throw EngineLost()
            delay(250)
            if (!HevTunNative.isRunning() || process?.isAlive!=true) throw EngineLost()
        }
        withContext(Dispatchers.Main) {
            if (vpn!=null) {
                if (!vpn.prepared() || !vpn.resumeMarker().isFile) throw revoked()
                vpn.sessionMarker().createNewFile()
            } else if (!requested.isFile || requested.readText()!=policy.mode.name) {
                requested.persist(policy.mode.name.toByteArray())
            }
            Store.clear()
            Store.core=core
            Store.starting=false
            Store.recovering=false
            reporter.publish()
            notification()
        }
        recovery.connected(SystemClock.elapsedRealtime())
        val memory=core.watchMemory()
        try { monitor(core) } finally { memory.cancel() }
    }

    private suspend fun monitor(core: Core) {
        var down=0L
        var up=0L
        var previous=SystemClock.elapsedRealtime()
        var failures=0
        var day=LocalDate.now().toString()
        var total=Store.stats.today
        var saved=total
        var checkpoint=previous
        try {
            while (currentCoroutineContext().isActive) {
                delay(1000)
                if (process?.isAlive==false || vpn!=null && !HevTunNative.isRunning()) throw EngineLost()
                try { daemon?.ensureAlive() } catch (_: UserError) { throw EngineLost() }
                val data=runCatching { core.info("connections") }.getOrNull()
                if (data==null) {
                    if (++failures>=4) throw EngineLost()
                    continue
                }
                failures=0
                val rx=data.optLong("downloadTotal")
                val tx=data.optLong("uploadTotal")
                val now=SystemClock.elapsedRealtime()
                val elapsed=(now-previous).coerceAtLeast(1)
                val date=LocalDate.now().toString()
                val received=(rx-down).coerceAtLeast(0)
                val sent=(tx-up).coerceAtLeast(0)
                if (date!=day) { day=date; total=0; saved=-1 }
                total+=received+sent
                if (total!=saved && now-checkpoint>=10_000) {
                    Store.saveUsage(day,total)
                    saved=total
                    checkpoint=now
                }
                val addresses=connectivity.getLinkProperties(connectivity.activeNetwork)?.linkAddresses.orEmpty()
                    .map { it.address }.filterNot { it.isLinkLocalAddress }
                val stats=Stats(received*1000/elapsed,sent*1000/elapsed,
                    data.optJSONArray("connections")?.length() ?: 0,total,core.memoryBytes,
                    addresses.filterIsInstance<Inet4Address>().firstOrNull()?.hostAddress ?: "—",
                    addresses.filterIsInstance<Inet6Address>().firstOrNull()?.hostAddress ?: "—")
                withContext(Dispatchers.Main) {
                    Store.stats=stats
                    Store.trend=(Store.trend+(stats.down to stats.up)).takeLast(60)
                    notification()
                    reporter.publish()
                }
                previous=now
                down=rx
                up=tx
            }
        } finally {
            if (saved!=total) Store.saveUsage(day,total)
        }
    }
}

internal fun size(n: Long): String = when {
    n>=1073741824L -> "%.2f GB".format(n/1073741824.0)
    n>=1048576L -> "%.1f MB".format(n/1048576.0)
    n>=1024 -> "%.1f KB".format(n/1024.0)
    else -> "$n B"
}

internal fun bridgeConfig(ports: Ports, ipv6: Boolean) = buildString {
    appendLine("tunnel:")
    appendLine("  mtu: 1500")
    appendLine("  ipv4: '172.19.0.1'")
    if (ipv6) appendLine("  ipv6: 'fdfe:dcba:9876::1'")
    appendLine("socks5:")
    appendLine("  port: ${ports.mixed}")
    appendLine("  address: '127.0.0.1'")
    appendLine("  udp: 'udp'")
    appendLine("  username: 'bridge'")
    appendLine("  password: '${ports.bridge}'")
    appendLine("misc:")
    appendLine("  log-level: error")
}
