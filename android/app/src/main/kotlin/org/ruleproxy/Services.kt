// Copyright 2026, AsteriskMETA contributors
// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.app.*
import android.content.*
import android.net.*
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import engine.network.PrivateAddressRoutes
import engine.vpn.VpnDefaults
import engine.vpn.hevtun.HevTunNative
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.time.LocalDate
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.*
import org.json.JSONObject

internal fun Context.command(stop: Boolean=false) {
    if (Store.starting || !stop && Store.core!=null) return
    val service = if (Store.mode==Mode.VPN) Tunnel::class.java else RootService::class.java
    val request = Intent(this,service).setAction(if (stop) "stop" else "start")
    Store.starting=true
    try { if (stop) startService(request) else startForegroundService(request) }
    catch (e: Exception) {
        Store.starting=false
        Store.message=Store.text("服务启动受限","Service start unavailable")
    }
}

class RootService : Service() {
    private val cycle = Cycle(this)
    override fun onBind(intent: Intent?): IBinder? = null
    override fun onStartCommand(intent: Intent?,flags: Int,startId: Int) = cycle.accept(intent)
    override fun onDestroy() { cycle.stop(); super.onDestroy() }
}

class Tunnel : VpnService() {
    private val cycle = Cycle(this)
    override fun onStartCommand(intent: Intent?,flags: Int,startId: Int) = cycle.accept(intent)
    override fun onRevoke() { cycle.stop() }
    override fun onDestroy() { cycle.stop(); super.onDestroy() }

    internal fun establish(policy: Policy): ParcelFileDescriptor {
        val b = Builder().setSession("RuleProxy").setMtu(VpnDefaults.MTU)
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

private class Cycle(val service: Service) {
    private var job: Job?=null
    private var daemon: RootSession?=null
    private var process: Process?=null
    private var descriptor: ParcelFileDescriptor?=null
    private val connectivity get() = service.getSystemService(ConnectivityManager::class.java)
    private val changes = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { Store.scope.launch { Store.clear() } }
        override fun onLost(network: Network) { Store.scope.launch { Store.clear() } }
    }

    private var lastNotification: Pair<String,String>? = null
    private val openPanel by lazy {
        PendingIntent.getActivity(service,0,Intent(service,MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    private fun notification(initial: Boolean = false) {
        val stats=Store.stats
        val message = if ("stats" in Store.options)
            "↓ ${size(stats.down)}/s   ↑ ${size(stats.up)}/s   ·   ${size(stats.today)}" else Store.mode.title
        val title="RuleProxy · ${Store.profile?.active.orEmpty()}"
        val pair=title to message
        if (!initial && pair==lastNotification) return
        val manager=service.getSystemService(NotificationManager::class.java)
        if (initial) manager.createNotificationChannel(NotificationChannel("service","RuleProxy",NotificationManager.IMPORTANCE_LOW))
        else if (!manager.areNotificationsEnabled()) return
        val note=Notification.Builder(service,"service")
            .setSmallIcon(android.R.drawable.stat_sys_upload_done).setOnlyAlertOnce(true).setOngoing(true)
            .setContentIntent(openPanel).setContentTitle(title).setContentText(message)
            .setShowWhen(false).build()
        if (initial) service.startForeground(87,note) else runCatching { manager.notify(87,note) }
        lastNotification=pair
    }

    fun accept(intent: Intent?): Int {
        Store.init(service)
        if (intent?.action=="stop") { stop(); return Service.START_NOT_STICKY }
        if (job!=null) return Service.START_NOT_STICKY
        if ((service is Tunnel) != (Store.mode==Mode.VPN)) {
            service.stopSelf()
            return Service.START_NOT_STICKY
        }
        Store.message=""
        Store.starting=true
        notification(initial=true)
        job=Store.scope.launch(Dispatchers.IO) {
            var failure: String?=null
            try {
                val policy=Store.policy()
                require((policy.mode==Mode.VPN) == (service is Tunnel))
                val ports=Ports()
                val core=Core(ports)
                val profile=checkNotNull(Store.profile)
                val config=profile.runtime(ports,policy) + Targets.overrides
                val home=Store.home
                for (name in geoFiles) {
                    val target=File(home,name)
                    if (!target.exists()) service.assets.open(name).use { target.persist(it.readBytes()) }
                }
                val file=File(home,"config.yaml")
                file.persist(JSONObject(config).toString().yamlText().toByteArray())
                if (service is Tunnel) {
                    val path=File(service.applicationInfo.nativeLibraryDir,"libmihomo.so")
                    process=ProcessBuilder(path.path,"-d",home.path,"-f",file.path).directory(home)
                        .redirectErrorStream(true).redirectOutput(Store.log).start()
                } else {
                    daemon=RootSession(service as RootService)
                    daemon!!.start(policy,ports,config.getValue("dns") as Map<*,*>)
                }
                val deadline=SystemClock.elapsedRealtime()+25000
                while (true) {
                    delay(150)
                    if (SystemClock.elapsedRealtime()>=deadline) throw daemon?.failure()
                        ?: UserError("核心启动超时，请查看核心诊断日志","Core timed out. Check diagnostics.")
                    check(process?.isAlive!=false)
                    if (daemon?.ready()!=false && runCatching { core.info("version") }.isSuccess) break
                }
                if (service is Tunnel) {
                    descriptor=service.establish(policy)
                    val bridge=File(home,"bridge.yaml")
                    bridge.persist(bridgeConfig(ports,policy.ipv6).toByteArray())
                    check(HevTunNative.startService(bridge.path,descriptor!!.fd))
                    delay(250)
                    check(HevTunNative.isRunning())
                    service.sessionMarker().createNewFile()
                    service.clearRenewal()
                }
                connectivity.registerDefaultNetworkCallback(changes)
                withContext(Dispatchers.Main) {
                    Store.clear()
                    Store.core=core
                    Store.starting=false
                }
                val memory=core.watchMemory()
                try { monitor(core) } finally { memory.cancel() }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (BuildConfig.DEBUG) android.util.Log.e("RuleProxy","Lifecycle",e)
                failure=if (e is UserError) Store.text(e.zh,e.en)
                    else Store.text("启动或运行失败，请检查模式、应用和核心日志","Check mode, app selection and core log")
            } finally {
                withContext(NonCancellable) {
                    Store.starting=true
                    runCatching { connectivity.unregisterNetworkCallback(changes) }
                    withContext(Dispatchers.Main) { Store.clear(); Store.core=null; Store.trend=emptyList() }
                    if (service is Tunnel) service.endSession()
                    descriptor?.let {
                        runCatching { HevTunNative.stopService() }
                        runCatching { it.close() }
                    }
                    process?.let {
                        it.destroy()
                        if (!it.waitFor(3,TimeUnit.SECONDS)) it.destroyForcibly()
                    }
                    daemon?.let { root ->
                        runCatching { root.stop() }.onFailure {
                            val warning=Store.text("Root 退出未确认，请检查核心诊断日志","Root shutdown unconfirmed. Check diagnostics.")
                            failure=listOfNotNull(failure,warning).joinToString("\n")
                        }
                    }
                    File(Store.home,"config.yaml").delete()
                    File(Store.home,"bridge.yaml").delete()
                    File(Store.home,"daemon.json").delete()
                    withContext(Dispatchers.Main) {
                        Store.stats=Stats(today=Store.stats.today)
                        failure?.let { Store.message=it }
                        service.stopForeground(Service.STOP_FOREGROUND_REMOVE)
                        service.stopSelf()
                        Store.starting=false
                    }
                }
            }
        }
        return Service.START_NOT_STICKY
    }

    fun stop() {
        if (service is Tunnel) service.endSession()
        if (job==null) { Store.starting=false; service.stopSelf() }
        else job?.cancel()
    }

    private suspend fun monitor(core: Core) {
        var down=0L
        var up=0L
        var previous=SystemClock.elapsedRealtime()
        var failures=0
        while (currentCoroutineContext().isActive) {
            delay(1000)
            check(process?.isAlive!=false)
            daemon?.ensureAlive()
            if (service is Tunnel) check(HevTunNative.isRunning())
            val data=runCatching { core.info("connections") }.getOrNull()
            if (data==null) { check(++failures<4); continue }
            failures=0
            val rx=data.optLong("downloadTotal")
            val tx=data.optLong("uploadTotal")
            val now=SystemClock.elapsedRealtime()
            val elapsed=(now-previous).coerceAtLeast(1)
            val date=LocalDate.now().toString()
            val start=if (Store.pref("day")==date) Store.prefs.getLong("today",0) else 0L
            val received=(rx-down).coerceAtLeast(0)
            val sent=(tx-up).coerceAtLeast(0)
            val total=start+received+sent
            if (start!=total || Store.pref("day")!=date) Store.prefs.edit().putString("day",date).putLong("today",total).apply()
            val addresses=connectivity.getLinkProperties(connectivity.activeNetwork)?.linkAddresses.orEmpty()
                .map { it.address }.filterNot { it.isLinkLocalAddress }
            val stats=Stats(received*1000/elapsed,sent*1000/elapsed,
                data.optJSONArray("connections")?.length() ?: 0,total,core.memoryBytes,
                addresses.filterIsInstance<Inet4Address>().firstOrNull()?.hostAddress ?: "—",
                addresses.filterIsInstance<Inet6Address>().firstOrNull()?.hostAddress ?: "—")
            Store.stats=stats
            Store.trend=(Store.trend + (stats.down to stats.up)).takeLast(60)
            notification()
            previous=now
            down=rx
            up=tx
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
