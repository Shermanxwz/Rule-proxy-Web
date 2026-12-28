// Copyright 2026, AsteriskMETA contributors
// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.app.*
import android.content.*
import android.net.*
import android.os.Build
import android.os.Binder
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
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
import java.net.Socket
import java.time.LocalDate
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import org.json.JSONObject

internal fun Context.command(stop: Boolean=false, boot: Boolean=false) {
    if (Store.stopping || !stop && (Store.starting || Store.core!=null)) return
    if (!boot) Store.message=""
    if (Store.independent) {
        if (!boot) Resident.command(stop)
        return
    }
    val vpn=Store.mode==Mode.VPN
    val service=if (vpn) VpnHost::class.java else RootService::class.java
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

// The Android VPN binding can disappear before ActivityManager has processed
// a process death. Own the session in one foreground service, and bind the
// platform VPN interface in the same process only while a session needs it.
class VpnHost : Service() {
    private val reporter=EngineReporter(this)
    private val cycle=Cycle(this,reporter)
    private var tunnel: Tunnel?=null
    private var binding: ServiceConnection?=null

    internal suspend fun bindTunnel() = withContext(Dispatchers.Main) {
        val bound=CompletableDeferred<Tunnel>()
        val conn=object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                if (binding!==this) return
                val instance=(binder as Tunnel.Local).owner
                instance.revoked={ cycle.stop() }
                tunnel=instance
                bound.complete(instance)
            }
            override fun onServiceDisconnected(name: ComponentName) { cycle.stop() }
            override fun onNullBinding(name: ComponentName) { bound.cancel() }
        }
        check(bindService(Intent(this@VpnHost,Tunnel::class.java).setAction(BIND_TUNNEL),conn,BIND_AUTO_CREATE))
        binding=conn
        withTimeoutOrNull(10_000) { bound.await() } ?: throw UserError(
            "系统 VPN 接口未就绪","Android VPN service is unavailable.")
    }

    internal fun releaseTunnel() {
        tunnel?.revoked=null
        tunnel=null
        binding?.let { unbindService(it) }
        binding=null
    }
    internal fun managed()=tunnel?.managed()==true
    internal fun locked()=tunnel?.locked()==true
    internal fun protect(socket: Socket): Boolean = tunnel?.protect(socket)==true
    internal fun underlying(network: Network?): Boolean =
        tunnel?.setUnderlyingNetworks(listOfNotNull(network).toTypedArray())==true
    internal fun establish(policy: Policy,network: Network?)=checkNotNull(tunnel).establish(policy,network)
    override fun onBind(intent: Intent?): IBinder? =
        if (intent?.action==WATCH_ENGINE) reporter.binder else null

    override fun onUnbind(intent: Intent?): Boolean {
        if (intent?.action==WATCH_ENGINE) reporter.detach()
        return super.onUnbind(intent)
    }

    override fun onStartCommand(intent: Intent?,flags: Int,startId: Int) = cycle.accept(intent)
    override fun onDestroy() { cycle.destroy(); super.onDestroy() }
}

private const val BIND_TUNNEL="org.ruleproxy.BIND_TUNNEL"

class Tunnel : VpnService() {
    internal inner class Local : Binder() { val owner get()=this@Tunnel }
    internal var revoked: (() -> Unit)?=null
    override fun onBind(intent: Intent?): IBinder? =
        if (intent?.action==BIND_TUNNEL) Local() else super.onBind(intent)

    override fun onStartCommand(intent: Intent?,flags: Int,startId: Int): Int {
        // Only Android sends the always-on start. Manual and boot requests
        // already target the foreground owner directly.
        if (intent!=null && (intent.action==null || intent.action==SERVICE_INTERFACE) && prepared())
            runCatching { startForegroundService(Intent(this,VpnHost::class.java).setAction(SERVICE_INTERFACE)) }
        stopSelf(startId)
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        Store.scope.launch {
            endSession()
            revoked?.invoke()
            stopSelf()
        }
    }

    internal fun managed()=Build.VERSION.SDK_INT>=29 && runCatching { isAlwaysOn }.getOrDefault(false)
    internal fun locked()=Build.VERSION.SDK_INT>=29 && runCatching { isLockdownEnabled }.getOrDefault(false)

    internal fun establish(policy: Policy,network: Network?): ParcelFileDescriptor {
        val b = Builder().setSession("RuleProxy").setMtu(VpnDefaults.MTU)
            .setConfigureIntent(panelIntent())
            .setUnderlyingNetworks(listOfNotNull(network).toTypedArray())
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

internal fun LinkProperties.resolverPath()=ResolverPath(
    interfaceName,
    linkAddresses.filterNot { it.address.isLinkLocalAddress }.map { "${it.address.hostAddress}/${it.prefixLength}" }.toSet(),
    routes.filter { it.isDefaultRoute }.mapNotNull { it.gateway?.hostAddress }.toSet(),
    dnsServers.mapNotNull { it.hostAddress }
)

private open class EngineLost : IOException()
private class ScopeChanged : EngineLost()

private class Cycle(private val service: Service, private val reporter: EngineReporter) {
    private val vpn=service as? VpnHost
    private val requested get()=service.resumeMarker(vpn!=null)
    private fun clearRequest() {
        if (vpn!=null) vpn.endSession() else requested.delete()
    }
    private var job: Job?=null
    private var daemon: RootSession?=null
    private var process: Process?=null
    @Volatile private var descriptor: ParcelFileDescriptor?=null
    private var vpnPackages: Map<String,Int>?=null
    private var bridgeStarted=false
    private var appRoutes: VpnAppRoutes?=null
    private var ownsFiles=false
    private val connectivity get()=service.getSystemService(ConnectivityManager::class.java)
    private val pulse=Channel<Unit>(Channel.CONFLATED)
    private val uplink=MutableStateFlow<Network?>(null)
    private val scopeChecks=MutableStateFlow(0L)
    private var changes: ConnectivityManager.NetworkCallback?=null
    private var physical: ConnectivityManager.NetworkCallback?=null
    private var flush: Job?=null

    private var dnsRefresh: Job?=null

    init {
        reporter.onDemandChanged={
            pulse.trySend(Unit)
            // A dashboard reattach should also reconcile a package event
            // delayed by the ROM, without restarting an unchanged engine.
            if (reporter.visible) scopeChecks.value++
        }
        reporter.onNodeChanged={ refreshDns() }
    }

    // LinkProperties often changes several times during DHCP or IPv6 renewal.
    // Coalesce on the main dispatcher and never replace a pending handover
    // with a smaller DNS-only refresh. No periodic checks or additional su.
    private fun refreshDns() {
        if (Store.stopping) return
        // Every engine can have pooled DNS on the old node. The Android
        // resolver cache is a separate Root-only operation.
        val core=Store.core ?: return
        val root=daemon
        dnsRefresh?.cancel()
        dnsRefresh=Store.scope.launch {
            delay(250)
            if (Store.core!==core || Store.stopping || daemon!==root) return@launch
            withContext(Dispatchers.IO) {
                core.refreshResolver()
                ensureActive()
                root?.flushDns()
            }
        }
    }

    private fun trackNetwork() {
        val links=UplinkState<Network>()
        val main=Handler(Looper.getMainLooper())
        val readyPhysical=linkedMapOf<Network,NetworkCapabilities>()
        fun changed() {
            if (Store.stopping) return
            uplink.value=links.current
            scopeChecks.value++
            Store.clear()
            reporter.invalidate()
            if (vpn!=null) {
                Store.waiting=links.current==null
                if (descriptor!=null) updateUnderlying()
            }
            // An offline Root boot can publish the core before Android's
            // first default network. Its resolver may already have failed.
            if (links.generation==1 && vpn==null) refreshDns()
            if (links.generation>1) {
                val core=Store.core
                val root=daemon
                if (core!=null || root!=null) {
                    dnsRefresh?.cancel()
                    flush?.cancel()
                    flush=Store.scope.launch(Dispatchers.IO) {
                        val reset=core?.resetUplink()==true
                        root?.flushDns()
                        if (BuildConfig.DEBUG) android.util.Log.i("RuleProxy","Network reset ok=$reset")
                    }
                }
            }
            notification()
            pulse.trySend(Unit)
            reporter.publish()
        }
        val callback=object : ConnectivityManager.NetworkCallback() {
            private var candidate: Network?=null
            fun promoteFallback() {
                if (changes!==this || links.current!=null) return
                val active=connectivity.activeNetwork
                val chosen=if (active!=null && active in readyPhysical) active to readyPhysical.getValue(active)
                    else readyPhysical.entries.firstOrNull()?.toPair()
                if (chosen!=null) {
                    candidate=chosen.first
                    onCapabilitiesChanged(chosen.first,chosen.second)
                }
            }
            override fun onAvailable(network: Network) {
                // Android 8+ immediately follows this with capabilities. Do
                // not synchronously query connectivity inside onAvailable.
                candidate=network
                if (BuildConfig.DEBUG) android.util.Log.i("RuleProxy","Default available=$network")
            }
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (changes!==this) return
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    if (candidate==network) candidate=links.current
                    if (links.lost(network)) changed()
                    return
                }
                if (candidate!=network && links.current!=network) return
                val direct=caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                if (direct) candidate=network
                val updated=if (direct) links.available(network) else links.lost(network)
                if (updated) changed()
                if (!direct && links.current==null) main.post { promoteFallback() }
            }
            override fun onLinkPropertiesChanged(network: Network, props: LinkProperties) {
                if (changes===this && links.changedPath(network,props.resolverPath())) {
                    refreshDns()
                }
            }
            override fun onLost(network: Network) {
                if (changes!==this) return
                if (BuildConfig.DEBUG) android.util.Log.i("RuleProxy","Uplink lost=$network current=${links.current}")
                readyPhysical.remove(network)
                if (network==candidate) candidate=null
                if (links.lost(network)) changed()
                if (links.current==null) main.post { promoteFallback() }
            }
        }
        changes=callback
        connectivity.registerDefaultNetworkCallback(callback,main)
        // Track non-VPN internet networks across both VPN and Root modes so a
        // Wi-Fi <-> cellular handover flushes stale sockets/DNS and never stalls
        // when the fallback radio was already connected before the old radio dropped.
        val transport=object : ConnectivityManager.NetworkCallback() {
            override fun onLost(network: Network) {
                if (physical!==this) return
                readyPhysical.remove(network)
                if (links.current==network) callback.onLost(network)
            }
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (physical!==this) return
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    readyPhysical[network]=caps
                } else {
                    readyPhysical.remove(network)
                }
                if (links.current!=null) return
                main.post {
                    if (physical===this && links.current==null) {
                        if (connectivity.activeNetwork==network || network in readyPhysical) {
                            callback.promoteFallback()
                        }
                    }
                }
            }
        }
        physical=transport
        connectivity.registerNetworkCallback(NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(),transport,main)
    }

    private fun updateUnderlying() {
        val active=uplink.value
        val ok=runCatching { vpn?.underlying(active)==true }.getOrDefault(false)
        if (BuildConfig.DEBUG) android.util.Log.i("RuleProxy","Underlying network=$active ok=$ok")
    }
    private var lastNotification: Pair<String,String>?=null
    private val openPanel by lazy { service.panelIntent() }

    private fun notification(initial: Boolean=false) {
        val stats=Store.stats
        val message=when {
            Store.waiting -> Store.text("等待网络，联网后自动恢复","Waiting for a network")
            Store.starting && Store.pendingApps.isNotEmpty() ->
                Store.text("等待所选应用就绪","Waiting for selected apps")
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
            Store.waiting=false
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
                    val old=changes
                    val radio=physical
                    changes=null
                    physical=null
                    dnsRefresh?.cancelAndJoin()
                    dnsRefresh=null
                    flush?.cancelAndJoin()
                    flush=null
                    uplink.value=null
                    withContext(Dispatchers.IO) {
                        clearRequest()
                        old?.let { runCatching { connectivity.unregisterNetworkCallback(it) } }
                        radio?.let { runCatching { connectivity.unregisterNetworkCallback(it) } }
                        releaseEngine()
                        runCatching { descriptor?.close() }
                        descriptor=null
                        vpnPackages=null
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
                            File(Store.home,"tun-dns").delete()
                        }
                    }
                    resetStats()
                    vpn?.releaseTunnel()
                    failure?.let { Store.message=it }
                    service.stopForeground(Service.STOP_FOREGROUND_REMOVE)
                    job=null
                    Store.starting=false
                    Store.recovering=false
                    Store.waiting=false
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
        Store.pendingApps=emptySet()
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
        appRoutes?.close()
        appRoutes=null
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
        vpn?.bindTunnel()
        if (vpn==null && start==EngineStart.RECREATE) {
            // Only a previously authorized, working Root session may resume.
            if (requested.readText()!=Store.mode.name) return
            delay(1500)
        }
        require((Store.mode==Mode.VPN)==(vpn!=null))
        val home=Store.home
        for (name in geoFiles) {
            val target=File(home,name)
            if (!target.exists()) service.assets.open(name).use { target.persist(it.readBytes()) }
        }
        withContext(Dispatchers.Main) { trackNetwork() }
        var resume=start!=EngineStart.MANUAL
        while (true) {
            currentCoroutineContext().ensureActive()
            if (vpn!=null && !vpn.prepared()) throw revoked()
            if (vpn!=null && uplink.value==null) {
                withContext(Dispatchers.Main) {
                    if (uplink.value==null) {
                        Store.waiting=true
                        notification()
                        reporter.publish()
                    }
                }
                // No timer or radio wake-ups during an offline boot.
                uplink.first { it!=null }
                if (!vpn.prepared()) throw revoked()
            }
            val previousLink=uplink.value
            try {
                // An app can be replaced while the supervisor is recovering.
                // Do not reinstall the previous numeric UID snapshot.
                // A manual start just after unlock can race package restore
                // too. Only previously requested sessions wait indefinitely.
                val bindings=initialBindings(!Store.all && Store.apps.isNotEmpty())
                if (resume && !Store.all && Store.apps.isNotEmpty() && bindings.packages.isEmpty()) {
                    // There is no longer any verified owner for the old
                    // descriptor. Don't keep routing a possibly reused UID,
                    // or give Builder an empty (all-apps) allow-list.
                    descriptor?.close()
                    descriptor=null
                    vpnPackages=null
                    withContext(Dispatchers.Main) {
                        Store.pendingApps=Store.apps
                        notification()
                        reporter.publish()
                    }
                    awaitScopeChange(service,Store.apps,bindings,scopeChecks)
                    continue
                }
                runEngine(Store.policy(bindings),recovery)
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
                val wait=recovery.retryAfter(SystemClock.elapsedRealtime(),e is ScopeChanged)
                resume=true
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
                if (vpn!=null) withTimeoutOrNull(wait) { uplink.first { it!=previousLink } }
                else delay(wait)
                Store.refreshEngineProfile()
            }
        }
    }

    private fun revoked()=UserError("VPN 授权已失效，请重新启动","Tap Start to approve VPN access.")

    private suspend fun runEngine(policy: Policy, recovery: Recovery) {
        // Network callbacks can arrive while su / the native supervisor is
        // starting and Store.core is not available to refresh yet.
        val initialLink=uplink.value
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
            // Android snapshots the allowed UIDs at establish(). Keep the
            // old descriptor until the replacement is live. A normal core
            // recovery with the same owners never replaces the VPN.
            val allowed=policy.packageUids.takeIf { policy.apps!=null }
            if (descriptor==null || vpnPackages!=allowed) {
                val previous=descriptor
                descriptor=vpn.establish(policy,uplink.value)
                vpnPackages=allowed
                previous?.close()
            }
            withContext(Dispatchers.Main) { updateUnderlying() }
            val bridge=File(home,"bridge.yaml")
            bridge.persist(bridgeConfig(ports,policy.ipv6).toByteArray())
            if (policy.nodes.isNotEmpty()) appRoutes=VpnAppRoutes(connectivity,policy,ports)
            bridgeStarted=HevTunNative.startService(bridge.path,checkNotNull(descriptor).fd,appRoutes?.fd ?: -1)
            if (!bridgeStarted) throw EngineLost()
            delay(250)
            if (!HevTunNative.isRunning() || appRoutes?.alive==false || process?.isAlive!=true) throw EngineLost()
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
            if (vpn==null && uplink.value!=null && initialLink!=uplink.value) refreshDns()
            Store.pendingApps=policy.appBindings().pending(Store.routedPackages)
            Store.starting=false
            Store.recovering=false
            reporter.publish()
            notification()
        }
        recovery.connected(SystemClock.elapsedRealtime())
        coroutineScope {
            val exit=(process ?: daemon?.supervisorShell)?.let { child ->
                launch(Dispatchers.IO) {
                    runInterruptible { child.waitFor() }
                    pulse.trySend(Unit)
                }
            }
            val packages=if (Store.routedPackages.isEmpty()) null else launch {
                awaitScopeChange(service,Store.routedPackages,policy.appBindings(),scopeChecks)
                ensureActive()
                // Reuse the supervisor's confirmed cleanup path. A Stop
                // or revoked request always wins over an automatic rebind.
                if (!Store.stopping && requested.isFile) throw ScopeChanged()
            }
            try { monitor(core) } finally { packages?.cancel(); exit?.cancel() }
        }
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
        var memory: okhttp3.Call?=null
        val power=service.getSystemService(PowerManager::class.java)
        var lastPeriod=0L
        try {
            while (currentCoroutineContext().isActive) {
                val visible=reporter.visible
                val showStatistics="stats" in Store.options &&
                    service.getSystemService(NotificationManager::class.java).areNotificationsEnabled()
                val period=samplingInterval(visible,showStatistics,power.isInteractive)
                if (visible && memory==null) memory=core.watchMemory()
                if (!visible) { memory?.cancel(); memory=null }
                if (BuildConfig.DEBUG && period!=lastPeriod)
                    android.util.Log.i("RuleProxy","Monitor period=$period")
                lastPeriod=period
                withTimeoutOrNull(period) { pulse.receive() }
                currentCoroutineContext().ensureActive()
                if (process?.isAlive==false || appRoutes?.alive==false || vpn!=null && !HevTunNative.isRunning()) throw EngineLost()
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
            memory?.cancel()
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
