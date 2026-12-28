// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.content.*
import android.app.Service
import android.database.Cursor
import android.net.Uri
import android.os.*
import android.os.Process
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull

// Only the main process reads preferences. The service requests one coherent
// set of inputs on start, never a serialized profile or the WebDAV account.
// No provider connection is held for the lifetime of the tunnel.
class EngineInputs : ContentProvider() {
    override fun onCreate() = true
    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        check(Binder.getCallingUid()==Process.myUid())
        val app=checkNotNull(context).applicationContext
        Store.init(app)
        val vpn=Store.mode==Mode.VPN
        if (Store.independent || method!=(if (vpn) "vpn" else "root") || Store.profile==null ||
            (arg==EngineStart.BOOT.name && !bootEnabled(Store.mode,Store.options))) return null
        if (vpn && app.prepared() && Store.prefs.getBoolean("needs-vpn-consent",false)) app.clearRenewal()
        return Bundle().apply {
            putString("mode",Store.mode.name)
            putString("id",Store.active)
            putBoolean("all",Store.all)
            putStringArray("apps",Store.apps.toTypedArray())
            if (Store.appNodes.isNotEmpty()) putString("nodes",org.json.JSONObject(Store.appNodes).toString())
            putStringArray("options",Store.options.toTypedArray())
            putBoolean("english",Store.english)
            putLong("today",Store.readToday())
        }
    }

    override fun getType(uri: Uri): String? = null
    override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
        selectionArgs: Array<out String>?, sortOrder: String?): Cursor? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0
}

internal fun Service.inputs(start: EngineStart): Bundle? =
    contentResolver.call(Uri.parse("content://$packageName.engine.inputs"),
        if (this is VpnHost) "vpn" else "root",start.name,null)

internal const val WATCH_ENGINE="org.ruleproxy.WATCH_ENGINE"
private const val WATCH=1
private const val PREFERENCES=2
private const val STATE=3
private const val UNWATCH=4
private const val MSG_PROBE=5
private const val MSG_PROBE_RESULT=6

// Private, same-UID Binder. The dashboard observes state only while visible.
// Android's own VPN binding still goes to VpnService.onBind.
internal class EngineReporter(private val tunnel: VpnHost?=null) {
    var onDemandChanged: () -> Unit={}
    var onNodeChanged: () -> Unit={}
    @Volatile var visible=false
        private set
    private var dashboard: Messenger?=null
    private var revision=0
    private var issue: String?=null
    private val receiver=Messenger(Handler(Looper.getMainLooper()) { msg ->
        if (msg.sendingUid==Process.myUid()) when (msg.what) {
            WATCH -> {
                dashboard=msg.replyTo
                visible=msg.data.getBoolean("visible",true)
                onDemandChanged()
                publish()
            }
            UNWATCH -> if (msg.replyTo==dashboard) detach()
            PREFERENCES -> if (msg.replyTo==dashboard) {
                val show=msg.data.getBoolean("stats")
                Store.options=if(show) Store.options+"stats" else Store.options-"stats"
                Store.english=msg.data.getBoolean("english")
                onDemandChanged()
                val selected=msg.data.getString("selected")
                Store.profile?.let {
                    if (selected!=null && selected in it.names && selected!=it.active) {
                        Store.profile=it.copy(selected=selected)
                        onNodeChanged()
                    }
                }
            }
            MSG_PROBE -> {
                val reply=msg.replyTo
                val id=msg.data.getInt("id")
                val host=msg.data.getString("host").orEmpty()
                val port=msg.data.getInt("port")
                val ipVersion=msg.data.getString("ipVersion")
                if (reply!=null && host.isNotEmpty() && port in 1..65535) {
                    Store.scope.launch(Dispatchers.IO) {
                        val res=runCatching {
                            probeTcpLossJitter(
                                host=host,
                                port=port,
                                ipVersion=ipVersion,
                                protectSocket=tunnel?.let { hostSvc -> { sock -> hostSvc.protect(sock) } },
                            )
                        }.getOrNull()
                        val out=Bundle().apply {
                            putInt("id",id)
                            if (res!=null) {
                                res.lossPct?.let { putDouble("lossPct",it) }
                                res.jitterMs?.let { putDouble("jitterMs",it) }
                                putString("probeKind",res.probeKind)
                                putInt("sent",res.sent)
                                putInt("received",res.received)
                                putInt("lost",res.lost)
                                putInt("spikes",res.retransmitSpikes)
                            }
                        }
                        runCatching { reply.send(Message.obtain(null,MSG_PROBE_RESULT).apply { data=out }) }
                    }
                }
            }
        }
        true
    })
    val binder get()=receiver.binder
    fun detach() { dashboard=null; visible=false; onDemandChanged() }
    fun invalidate() { revision++ }
    fun report(error: String?) { issue=error }

    fun publish() {
        val target=dashboard ?: return
        val s=Store.stats
        val packet=Bundle().apply {
            putBoolean("starting",Store.starting)
            putBoolean("stopping",Store.stopping)
            putBoolean("recovering",Store.recovering)
            putBoolean("waiting",Store.waiting)
            putStringArray("pendingApps",Store.pendingApps.toTypedArray())
            putBoolean("always",tunnel?.managed()==true)
            putBoolean("lockdown",tunnel?.locked()==true)
            putString("error",issue)
            putInt("revision",revision)
            Store.core?.ports?.let {
                putInt("api",it.api)
                putInt("probe",it.probe)
                putString("token",it.token)
                putString("password",it.password)
            }
            putLong("down",s.down)
            putLong("up",s.up)
            putInt("connections",s.connections)
            putLong("today",s.today)
            putLong("memory",s.memory)
            putString("v4",s.v4)
            putString("v6",s.v6)
            putLongArray("trend",Store.trend.flatMap { listOf(it.first,it.second) }.toLongArray())
        }
        try {
            target.send(Message.obtain(null,STATE).apply { data=packet })
            issue=null
        } catch (_: RemoteException) { detach() }
    }
}

internal object EngineLink {
    private var current: Watcher?=null
    private var revision=-1
    private var listeners=0
    private var dashboards=0
    private val probeSeq=AtomicInteger(1)
    private val pendingProbes=ConcurrentHashMap<Int,CompletableDeferred<StabilityResult?>>()
    val visible get()=dashboards>0
    val observing get()=listeners>0
    // A disconnect, failed binding or a detached screen is not proof of an idle engine.
    val statusKnown get()=observing && (if (Store.independent) !Resident.uncertain else current?.reported==true)

    fun attach(dashboard: Boolean=true): ()->Unit {
        val vpn=Store.mode==Mode.VPN
        listeners++
        if (dashboard) dashboards++
        if (Store.independent) {
            release()
            Resident.attach()
        } else if (current?.vpn!=vpn) {
            Resident.detach()
            release()
            val watcher=Watcher(vpn)
            current=watcher
            Store.attaching=true
            val request=Intent(Store.app,if (vpn) VpnHost::class.java else RootService::class.java).setAction(WATCH_ENGINE)
            watcher.bound=runCatching { Store.app.bindService(request,watcher,Context.BIND_AUTO_CREATE) }.getOrDefault(false)
            if (!watcher.bound) watcher.unavailable()
        } else current?.watch()
        var closed=false
        return {
            if (!closed) {
                closed=true
                listeners--
                if (dashboard) dashboards--
                if (listeners==0) {
                    release()
                    Resident.detach()
                } else current?.watch()
            }
        }
    }

    private fun failPendingProbes() {
        for (id in pendingProbes.keys.toList()) {
            pendingProbes.remove(id)?.complete(null)
        }
    }

    fun probeTcpBlocking(
        host: String,
        port: Int,
        ipVersion: String?,
        cancelled: () -> Boolean = { false },
    ): StabilityResult? {
        if (cancelled()) return null
        val watcher=current ?: return null
        val id=probeSeq.getAndIncrement()
        val deferred=CompletableDeferred<StabilityResult?>()
        pendingProbes[id]=deferred
        try {
            watcher.send(MSG_PROBE,Bundle().apply {
                putInt("id",id)
                putString("host",host)
                putInt("port",port)
                if (ipVersion!=null) putString("ipVersion",ipVersion)
            })
            return runBlocking {
                val deadline = System.nanoTime() + 18_000_000_000L
                while (!deferred.isCompleted) {
                    if (cancelled()) return@runBlocking null
                    val remainingMs = (deadline - System.nanoTime()) / 1_000_000L
                    if (remainingMs <= 0L) return@runBlocking null
                    val step = minOf(150L, remainingMs)
                    val got = withTimeoutOrNull(step) { deferred.await() }
                    if (deferred.isCompleted) return@runBlocking got
                }
                deferred.await()
            }
        } finally {
            pendingProbes.remove(id)
        }
    }

    private fun release() {
        failPendingProbes()
        val watcher=current ?: return
        current=null
        Store.attaching=false
        if (watcher.bound) {
            watcher.send(UNWATCH)
            Store.app.unbindService(watcher)
        }
    }

    fun preferences() {
        Store.scope.launch {
            current?.send(PREFERENCES,Bundle().apply {
                putBoolean("stats","stats" in Store.options)
                putBoolean("english",Store.english)
                putString("selected",Store.profile?.active)
            })
        }
    }

    private class Watcher(val vpn: Boolean) : ServiceConnection {
        var bound=false
        var reported=false
        private var remote: Messenger?=null
        private val replies=Messenger(Handler(Looper.getMainLooper()) { msg ->
            if (msg.sendingUid==Process.myUid()) when (msg.what) {
                STATE -> if (this===current && !Store.independent && (Store.mode==Mode.VPN)==vpn) receive(msg.data)
                MSG_PROBE_RESULT -> {
                    val b=msg.data
                    val id=b.getInt("id")
                    val kind=b.getString("probeKind")
                    val res=if (kind!=null) StabilityResult(
                        lossPct=if (b.containsKey("lossPct")) b.getDouble("lossPct") else null,
                        jitterMs=if (b.containsKey("jitterMs")) b.getDouble("jitterMs") else null,
                        probeKind=kind,
                        sent=b.getInt("sent"),
                        received=b.getInt("received"),
                        lost=b.getInt("lost"),
                        retransmitSpikes=b.getInt("spikes"),
                    ) else null
                    pendingProbes.remove(id)?.complete(res)
                }
            }
            true
        })

        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            remote=Messenger(binder)
            watch()
        }
        fun watch()=send(WATCH,Bundle().apply { putBoolean("visible",visible) })
        override fun onServiceDisconnected(name: ComponentName) {
            remote=null
            failPendingProbes()
            if (current!==this || (Store.mode==Mode.VPN)!=vpn) return
            reported=false
            Store.clear()
            Store.core=null
            Store.starting=false
            Store.stopping=false
            Store.recovering=Store.app.resumeMarker(vpn).isFile
            Store.attaching=true
        }
        override fun onNullBinding(name: ComponentName) = unavailable()
        override fun onBindingDied(name: ComponentName) = unavailable()
        fun unavailable() {
            failPendingProbes()
            if (current!==this) return
            reported=false
            Store.attaching=false
            Store.message=Store.text("代理状态不可用，请重新打开应用","Reopen the app to read proxy status.")
        }
        fun send(code: Int, packet: Bundle=Bundle()) {
            try {
                remote?.send(Message.obtain(null,code).apply { replyTo=replies; data=packet })
            } catch (_: RemoteException) { remote=null }
        }

        fun receive(b: Bundle) {
            val token=b.getString("token")
            val changed=Store.core?.ports?.token!=token
            if (changed || revision!=b.getInt("revision")) Store.clear()
            revision=b.getInt("revision")
            if (changed) Store.core=if (token==null) null else Core(Control(
                b.getInt("api"),token,b.getInt("probe"),checkNotNull(b.getString("password"))))
            Store.starting=b.getBoolean("starting")
            Store.stopping=b.getBoolean("stopping")
            Store.recovering=b.getBoolean("recovering")
            Store.waiting=b.getBoolean("waiting")
            Store.pendingApps=b.getStringArray("pendingApps").orEmpty().toSet()
            Store.alwaysOn=b.getBoolean("always")
            Store.lockdown=b.getBoolean("lockdown")
            reported=true
            Store.attaching=false
            b.getString("error")?.let { Store.message=it }
            Store.stats=Stats(b.getLong("down"),b.getLong("up"),b.getInt("connections"),
                if (token==null && b.getLong("today")==0L) Store.stats.today else b.getLong("today"),
                b.getLong("memory"),b.getString("v4","—"),b.getString("v6","—"))
            Store.trend=b.getLongArray("trend")?.toList()?.chunked(2)?.map { it[0] to it[1] }.orEmpty()
        }
    }
}
