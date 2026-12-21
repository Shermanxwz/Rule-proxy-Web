// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.net.ConnectivityManager
import android.net.Network
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.time.LocalDate
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.ruleproxy.Store.text

internal fun needsRootReview(error: Exception) = error is UserError &&
    error.rootStage in setOf("denied","missing","timeout","RP_UNCONFIRMED")

// The dashboard and tile are clients. Closing either never owns the lifetime
// of the root supervisor. No Android service is started in independent mode.
internal object Resident {
    val routeOptions=setOf("ipv6","prefer","wifi","usb","bt","ethernet","boot")
    private val lock=Mutex()
    private val version=AtomicLong()
    private var observer: Job?=null
    // Keep the last visible link across dashboard detach/attach on the same
    // session. No background service or additional polling in independent mode.
    private var links=UplinkState<Network>()
    private var pending: Job?=null
    var publishing by mutableStateOf(false)
        private set
    var needsSync by mutableStateOf(false)
        private set
    var oldRuntime by mutableStateOf(false)
        private set
    var manuallyStopped by mutableStateOf(false)
        private set
    var uncertain by mutableStateOf(false)
        private set
    var stopSent by mutableStateOf(false)
        private set

    private fun withdrawalMessage()=text("已请求停止并暂停自启。恢复 Root 授权后，点检查状态，再关闭独立守护以删除副本。",
        "Stop requested and startup paused. Restore root access, check status and turn off independent mode to remove the files.")

    // A denied status read is not evidence of a stopped session. Avoid
    // repeatedly asking for su whenever SystemUI opens the shade.
    fun restore() {
        uncertain=Store.independent && Store.prefs.getBoolean("root-check-required",false)
        stopSent=uncertain && !ResidentFiles.enabled
    }
    private fun requireCheck(value: Boolean) {
        // A failed privileged read must not authorize another launch. Leave
        // an existing session alone until the user explicitly requests Stop.
        if (value) {
            needsSync=true
            runCatching { ResidentFiles.invalidate() }.onFailure {
                Store.message=text("无法暂停自动启动，请检查存储并手动停止。","Cannot pause startup. Check storage and stop manually.")
            }
        }
        uncertain=value
        stopSent=value && !ResidentFiles.enabled
        Store.prefs.edit().putBoolean("root-check-required",value).apply()
    }
    fun checkStatus() {
        if (!Store.independent || Store.attaching || publishing) return
        Store.message=""
        detach()
        attach(explicit=true)
    }
    private fun issue(e: Exception)=when(e) {
        is UserError -> text(e.zh,e.en)
        else -> text("独立守护操作失败，请检查配置和 Root 权限","Check the profile and root permission.")
    }

    private suspend fun <T> operation(block: ()->T): T =
        lock.withLock { withContext(Dispatchers.IO) { block() } }

    private fun launchSetting(block: ()->Unit) {
        if (publishing || Store.working || Store.stopping || Store.starting) return
        publishing=true
        Store.message=""
        Store.scope.launch {
            try { operation(block) }
            catch (e: Exception) {
                if (Store.independent && !ResidentFiles.enabled) {
                    requireCheck(true)
                    Store.message=withdrawalMessage()
                } else {
                    if (Store.independent && needsRootReview(e)) requireCheck(true)
                    Store.message=issue(e)
                }
            }
            finally { publishing=false }
        }
    }

    fun enable(enabled: Boolean) = launchSetting {
        if (enabled) {
            check(Store.idle && !Store.independent)
            ResidentFiles.publish("boot" in Store.options,rearm=true)
            ResidentFiles.authorize()
            Store.options=Store.options+INDEPENDENT
        } else {
            ResidentFiles.revoke()
            needsSync=true
            check(ResidentFiles.request("remove").state==RootState.REMOVED)
            clear()
            // Never silently fall back to the Android boot receiver.
            Store.options=Store.options-INDEPENDENT-"boot"
        }
        needsSync=false
        manuallyStopped=false
        requireCheck(false)
        Store.savePrefs(syncRoot=false)
    }

    fun boot(enabled: Boolean)=launchSetting {
        check(Store.independent)
        if (!enabled) {
            ResidentFiles.invalidate()
            needsSync=true
            Store.options=Store.options-"boot"
            Store.savePrefs(syncRoot=false)
        }
        ResidentFiles.publish(enabled,rearm=enabled)
        needsSync=false
        if (enabled) {
            ResidentFiles.authorize()
            manuallyStopped=false
            Store.options=Store.options+"boot"
            Store.savePrefs(syncRoot=false)
        }
    }

    // Any interruption leaves the previous on-disk generation unarmed. Rapid
    // changes to the application list are coalesced before one publication.
    fun changed() {
        if (!Store.independent) return
        val id=version.incrementAndGet()
        needsSync=true
        runCatching { ResidentFiles.invalidate() }.onFailure {
            Store.message=text("无法撤销旧配置，请先停止并检查存储","Cannot disarm the old configuration. Stop and check storage.")
        }
        if (uncertain) return
        Store.scope.launch {
            if (id!=version.get()) return@launch
            pending?.cancel()
            pending=Store.scope.launch publishChange@{
                delay(450)
                if (!Store.independent || uncertain || id!=version.get()) return@publishChange
                publishing=true
                try {
                    operation {
                        if (Store.independent && !uncertain && id==version.get()) {
                            ResidentFiles.publish("boot" in Store.options) { version.get()==id && Store.independent && !uncertain }
                            if (version.get()==id) needsSync=false
                        }
                    }
                } catch (e: CancellationException) { throw e }
                catch (e: Exception) {
                    if (needsRootReview(e)) requireCheck(true)
                    Store.message=issue(e)
                }
                finally { publishing=false }
            }
        }
    }

    fun command(stop: Boolean) {
        if (Store.stopping || !stop && (Store.working || publishing || uncertain)) return
        detach()
        Store.message=""
        if (stop) Store.stopping=true else Store.starting=true
        Store.scope.launch {
            var result: RootReport?=null
            try {
                result=operation {
                    if (stop) {
                        // Even if su is refused, disable future launches. Do
                        // not mark the live engine stopped until confirmed.
                        ResidentFiles.revoke()
                        // An explicit status retry is the only operation that
                        // should request access again after a denial.
                        if (uncertain) return@operation null
                        val reply=ResidentFiles.request("stop")
                        check(reply.state in setOf(RootState.STOPPED,RootState.IDLE))
                        reply
                    } else {
                        ResidentFiles.publish("boot" in Store.options)
                        if (Store.stopping) return@operation null
                        ResidentFiles.authorize()
                        needsSync=false
                        ResidentFiles.request("start")
                    }
                }
                if (result!=null) applyReport(result)
                else if (stop) requireCheck(true)
            } catch (e: Exception) {
                Store.message=issue(e)
                if (stop || needsRootReview(e)) {
                    clear()
                    requireCheck(true)
                    needsSync=!ResidentFiles.configured
                }
            } finally {
                if (stop) Store.stopping=false else Store.starting=false
                if (result!=null && !Store.stopping && EngineLink.observing) attach(result)
            }
        }
    }

    fun detach() {
        observer?.cancel()
        observer=null
        Store.attaching=false
    }

    private fun clear() {
        oldRuntime=false
        Store.pendingApps=emptySet()
        links=UplinkState()
        Store.clear()
        Store.core=null
        Store.recovering=false
        Store.waiting=false
        Store.stats=Stats(today=Store.stats.today)
        Store.trend=emptyList()
    }
    private fun applyReport(report: RootReport) {
        if (uncertain) requireCheck(false)
        manuallyStopped=report.state==RootState.STOPPED
        if (manuallyStopped) needsSync=false
        when (report.state) {
            RootState.RUNNING -> {
                val control=checkNotNull(report.control)
                if (Store.core?.ports?.token!=control.token) {
                    clear()
                    Store.core=Core(control)
                }
                oldRuntime=report.oldRuntime
                Store.recovering=false
            }
            RootState.STARTING -> { clear(); Store.recovering=true }
            else -> clear()
        }
        Store.attaching=false
        Store.alwaysOn=false
        Store.lockdown=false
    }

    private fun mayRefresh()=Store.independent && !Store.starting && !Store.stopping &&
        !uncertain && !publishing && ResidentFiles.enabled && ResidentFiles.configured

    // A stale report cannot resurrect a session. Check again while holding
    // the normal console lock, and once more in the privileged watch loop.
    suspend fun packagesChanged() {
        if (!mayRefresh()) return
        val revision=version.get()
        fun current()=mayRefresh() && revision==version.get()
        try {
            operation {
                if (!current()) return@operation
                val report=ResidentFiles.request("status")
                if (report.state!=RootState.RUNNING || report.scopeHash==null || !current()) return@operation
                val first=Store.bindings()
                if (ResidentFiles.scopeHash(first)==report.scopeHash) return@operation
                if (Store.routedPackages.isEmpty()) return@operation
                ResidentFiles.publish("boot" in Store.options,refresh=first,current=::current)
            }
        } catch (e: CancellationException) { throw e }
        catch (e: Exception) {
            if (!Store.stopping) {
                Store.message=issue(e)
                if (needsRootReview(e)) requireCheck(true)
            }
        }
    }

    private suspend fun observeScope(report: RootReport,core: Core)=coroutineScope {
        val tracked=Store.routedPackages
        val bindings=withContext(Dispatchers.IO) { Store.bindings() }
        Store.pendingApps=bindings.pending(tracked)
        // Also covers a missed registry event during boot or dashboard
        // detachment. A stable dashboard requires no additional su session.
        if (tracked.isNotEmpty() && report.scopeHash!=null && report.scopeHash!=ResidentFiles.scopeHash(bindings))
            packagesChanged()
        val watch=if (tracked.isEmpty()) null else launch(Dispatchers.IO) {
            awaitScopeChange(Store.app,tracked,bindings)
            withContext(Dispatchers.Main) { packagesChanged() }
        }
        try { withContext(Dispatchers.IO) { sample(core) } } finally { watch?.cancel() }
    }

    fun attach(initial: RootReport?=null, explicit: Boolean=false) {
        if (uncertain && !explicit) return
        if (observer?.isActive==true || Store.stopping || Store.starting) return
        Store.attaching=initial==null
        observer=Store.scope.launch {
            try {
                var report=initial
                while (isActive && Store.independent) {
                    val state=report ?: operation { ResidentFiles.request("status") }
                    ensureActive()
                    if (!Store.independent) break
                    applyReport(state)
                    if (!ResidentFiles.configured && !manuallyStopped) needsSync=true
                    when (state.state) {
                        RootState.STARTING -> delay(2500)
                        RootState.RUNNING -> observeScope(state,checkNotNull(Store.core))
                        else -> break
                    }
                    report=null
                }
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) {
                Store.attaching=false
                Store.message=issue(e)
                clear()
                requireCheck(e !is UserError || e.rootStage !in setOf("RP_BUSY","RP_CONFLICT","RP_SPAWN"))
            }
        }
    }

    // Checkpoint the last observed counters without saving the API secret.
    // An independent session can continue transferring data with no UI.
    private suspend fun sample(core: Core) {
        val checkpoint=File(Store.app.noBackupFilesDir,"resident-meter")
        val saved=runCatching { checkpoint.readText().split(' ') }.getOrDefault(emptyList())
        val id=core.ports.token.hashCode().toString()
        var day=LocalDate.now().toString()
        var total=Store.readToday()
        var lastDown=if (saved.getOrNull(0)==id) saved.getOrNull(1)?.toLongOrNull() ?: 0 else 0L
        var lastUp=if (saved.getOrNull(0)==id) saved.getOrNull(2)?.toLongOrNull() ?: 0 else 0L
        var time=0L
        var nextSave=0L
        val connectivity=Store.app.getSystemService(ConnectivityManager::class.java)
        val observed=links
        var stream: okhttp3.Call?=null
        var failed=0
        fun save() {
            Store.saveUsage(day,total)
            runCatching { checkpoint.persist("$id $lastDown $lastUp".toByteArray()) }
        }
        try {
            while (currentCoroutineContext().isActive) {
                val visible=EngineLink.visible
                if (visible && stream==null) stream=core.watchMemory()
                if (!visible) { stream?.cancel(); stream=null }
                val activeNetwork=connectivity.activeNetwork
                val properties=connectivity.getLinkProperties(activeNetwork)
                if (activeNetwork!=null) {
                    val connected=observed.available(activeNetwork)
                    val handover=connected && observed.generation>1
                    val changed=properties!=null &&
                        observed.changedPath(activeNetwork,properties.resolverPath())
                    if (connected || changed) {
                        if (handover) core.resetUplink() else core.refreshResolver()
                        currentCoroutineContext().ensureActive()
                        if (Store.core===core && !Store.stopping) ResidentFiles.signalDnsRefresh()
                    }
                } else observed.current?.let { observed.lost(it) }
                val data=runCatching { core.info("connections") }.getOrNull()
                if (data==null) {
                    if (++failed>=2) return
                    delay(1500)
                    continue
                }
                failed=0
                val down=data.optLong("downloadTotal")
                val up=data.optLong("uploadTotal")
                val now=SystemClock.elapsedRealtime()
                val elapsed=(now-time).coerceAtLeast(1)
                val today=LocalDate.now().toString()
                if (day!=today) { day=today; total=0 }
                val rx=if (down>=lastDown) down-lastDown else down
                val tx=if (up>=lastUp) up-lastUp else up
                total+=rx+tx
                val addresses=properties?.linkAddresses.orEmpty()
                    .map { it.address }.filterNot { it.isLinkLocalAddress }
                val stats=Stats(if (time==0L) 0 else rx*1000/elapsed,if (time==0L) 0 else tx*1000/elapsed,
                    data.optJSONArray("connections")?.length() ?: 0,total,core.memoryBytes,
                    addresses.filterIsInstance<Inet4Address>().firstOrNull()?.hostAddress ?: "—",
                    addresses.filterIsInstance<Inet6Address>().firstOrNull()?.hostAddress ?: "—")
                withContext(Dispatchers.Main) {
                    Store.stats=stats
                    Store.trend=(Store.trend+(stats.down to stats.up)).takeLast(60)
                }
                lastDown=down
                lastUp=up
                time=now
                if (now>=nextSave) { save(); nextSave=now+15000 }
                delay(if (visible) 1000 else 5000)
            }
        } finally {
            stream?.cancel()
            if (time>0L) save()
        }
    }
}
