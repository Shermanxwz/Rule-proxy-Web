// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

// Saved selections are package names. A running engine, including
// per-app node and WebAPK overrides, can only match the live UID snapshot.
internal fun Policy.appBindings()=AppBindings(packageUids,browsers)

internal fun requestedPackages(selected: Set<String>?, pins: Set<String>)=selected ?: pins

internal fun AppBindings.pending(requested: Set<String>)=requested - packages.keys

// Permission ownership is a hint about delegation (billing, account
// providers, etc.), never evidence that a particular connection used it.
// Do not expand the allowed packages, even for privileged system apps.
internal fun relatedApps(
    selected: Set<String>, uids: Map<String,Int>, hosts: (String)->Set<String>
): Map<String,Set<String>> {
    val covered=selected.mapNotNullTo(mutableSetOf()) { uids[it] }
    val result=linkedMapOf<String,MutableSet<String>>()
    for (name in selected) {
        if (name !in uids) continue
        for (host in hosts(name)) {
            val uid=uids[host] ?: continue
            if (uid in covered || uid%100000 !in 10000..19999) continue
            result.getOrPut(host) { linkedSetOf() }.add(name)
        }
    }
    return result
}

internal fun PackageManager.networkHosts(pkg: String): Set<String> = buildSet {
    webApp(pkg)?.let { add(it.browser) }
    val info=runCatching { getPackageInfo(pkg,PackageManager.GET_PERMISSIONS) }.getOrNull() ?: return@buildSet
    val flags=info.requestedPermissionsFlags ?: return@buildSet
    info.requestedPermissions?.forEachIndexed { index, permission ->
        if (!permission.startsWith("android.") && index<flags.size &&
            (flags[index] and PackageInfo.REQUESTED_PERMISSION_GRANTED)!=0) {
            val owner=runCatching { getPermissionInfo(permission,0).packageName }.getOrNull()
            if (owner!=null && owner!=pkg && runCatching {
                checkPermission(android.Manifest.permission.INTERNET,owner)==PackageManager.PERMISSION_GRANTED
            }.getOrDefault(false)) add(owner)
        }
    }
}

// The signed independent supervisor can notify its own app about a changed
// registry while the UI is detached. No service start, boot permission,
// package identity or routing instruction is accepted from an Intent.
class ScopeRefresh : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action!="org.ruleproxy.CHECK_SCOPE") return
        if (BuildConfig.DEBUG) android.util.Log.i("RuleProxy","Received independent scope signal")
        val user=context.getSystemService(UserManager::class.java)
        if (!user.isUserUnlocked) {
            // A single bit is sufficient. No names, UIDs or credentials are
            // accessed before unlock. Close the race with BOOT_COMPLETED.
            val flags=context.createDeviceProtectedStorageContext().getSharedPreferences("startup",Context.MODE_PRIVATE)
            flags.edit().putBoolean(SCOPE_PENDING,true).apply()
            if (!user.isUserUnlocked) return
            flags.edit().remove(SCOPE_PENDING).apply()
        }
        val result=goAsync()
        val app=context.applicationContext
        Store.scope.launch {
            try {
                withContext(Dispatchers.IO) { Store.init(app) }
                Resident.packagesChanged()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // An inaccessible credential store is not permission to
                // publish. The next attachment will repeat the comparison.
                android.util.Log.w("RuleProxy","App scope refresh could not read startup state")
            } finally { result.finish() }
        }
    }
}

// A real boot can briefly report *no* apps. Never translate that into
// an empty allow-list (or a global session). Do not stall a usable subset.
internal suspend fun initialBindings(
    retryEmpty: Boolean, read: ()->AppBindings=Store::bindings
): AppBindings {
    var bindings=read()
    if (retryEmpty) for (ms in listOf(250L,500L,1000L,2000L,4000L)) {
        if (bindings.packages.isNotEmpty()) break
        delay(ms)
        bindings=read()
    }
    return bindings
}

// Register first, then take a fresh snapshot. This also covers installation
// during su approval, profile compilation or establishing the first session.
// A signal is never authority for a UID, even when it came from the system.
internal suspend fun awaitScopeChange(
    context: Context, requested: Set<String>, applied: AppBindings,
    checks: Flow<*>?=null,
    read: ()->AppBindings=Store::bindings
): Unit = coroutineScope {
    if (requested.isEmpty()) kotlinx.coroutines.awaitCancellation()
    val watched=requested+applied.packages.keys
    val signal=Channel<Unit>(Channel.CONFLATED)
    val observer=checks?.let {
        launch(start=CoroutineStart.UNDISPATCHED) { it.drop(1).collect { signal.trySend(Unit) } }
    }
    val receiver=object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action==Intent.ACTION_PACKAGE_REMOVED && intent.getBooleanExtra(Intent.EXTRA_REPLACING,false)) return
            if (intent.data?.schemeSpecificPart in watched || intent.action==Intent.ACTION_USER_UNLOCKED ||
                intent.getStringArrayExtra(Intent.EXTRA_CHANGED_PACKAGE_LIST)?.any { it in watched }==true)
                signal.trySend(Unit)
        }
    }
    fun listen(filter: IntentFilter) {
        if (Build.VERSION.SDK_INT>=33) context.registerReceiver(receiver,filter,Context.RECEIVER_NOT_EXPORTED)
        else context.registerReceiver(receiver,filter)
    }
    try {
        listen(IntentFilter().apply {
            addDataScheme("package")
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_CHANGED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
        })
        listen(IntentFilter().apply {
            addAction(Intent.ACTION_USER_UNLOCKED)
            addAction(Intent.ACTION_EXTERNAL_APPLICATIONS_AVAILABLE)
            addAction(Intent.ACTION_EXTERNAL_APPLICATIONS_UNAVAILABLE)
        })
        val retry=if (applied.pending(requested).isEmpty()) emptyList()
            else listOf(1000L,3000L,10000L,30000L,60000L)
        var attempt=0
        while (true) {
            currentCoroutineContext().ensureActive()
            val fresh=read()
            if (fresh!=applied) {
                // Ignore a transient missing row while the package installer
                // is replacing an APK under the same UID.
                delay(300)
                val confirmed=read()
                if (confirmed==fresh) return@coroutineScope
                if (confirmed!=applied) continue
            }
            // Restored selections can include other devices' apps. Leave
            // those pending without waking the radio or polling forever.
            if (attempt<retry.size) withTimeoutOrNull(retry[attempt++]) { signal.receive() }
            else signal.receive()
            delay(200)
        }
    } finally {
        observer?.cancel()
        runCatching { context.unregisterReceiver(receiver) }
        signal.close()
    }
}
