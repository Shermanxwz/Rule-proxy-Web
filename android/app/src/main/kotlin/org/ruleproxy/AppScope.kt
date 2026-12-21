// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.UserManager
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

// The signed independent supervisor can notify its own app about a changed
// registry while the UI is detached. No service start, boot permission,
// package identity or routing instruction is accepted from an Intent.
class ScopeRefresh : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action!="org.ruleproxy.CHECK_SCOPE" ||
            !context.getSystemService(UserManager::class.java).isUserUnlocked) return
        val result=goAsync()
        val app=context.applicationContext
        Store.scope.launch {
            try {
                withContext(Dispatchers.IO) { Store.init(app) }
                Resident.packagesChanged()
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
    links: Flow<*>?=null,
    read: ()->AppBindings=Store::bindings
): Unit = coroutineScope {
    if (requested.isEmpty()) kotlinx.coroutines.awaitCancellation()
    val watched=requested+applied.packages.keys
    val signal=Channel<Unit>(Channel.CONFLATED)
    val network=links?.let { launch { it.drop(1).collect { signal.trySend(Unit) } } }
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
                if (read()!=applied) return@coroutineScope
            }
            // Restored selections can include other devices' apps. Leave
            // those pending without waking the radio or polling forever.
            if (attempt<retry.size) withTimeoutOrNull(retry[attempt++]) { signal.receive() }
            else signal.receive()
            delay(200)
        }
    } finally {
        network?.cancel()
        runCatching { context.unregisterReceiver(receiver) }
        signal.close()
    }
}
