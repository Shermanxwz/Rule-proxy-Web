// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull

// Saved selections are package names. A running root engine, including
// per-app node and WebAPK overrides, can only match the live UID snapshot.
internal fun Policy.appBindings()=AppBindings(packageUids,browsers)

internal fun requestedPackages(selected: Set<String>?, pins: Set<String>)=selected ?: pins

internal fun AppBindings.pending(requested: Set<String>)=requested - packages.keys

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
internal suspend fun awaitRootScopeChange(
    context: Context, requested: Set<String>, applied: AppBindings,
    read: ()->AppBindings=Store::bindings
) {
    if (requested.isEmpty()) kotlinx.coroutines.awaitCancellation()
    val watched=requested+applied.packages.keys
    val signal=Channel<Unit>(Channel.CONFLATED)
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
                if (read()!=applied) return
            }
            // Restored selections can include other devices' apps. Leave
            // those pending without waking the radio or polling forever.
            if (attempt<retry.size) withTimeoutOrNull(retry[attempt++]) { signal.receive() }
            else signal.receive()
            delay(200)
        }
    } finally {
        runCatching { context.unregisterReceiver(receiver) }
        signal.close()
    }
}
