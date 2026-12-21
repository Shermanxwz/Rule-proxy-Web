// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

internal enum class EngineStart { MANUAL, BOOT, SYSTEM, RECREATE, STOP, UNKNOWN }
internal enum class EngineDecision { CONNECT, KEEP, REJECT, STOP }

// The app's reboot preference never arms a running session by itself. Android
// may separately request its own always-on VPN. Only a sticky restart needs a
// previous, still requested session. A new service never inherits a stop.
internal fun engineDecision(
    start: EngineStart, active: Boolean, stopping: Boolean, requested: Boolean, authorized: Boolean,
    vpn: Boolean=true
): EngineDecision = when {
    start == EngineStart.STOP -> EngineDecision.STOP
    stopping -> EngineDecision.REJECT
    !authorized -> if (active) EngineDecision.STOP else EngineDecision.REJECT
    active -> EngineDecision.KEEP
    start == EngineStart.SYSTEM && !vpn -> EngineDecision.REJECT
    start == EngineStart.UNKNOWN || (start == EngineStart.RECREATE && !requested) -> EngineDecision.REJECT
    else -> EngineDecision.CONNECT
}

// A broken controller or dead native process can recover. Bad profiles,
// permissions and deliberate cancellation never enter the retry loop.
internal class Recovery {
    private var failures = 0
    private var onlineAt: Long? = null
    val wasOnline get() = onlineAt!=null

    fun connected(now: Long) {
        onlineAt = now
    }

    fun retryAfter(now: Long, scopeChanged: Boolean=false): Long {
        if (onlineAt?.let { now - it >= 60_000L } == true) failures = 0
        onlineAt = null
        if (scopeChanged) return 0L
        // Temporary startup failures use the same capped backoff as a
        // running session. A missing network waits for an event instead.
        val delay = minOf(60_000L, 1_000L shl failures)
        failures = (failures+1).coerceAtMost(6)
        return delay
    }
}

internal fun samplingInterval(visible: Boolean, notification: Boolean, interactive: Boolean) = when {
    visible || notification -> 1_000L
    interactive -> 15_000L
    else -> 60_000L
}

// Ignore signal strength, validation probes, bandwidth updates, lease timers
// and address ordering. Android can replace a route or a resolver without
// replacing its Network handle.
internal data class ResolverPath(
    val device: String?,
    val addresses: Set<String>,
    val gateways: Set<String>,
    val resolvers: List<String>
)

// onLost for the old default can arrive after the new network is available.
internal class UplinkState<T: Any> {
    var current: T?=null
        private set
    var generation=0
        private set
    private var path: ResolverPath?=null
    fun changedPath(value: T, next: ResolverPath): Boolean {
        if (current!=value) return false
        val previous=path
        path=next
        return previous!=null && previous!=next
    }
    fun available(value: T): Boolean {
        if (current==value) return false
        current=value
        path=null
        generation++
        return true
    }
    fun lost(value: T): Boolean {
        if (current!=value) return false
        current=null
        path=null
        generation++
        return true
    }
}
