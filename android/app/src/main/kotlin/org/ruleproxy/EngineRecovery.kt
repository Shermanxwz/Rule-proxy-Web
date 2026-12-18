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
    private var connected = false

    fun connected(now: Long) {
        connected = true
        onlineAt = now
    }

    fun retryAfter(now: Long): Long? {
        if (onlineAt?.let { now - it >= 60_000L } == true) failures = 0
        onlineAt = null
        // Bound cold-start failures. Once a tunnel worked, preserve its
        // descriptor during transient faults and cap retries at one per minute.
        if (!connected && failures >= 3) return null
        val delay = minOf(60_000L, 1_000L shl failures)
        failures = (failures+1).coerceAtMost(6)
        return delay
    }
}
