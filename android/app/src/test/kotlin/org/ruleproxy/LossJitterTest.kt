// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LossJitterTest {
    @Test
    fun computeLossJitterStats_handlesCleanTimeoutsAndSynRetransmitSpikes() {
        val clean = computeLossJitterStats(listOf(20.0, 24.0, 22.0, 26.0))
        assertEquals(0.0, clean.lossPct!!, 0.01)
        assertEquals(3.3, clean.jitterMs!!, 0.01)
        assertEquals(0, clean.retransmitSpikes)

        val withTimeout = computeLossJitterStats(listOf(20.0, null, 26.0, 22.0))
        assertEquals(25.0, withTimeout.lossPct!!, 0.01)
        assertEquals(5.0, withTimeout.jitterMs!!, 0.01)

        val withSpike = computeLossJitterStats(listOf(18.0, 20.0, 1050.0, 19.0))
        assertEquals(25.0, withSpike.lossPct!!, 0.01)
        assertEquals(1, withSpike.retransmitSpikes)
        assertEquals(1.5, withSpike.jitterMs!!, 0.01)

        val single = computeLossJitterStats(listOf(42.0, null, null))
        assertEquals(66.7, single.lossPct!!, 0.01)
        assertNull(single.jitterMs)

        // Two-sample parity with desktop: one fast sample + one SYN retransmit spike.
        val twoSampleSpike = computeLossJitterStats(listOf(20.0, 1050.0))
        assertEquals(50.0, twoSampleSpike.lossPct!!, 0.01)
        assertEquals(1, twoSampleSpike.retransmitSpikes)
        assertNull(twoSampleSpike.jitterMs)
    }

    @Test
    fun probeTcpLossJitter_fallsBackAcrossUnreachableFirstTarget() {
        val server = ServerSocket(0, 32, InetAddress.getLoopbackAddress())
        val port = server.localPort
        val acceptThread = Thread {
            while (!server.isClosed) {
                try {
                    server.accept().close()
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            // Unreachable RFC 5737 TEST-NET-1 address first, reachable loopback second.
            val unreachable = InetAddress.getByName("192.0.2.1")
            val reachable = InetAddress.getLoopbackAddress()
            val fallback = probeTcpLossJitter(
                host = "dual-stack.invalid",
                port = port,
                count = 4,
                concurrency = 2,
                timeoutMs = 250,
                staggerMs = 0L,
                targetsOverride = listOf(unreachable, reachable),
            )
            assertEquals("tcp", fallback.probeKind)
            assertEquals(0.0, fallback.lossPct!!, 0.01)
            assertNotNull(fallback.jitterMs)
            assertEquals(4, fallback.received)
        } finally {
            server.close()
            acceptThread.join(1000)
        }
    }

    @Test
    fun probeTcpLossJitter_measuresLoopbackAndEnforcesProtectHook() {
        val server = ServerSocket(0, 32, InetAddress.getLoopbackAddress())
        val port = server.localPort
        val acceptThread = Thread {
            while (!server.isClosed) {
                try {
                    server.accept().close()
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            val protectedCalls = AtomicInteger(0)
            val ok = probeTcpLossJitter(
                host = "127.0.0.1",
                port = port,
                count = 6,
                concurrency = 2,
                staggerMs = 0L,
                protectSocket = { protectedCalls.incrementAndGet(); true },
            )
            assertEquals("tcp", ok.probeKind)
            assertEquals(0.0, ok.lossPct!!, 0.01)
            assertNotNull(ok.jitterMs)
            assertEquals(6, protectedCalls.get())

            // When protectSocket refuses a socket (e.g. VPN tunnel unavailable),
            // probe must fail safely without connecting.
            val blocked = probeTcpLossJitter(
                host = "127.0.0.1",
                port = port,
                count = 4,
                concurrency = 2,
                staggerMs = 0L,
                protectSocket = { false },
            )
            assertEquals(100.0, blocked.lossPct!!, 0.01)
            assertNull(blocked.jitterMs)
        } finally {
            server.close()
            acceptThread.join(1000)
        }
    }

    @Test
    fun rankedNodes_sort4OrdersByLossThenJitterThenDelay() {
        val order = listOf("HighLoss", "Untested", "ZeroLossHighJitter", "Best", "WarnLoss")
        val results = mapOf(
            "HighLoss" to Measurement(delay = 30, lossPct = 12.5, jitterMs = 2.0, probeKind = "tcp"),
            "ZeroLossHighJitter" to Measurement(delay = 40, lossPct = 0.0, jitterMs = 8.4, probeKind = "tcp"),
            "Best" to Measurement(delay = 55, lossPct = 0.0, jitterMs = 1.2, probeKind = "tunnel"),
            "WarnLoss" to Measurement(delay = 25, lossPct = 2.5, jitterMs = 3.0, probeKind = "tcp"),
        )
        assertEquals(
            listOf("Best", "ZeroLossHighJitter", "WarnLoss", "HighLoss", "Untested"),
            rankedNodes(order, 4, results),
        )
    }
}
