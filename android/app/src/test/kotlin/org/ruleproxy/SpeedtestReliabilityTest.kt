// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import java.io.EOFException
import java.net.SocketTimeoutException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SpeedtestReliabilityTest {
    @Test
    fun streamDeadlineGivesSlowSecondStreamFairWindowWithinCap() {
        val m = Meter()
        val first = m.streamDeadline(upload = false, now = 0L, windowNs = 4_000_000_000L, maxCapNs = 8_000_000_000L)
        val second = m.streamDeadline(upload = false, now = 2_500_000_000L, windowNs = 4_000_000_000L, maxCapNs = 8_000_000_000L)
        val capped = m.streamDeadline(upload = false, now = 6_000_000_000L, windowNs = 4_000_000_000L, maxCapNs = 8_000_000_000L)
        assertEquals(4_000_000_000L, first)
        assertEquals(6_500_000_000L, second)
        assertEquals(8_000_000_000L, capped)
    }

    @Test
    fun recordConfirmedTracksIncrementalFixedLengthUploads() {
        val m = Meter()
        m.streamDeadline(upload = true, now = 0L)
        m.recordConfirmed(128L * 1024L, now = 300_000_000L)
        m.recordConfirmed(256L * 1024L, now = 700_000_000L)
        m.recordConfirmed(512L * 1024L, now = 1_100_000_000L)
        val peak = m.peak(upload = true)
        assertNotNull(peak)
        assertTrue(peak!! > 0.0)
    }

    @Test
    fun shouldSettlePartialDownloadEnforcesFloorAndCancellation() {
        assertTrue(shouldSettlePartialDownload(cancelled = false, receivedBytes = 64L * 1024L, eofReached = false))
        assertFalse(shouldSettlePartialDownload(cancelled = false, receivedBytes = 16L * 1024L, eofReached = false))
        assertTrue(shouldSettlePartialDownload(cancelled = false, receivedBytes = 8L * 1024L, eofReached = true))
        assertFalse(shouldSettlePartialDownload(cancelled = true, receivedBytes = 512L * 1024L, eofReached = true))
    }

    @Test
    fun classifySpeedtestErrorMapsStatusAndExceptions() {
        assertEquals("rate_limited", classifySpeedtestError(statusCode = 429))
        assertEquals("forbidden", classifySpeedtestError(statusCode = 403))
        assertEquals("proxy_auth", classifySpeedtestError(statusCode = 407))
        assertEquals("http_502", classifySpeedtestError(statusCode = 502))
        assertEquals("timeout", classifySpeedtestError(error = SocketTimeoutException("Read timed out")))
        assertEquals("reset", classifySpeedtestError(error = EOFException("unexpected end of stream")))
        assertEquals("empty", classifySpeedtestError())
    }

    @Test
    fun uploadFallbacksExcludeEchoingHttpbin() {
        assertFalse(Targets.upFallbacks.any { "httpbin.org" in it })
    }

    @Test
    fun shouldRetryPrimarySkipsForbiddenRateLimitedAndProxyAuth() {
        assertFalse(shouldRetryPrimary("forbidden"))
        assertFalse(shouldRetryPrimary("rate_limited"))
        assertFalse(shouldRetryPrimary("proxy_auth"))
        assertTrue(shouldRetryPrimary("timeout"))
        assertTrue(shouldRetryPrimary("reset"))
        assertTrue(shouldRetryPrimary("http_502"))
        assertTrue(shouldRetryPrimary("empty"))
    }

    @Test
    fun markUploadStartExcludesColdHandshakeFromDuration() {
        val m = Meter()
        // Simulate streamDeadline invoked before cold TLS handshake completes (t=0)
        m.streamDeadline(upload = true, now = 0L)
        // First socket finishes connecting and begins sending headers at t=1.0s
        m.markUploadStart(now = 1_000_000_000L)
        // 1 MiB confirmed 0.25s after sending started -> ~33.6 Mbps, NOT ~6.7 Mbps
        m.recordConfirmed(1024L * 1024L, now = 1_250_000_000L)
        val peak = m.peak(upload = true)
        assertNotNull(peak)
        assertTrue("expected peak > 25 Mbps excluding cold handshake, got $peak", peak!! > 25.0)
    }
}
