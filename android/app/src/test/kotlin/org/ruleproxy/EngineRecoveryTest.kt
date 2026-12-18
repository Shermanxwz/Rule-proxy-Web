// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import org.junit.Assert.*
import org.junit.Test

class EngineRecoveryTest {
    @Test fun rootNeverInheritsASystemVpnRequest() {
        for (requested in listOf(true,false)) {
            assertEquals(EngineDecision.REJECT,engineDecision(EngineStart.SYSTEM,false,false,requested,true,false))
            assertEquals(if(requested) EngineDecision.CONNECT else EngineDecision.REJECT,
                engineDecision(EngineStart.RECREATE,false,false,requested,true,false))
        }
        val recovery=Recovery()
        assertFalse(recovery.wasOnline)
        recovery.connected(0)
        assertTrue(recovery.wasOnline)
        recovery.retryAfter(1)
        assertFalse(recovery.wasOnline)
    }
    @Test fun onlyAnUnfinishedSessionIsSticky() {
        for (requested in listOf(true,false)) {
            for (start in listOf(EngineStart.MANUAL,EngineStart.BOOT,EngineStart.SYSTEM))
                assertEquals(EngineDecision.CONNECT,engineDecision(start,false,false,requested,true))
            assertEquals(if (requested) EngineDecision.CONNECT else EngineDecision.REJECT,
                engineDecision(EngineStart.RECREATE,false,false,requested,true))
            assertEquals(EngineDecision.REJECT,engineDecision(EngineStart.UNKNOWN,false,false,requested,true))
        }
    }

    @Test fun stopOrConsentLossWinsOverEveryResume() {
        for (action in EngineStart.entries) for (active in listOf(true,false)) for (requested in listOf(true,false)) {
            val revoked=engineDecision(action,active,false,requested,false)
            assertTrue(revoked==EngineDecision.REJECT || revoked==EngineDecision.STOP)
            if (active) assertEquals(EngineDecision.STOP,revoked)
            val stopping=engineDecision(action,active,true,requested,true)
            assertTrue(stopping==EngineDecision.REJECT || stopping==EngineDecision.STOP)
            assertEquals(EngineDecision.STOP,engineDecision(EngineStart.STOP,active,true,requested,true))
        }
    }

    @Test fun duplicateRequestsDoNotReplaceARunningTunnel() {
        for (action in EngineStart.entries) if(action!=EngineStart.STOP)
            assertEquals(EngineDecision.KEEP,engineDecision(action,true,false,true,true))
    }

    @Test fun startupFailureDoesNotSpin() {
        val failures=Recovery()
        assertEquals(listOf(1000L,2000L,4000L,null,null),List(5) { failures.retryAfter(it*10000L) })
    }

    @Test fun repeatedCrashesBackOffAndAStableMinuteResets() {
        val recovery=Recovery()
        val waits=List(10) {
            recovery.connected(it*100_000L)
            recovery.retryAfter(it*100_000L+3000)
        }
        assertEquals(listOf(1000L,2000L,4000L,8000L,16000L,32000L,60000L,60000L,60000L,60000L),waits)
        repeat(100) { assertEquals(60000L,recovery.retryAfter(1_000_000L)) }
        recovery.connected(1_010_000L)
        assertEquals(1000L,recovery.retryAfter(1_070_000L))
    }
}
