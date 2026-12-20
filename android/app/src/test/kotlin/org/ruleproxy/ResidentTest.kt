// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import org.junit.Assert.*
import org.junit.Test

class ResidentTest {
    @Test fun onlyAnUncertainRootGrantOrStopNeedsExplicitReconciliation() {
        for (stage in listOf("denied","missing","timeout"))
            assertTrue(needsRootReview(rootFailure(stage)))
        for (stage in listOf("RP_CONFLICT","RP_BUSY","RP_CHANGED","RP_UNCONFIRMED")) {
            val problem=assertThrows(UserError::class.java) { parseRootReport(listOf(stage)) }
            assertEquals(stage=="RP_UNCONFIRMED",needsRootReview(problem))
        }
        assertFalse(needsRootReview(UserError("配置无效","Invalid configuration")))
    }

    @Test fun independentStartupNeverRacesTheAndroidBootReceiver() {
        for (mode in listOf(Mode.TUN,Mode.TPROXY)) {
            assertTrue(bootEnabled(mode,setOf("boot")))
            for (choices in listOf(setOf(INDEPENDENT),setOf(INDEPENDENT,"boot",VPN_BOOT))) {
                assertTrue(independentEnabled(mode,choices))
                assertFalse(bootEnabled(mode,choices))
                assertFalse(mayResume(mode,choices,true,false,true))
                assertFalse(mayResume(mode,choices,true,true,true))
            }
        }
        assertFalse(independentEnabled(Mode.VPN,setOf(INDEPENDENT)))
        assertFalse(bootEnabled(Mode.VPN,setOf(INDEPENDENT,"boot")))
        assertTrue(bootEnabled(Mode.VPN,setOf(INDEPENDENT,VPN_BOOT)))
    }

    @Test fun rootHandshakeDoesNotConfuseDenialConflictAndStop() {
        val stopped=parseRootReport(listOf("RP_STOPPED"))
        assertEquals(RootState.STOPPED,stopped.state)
        assertNull(stopped.control)
        assertEquals(RootState.REMOVED,parseRootReport(listOf("RP_STOPPED","RP_REMOVED")).state)
        for (stage in listOf("RP_CONFLICT","RP_CHANGED","RP_BUSY","RP_FILES","RP_UNCONFIRMED")) {
            val problem=assertThrows(UserError::class.java) { parseRootReport(listOf("RP_IDLE",stage)) }
            assertEquals(stage,problem.rootStage)
        }
        val denied=assertThrows(UserError::class.java) { parseRootReport(listOf("Permission denied")) }
        assertEquals(rootFailure("denied").zh,denied.zh)
        assertEquals("denied",denied.rootStage)
    }

    @Test fun onlyTheVerifiedSupervisorPublishesCompleteLoopbackCredentials() {
        val token=java.util.UUID.randomUUID().toString()
        val pass=java.util.UUID.randomUUID().toString()
        val reply=parseRootReport(listOf("RP_RUNNING","11011 $token 11012 $pass"))
        assertEquals(RootState.RUNNING,reply.state)
        assertFalse(reply.oldRuntime)
        val old=parseRootReport(listOf("RP_OLD_RUNTIME","RP_RUNNING","11011 $token 11012 $pass"))
        assertTrue(old.oldRuntime)
        assertEquals(RootState.RUNNING,old.state)
        assertFalse(parseRootReport(listOf("RP_OLD_RUNTIME","RP_STOPPED")).oldRuntime)
        assertEquals(11011,reply.control?.api)
        assertEquals(pass,reply.control?.password)
        for (value in listOf("","0 $token 1 $pass","11011 $token 65536 $pass","111 2 3 4")) {
            assertThrows(UserError::class.java) { parseRootReport(listOf("RP_RUNNING",value)) }
        }
    }
}
