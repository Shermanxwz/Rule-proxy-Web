// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import org.junit.Assert.*
import org.junit.Test

class EngineRecoveryTest {
    @Test fun delegationHintsIgnoreSharedOwnersAndNeverChangeTheAllowList() {
        val selected=setOf("storefront","reader","unavailable")
        val packageIds=mapOf("storefront" to 10105,"reader" to 10109,"browser" to 10142,
            "pay" to 10123,"same" to 10105,"os" to 1000,"other" to 10101)
        val hints=relatedApps(selected,packageIds) { name ->
            when (name) {
                "storefront" -> setOf("pay","os","absent","same","reader")
                "reader" -> setOf("pay","browser")
                else -> error("queried unrelated or unavailable package")
            }
        }
        assertEquals(mapOf("pay" to setOf("storefront","reader"),"browser" to setOf("reader")),hints)
        assertEquals(setOf("storefront","reader","unavailable"),selected)
        assertTrue(relatedApps(selected+"pay"+"browser",packageIds) { setOf("pay","browser") }.isEmpty())
    }

    @Test fun missingAtBootIsNeverGlobalAndReappearingAppsReplaceTheUidSnapshot() {
        val selected=setOf("early","late")
        val pins=setOf("late","other")
        assertEquals(selected,requestedPackages(selected,pins))
        assertEquals(pins,requestedPackages(null,pins))
        val first=AppBindings(mapOf("early" to 10120),emptyMap())
        val complete=AppBindings(first.packages+("late" to 10122),emptyMap())
        assertEquals(setOf("late"),first.pending(selected))
        assertTrue(complete.pending(selected).isEmpty())
        assertNotEquals(first,complete)
        assertNotEquals(complete,complete.copy(packages=complete.packages+("late" to 10123)))
        assertEquals(complete,complete.copy(packages=complete.packages.toList().reversed().toMap()))
        val recovery=Recovery()
        recovery.connected(10)
        assertEquals(0L,recovery.retryAfter(15,scopeChanged=true))
        assertFalse(recovery.wasOnline)
        assertEquals(1000L,recovery.retryAfter(25))
    }

    @Test fun emptyAtBootRetriesButAPartialSelectionStartsImmediately()=kotlinx.coroutines.runBlocking {
        val first=AppBindings(mapOf("early" to 10120),emptyMap())
        val empty=AppBindings(emptyMap(),emptyMap())
        var reads=0
        assertEquals(first,initialBindings(true) { if (reads++==0) empty else first })
        assertEquals(2,reads)
        assertEquals(first,initialBindings(true) { reads++; first })
        assertEquals(3,reads)
        assertEquals(empty,initialBindings(false) { reads++; empty })
        assertEquals(4,reads)
    }

    @Test fun tileNeverBypassesConsentOrStopsManagedVpn() {
        for (ready in listOf(true,false)) for (consent in listOf(true,false)) {
            assertEquals(if (ready && consent) TileAction.START else TileAction.OPEN,
                tileAction(false,false,false,ready,consent))
            assertEquals(TileAction.STOP,tileAction(false,true,false,ready,consent))
            assertEquals(TileAction.MANAGE,tileAction(false,true,true,ready,consent))
            for (running in listOf(true,false))
                assertEquals(TileAction.WAIT,tileAction(true,running,false,ready,consent))
        }
    }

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

    @Test fun coldStartDoesNotSpinOrAbandonTheConnection() {
        val failures=Recovery()
        assertEquals(listOf(1000L,2000L,4000L,8000L,16000L,32000L),List(6) { failures.retryAfter(it*10000L) })
        repeat(100) { assertEquals(60_000L,failures.retryAfter(it*10000L)) }
    }

    @Test fun samplingDependsOnConsumerAndPower() {
        for (screen in listOf(true,false)) {
            assertEquals(1_000L,samplingInterval(true,false,screen))
            assertEquals(1_000L,samplingInterval(false,true,screen))
            assertEquals(1_000L,samplingInterval(true,true,screen))
        }
        assertEquals(15_000L,samplingInterval(false,false,true))
        assertEquals(60_000L,samplingInterval(false,false,false))
    }

    @Test fun delayedLossNeverDetachesTheNewNetwork() {
        val link=UplinkState<String>()
        assertFalse(link.lost("first"))
        assertTrue(link.available("Wi-Fi"))
        assertFalse(link.available("Wi-Fi"))
        assertTrue(link.available("5G"))
        assertFalse(link.lost("Wi-Fi"))
        assertEquals("5G",link.current)
        assertTrue(link.lost("5G"))
        assertNull(link.current)
        assertTrue(link.available("Wi-Fi"))
        assertEquals(4,link.generation)
    }

    @Test fun selectiveRefreshOnlyRetiresInternalResolverConnections() {
        val id="11111111-2222-3333-4444-555555555555"
        val socket="11111111-2222-3333-4444-666666666666"
        fun row(type: String, group: String, key: String) = org.json.JSONObject()
            .put("id",key).put("metadata",org.json.JSONObject()
                .put("type",type).put("specialProxy",group).put("destinationPort","443"))
        val rows=org.json.JSONArray().put(row("Inner",SELECT,id)).put(row("Inner",SELECT,id))
            .put(row("TProxy",SELECT,socket)).put(row("Inner",PROBE,socket))
            .put(row("Inner","DIRECT",socket)).put(row("Inner",SELECT,"../"))
            .put(org.json.JSONObject()).put("unknown")
        assertEquals(setOf(id),selectedResolverIds(org.json.JSONObject().put("connections",rows)))
        assertEquals(emptySet<String>(),selectedResolverIds(org.json.JSONObject()))
    }

    @Test fun oneHandleCanChangeItsResolversWithoutAFullHandover() {
        val link=UplinkState<Int>()
        val wifi=ResolverPath("wlan0",setOf("192.0.2.11/24","2001:db8::1/64"),
            setOf("192.0.2.1"),listOf("192.0.2.53","192.0.2.54"))
        assertFalse(link.changedPath(1,wifi))
        assertTrue(link.available(1))
        assertFalse(link.changedPath(1,wifi))
        assertFalse(link.changedPath(1,wifi.copy(addresses=wifi.addresses.reversed().toSet())))
        val newDns=wifi.copy(resolvers=wifi.resolvers.reversed())
        assertTrue(link.changedPath(1,newDns))
        assertFalse(link.changedPath(1,newDns))
        assertTrue(link.changedPath(1,newDns.copy(addresses=setOf("192.0.2.12/24"))))
        assertTrue(link.changedPath(1,newDns.copy(gateways=setOf("192.0.2.254"))))
        assertTrue(link.changedPath(1,newDns.copy(device="rmnet0")))
        assertEquals(1,link.generation)
        assertTrue(link.available(2))
        assertFalse(link.changedPath(1,wifi))
        assertFalse(link.changedPath(2,wifi))
        assertFalse(link.changedPath(1,newDns))
        assertFalse(link.changedPath(2,wifi))
        assertTrue(link.lost(2))
        assertFalse(link.changedPath(2,newDns))
        assertTrue(link.available(2))
        assertFalse(link.changedPath(2,newDns))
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
