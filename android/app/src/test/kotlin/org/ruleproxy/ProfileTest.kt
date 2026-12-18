// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import org.junit.Assert.*
import org.junit.Test
import org.json.JSONObject

class ProfileTest {
    private val fixture = javaClass.getResourceAsStream("/profile.json")!!.bufferedReader().readText()
    private val base = Profile.decode(fixture)

    @Test fun roundTrip() {
        assertEquals("A",base.active)
        assertEquals(listOf("B","A"),base.sorted)
        assertEquals(base,Profile.decode(base.json().toString()))
        val optional = base.options(null,false,false)
        assertNull(optional.selected)
        assertFalse(optional.source.containsKey("dns"))
        assertEquals(base,optional.options(base,false,false))
    }

    @Test fun mergeAndConflict() {
        val left = base.copy(selected="B")
        val right = base.copy(source=base.source + ("rules" to listOf("MATCH,B")))
        assertEquals(right.copy(selected="B"),Profile.merge(base,left,right))
        assertThrows(IllegalStateException::class.java) {
            Profile.merge(base,right,base.copy(source=base.source + ("rules" to listOf("MATCH,A"))))
        }
    }

    @Test fun isolatedRuntimeForAllModes() {
        val ports = Ports()
        assertEquals(4,setOf(ports.api,ports.mixed,ports.probe,ports.transparent).size)
        for (mode in Mode.entries) {
            val data = base.runtime(ports,Policy(mode,true,true,setOf("org.example"),listOf(10010),10011,emptyList()))
            val config = JSONObject(data)
            assertTrue(config.getBoolean("unified-delay"))
            assertTrue(config.getJSONObject("sniffer").getBoolean("force-dns-mapping"))
            assertEquals("error",config.getString("log-level"))
            val groups = data.entriesFor("proxy-groups")
            assertTrue(groups.single { it.name == PROBE }["hidden"] == true)
            assertEquals("A",groups.single { it.name == SELECT }["default-selected"])
            val probe = data.entriesFor("listeners").single { it.name == PROBE }
            assertEquals(PROBE,probe["proxy"])
            assertEquals("127.0.0.1",probe["listen"])
            assertTrue(probe.toString().contains(ports.password))
            assertFalse(base.json().toString().contains(ports.password))
            assertEquals(mode==Mode.TUN,data.entriesFor("listeners").any { it["type"]=="tun" })
            assertEquals(mode==Mode.TPROXY,data.entriesFor("listeners").any { it["type"]=="tproxy" })
        }
    }

    @Test fun rejectReservedAndUnsupported() {
        for (broken in listOf(fixture.replace("name: A","name: $PROBE"),fixture.replace("\"version\": 1","\"version\": 7"))) {
            assertThrows(Exception::class.java) { Profile.decode(broken) }
        }
    }
}
