// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import java.io.IOException
import java.net.InetSocketAddress
import org.junit.Assert.assertEquals
import org.junit.Test

class ContainerSocketOwnerTest {
    private val local=InetSocketAddress("172.19.0.1",42000)
    private val remote=InetSocketAddress("198.18.13.10",8080)
    private val allowed=setOf(10601,10602)
    private val local4="010013AC:A410"
    private val remote4="0A0D12C6:1F90"
    private val mapped="0000000000000000FFFF0000"

    private fun row(src: String=local4, dst: String=remote4, uid: Int=10601, state: String="01")=
        "   5: $src $dst $state 00000000:00000000 00:00000000 00000000    $uid  0 12345\n"

    private fun match(v4: String, v6: String="", proto: Int=6): Int =
        ContainerSocketOwner.lookup(proto,local,remote,allowed::contains) { name ->
            val type=if (proto==6) "tcp" else "udp"
            val body=when(name) { type -> v4; type+"6" -> v6; else -> error(name) }
            (" sl local_address rem_address st\n"+body).reader().buffered()
        }

    @Test fun matchesBothEndpointPairsAndProtocol() {
        assertEquals(10601,match(row()))
        assertEquals(10602,match("",row(mapped+local4,mapped+remote4,10602)))
        assertEquals(-1,match(row(dst="0A0D12C6:1F91")))
        assertEquals(-1,match(row(dst="0B0D12C6:1F90")))
        assertEquals(-1,match(row(src="010013AC:A411")))
        assertEquals(-1,match(row(src="020013AC:A410")))
        assertEquals(10601,match(row(state="04")))
        assertEquals(10601,match(row(state="05")))
        assertEquals(-1,match(row(state="06")))
        assertEquals(-1,match(row(uid=10000)))
        assertEquals(-1,match(row(),row(mapped+local4,mapped+remote4,10602)))
        assertEquals(-1,match("5: $local4 $remote4\n"))
        assertEquals(-1,match(row(),proto=1))
    }
    @Test fun supportsIpv6AndUnconnectedUdpWithoutConfusingSharedPorts() {
        val a=InetSocketAddress("2001:db8::1",42000)
        val b=InetSocketAddress("2001:db8::2",8080)
        val v6="B80D01200000000000000000"
        val body=row(v6+"01000000:A410",v6+"02000000:1F90")
        assertEquals(10601,ContainerSocketOwner.lookup(6,a,b,allowed::contains) {
            assertEquals("tcp6",it)
            body.reader().buffered()
        })
        val any=row("00000000:A410","00000000:0000",10602,"07")
        assertEquals(10602,match(any,proto=17))
        assertEquals(10601,match("",row("0".repeat(32)+":A410","0".repeat(32)+":0000"),17))
        assertEquals(-1,match(any+row(),proto=17))
        assertEquals(-1,match(any))
        assertEquals(-1,match(row(dst="0A0D12C6:1F91"),proto=17))
        assertEquals(-1,match(row(src="00000000:A410",dst="01020304:0000"),proto=17))
    }
    @Test fun globalAcceptsUnpinnedOwnersButNeverAnAmbiguousSocketOrAnotherUser() {
        val global=Policy(Mode.VPN,true,false,null,allowed.toList(),10500,emptyList())
        val limited=global.copy(apps=setOf("one","two"))
        fun owner(policy: Policy, rows: String) =
            ContainerSocketOwner.lookup(6,local,remote,policy.socketOwners()) {
                (if (it=="tcp") rows else "").reader().buffered()
            }
        assertEquals(10601,owner(global,row()))
        assertEquals(10633,owner(global,row(uid=10633)))
        assertEquals(-1,owner(limited,row(uid=10633)))
        assertEquals(-1,owner(global,row()+row(uid=10633)))
        assertEquals(-1,owner(global,row(uid=global.self)))
        assertEquals(-1,owner(global,row(uid=110601)))
        assertEquals(-1,owner(global,""))
    }

    @Test fun unavailableAmbiguousAndOversizedTablesAreNeverTrusted() {
        assertEquals(-1,ContainerSocketOwner.lookup(6,local,remote,allowed::contains) { throw SecurityException() })
        assertEquals(-1,ContainerSocketOwner.lookup(6,local,remote,allowed::contains) {
            if (it=="tcp6") throw IOException()
            row().reader().buffered()
        })
        assertEquals(-1,match(row()+"unrelated\n".repeat(4096)))
    }
}
