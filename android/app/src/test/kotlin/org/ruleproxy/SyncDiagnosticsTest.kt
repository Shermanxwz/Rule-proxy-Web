// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import java.net.UnknownHostException
import java.net.SocketTimeoutException
import javax.net.ssl.SSLHandshakeException
import org.junit.Assert.*
import org.junit.Test

class SyncDiagnosticsTest {
    @Test fun requireCollectionAndSeparateCredentials() {
        val directory="https://example.org/private/"
        Dav(directory,"fixture","secret")
        for (url in listOf("invalid", "http://example.org", "https://user@example.org",
            "${directory}ruleproxy.json", "${directory}?query", "${directory}#fragment", "https://example.org\\path")) {
            assertThrows(UserError::class.java) { Dav(url,"fixture","secret") }
        }
        for ((name,pass) in listOf("u:s" to "secret", " " to "secret", "user" to "")) {
            assertThrows(UserError::class.java) { Dav(directory,name,pass) }
        }
    }

    @Test fun statusNeverReflectsCredentialsOrRawException() {
        for (code in listOf(301,401,403,404,405,409,412,413,423,429,500,501,507)) {
            assertTrue(davHttpError(code).zh.contains("$code"))
            assertTrue(davHttpError(code).en.contains("$code"))
        }
        for (cause in listOf(UnknownHostException("private"),SocketTimeoutException("private"),
            SSLHandshakeException("private"),IllegalArgumentException("private"),IllegalStateException(CONFLICT))) {
            val error=assertThrows(UserError::class.java) { davOperation { throw cause } }
            assertFalse(error.message!!.contains("private"))
        }
        assertTrue(davHttpError(401).zh.contains("密码"))
        assertTrue(davHttpError(403).zh.contains("权限"))
        assertTrue(davHttpError(412).zh.contains("变更"))
    }

    @Test fun newAccountDefaultsDoNotResetExistingChoices() {
        val flags=setOf("ipv6","prefer")
        assertEquals(flags+"dns"+"selection",initialOptions(flags,false))
        assertEquals(flags,initialOptions(flags,true))
        assertEquals(flags+"selection",initialOptions(flags+"selection",true))
        assertEquals(flags+"dns",initialOptions(flags+"dns",true))
    }

    @Test fun optionalFieldsAreIndependentOnPullPushAndMerge() {
        val raw=javaClass.getResourceAsStream("/ruleproxy.json")!!.bufferedReader().readText()
        val cloud=Profile.decode(raw)
        val local=Profile.decode(raw.replace("1.1.1.1","8.8.8.8")).copy(selected="B")
        for (dns in listOf(false,true)) for (selection in listOf(false,true)) {
            val upload=local.options(cloud,dns,selection)
            val pull=cloud.options(local,dns,selection)
            assertEquals(if (selection) "B" else "A",upload.selected)
            assertEquals(if (selection) "A" else "B",pull.selected)
            assertEquals((if (dns) local else cloud).source["dns"],upload.source["dns"])
            assertEquals((if (dns) cloud else local).source["dns"],pull.source["dns"])
            val merged=Profile.merge(cloud,upload,cloud)
            assertEquals(upload,merged)
            val fresh=local.options(null,dns,selection)
            assertEquals(selection,fresh.json().has("selected"))
            assertEquals(dns,"dns" in fresh.source)
        }
    }

    @Test fun vpnBypassesPrivateNetworksButCapturesInternet() {
        val routes=engine.network.PrivateAddressRoutes
        fun routed(value:String): Boolean {
            val route=engine.network.NetworkCidrAddress(value,if (':' in value) 128 else 32)
            return routes.excludeFrom(route).isNotEmpty()
        }
        for (address in listOf("10.0.0.1","172.17.0.1","192.168.1.1","127.0.0.1","::1","fe80::1","fd00::1"))
            assertFalse(address,routed(address))
        for (address in listOf("1.1.1.1","172.32.0.1","198.18.10.17","2001:db8::1"))
            assertTrue(address,routed(address))
        assertTrue(routes.ipv4.isNotEmpty() && routes.ipv6.isNotEmpty())
    }

    @Test fun allAppsAndSelectedHaveDistinctRules() {
        val data=Profile.decode(javaClass.getResourceAsStream("/ruleproxy.json")!!.bufferedReader().readText())
        for (mode in listOf(Mode.TPROXY,Mode.TUN)) {
            val ports=Ports()
            val selected=Policy(mode,true,false,setOf("org.example"),listOf(10010),10011,emptyList())
            val all=selected.copy(apps=null,uids=emptyList())
            for (policy in listOf(selected,all)) {
                val runtime=data.runtime(ports,policy)
                assertEquals("rule",runtime["mode"])
                val appPolicy=daemonConfig("/test",policy,ports,emptyMap<Any,Any>())
                    .getJSONObject("network").getJSONObject("appPolicy")
                if (mode==Mode.TPROXY) {
                    assertEquals(if(policy.apps==null) "global" else "whitelist",appPolicy.getString("mode"))
                    val uids=appPolicy.getJSONArray("uids")
                    val expectedUids=if (policy.apps==null) emptyList() else listOf(AID_DNS,10010)
                    assertEquals(expectedUids,List(uids.length()) { uids.getInt(it) })
                    assertEquals(selected.self,appPolicy.getJSONArray("bypassUids").getInt(0))
                } else {
                    val tun=runtime.getValue("tun") as Map<*,*>
                    assertEquals(TUN_RULE_PRIORITY,tun["iproute2-rule-index"])
                    assertEquals(TUN_ROUTE_TABLE,tun["iproute2-table-index"])
                    assertEquals(policy.apps!=null,tun.containsKey("include-uid"))
                    if (policy.apps!=null) {
                        assertEquals(listOf(0,AID_DNS,AID_DNS_TETHER,10010),tun["include-uid"])
                        assertFalse(tun.containsKey("exclude-uid"))
                    } else {
                        assertEquals(listOf(policy.self),tun["exclude-uid"])
                    }
                }
            }
        }
    }
}
