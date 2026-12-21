// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class AppNodesTest {
    private val sample=Profile.imported("""
        proxies:
          - { name: A, type: socks5, server: 10.0.2.2, port: 19880, udp: true }
          - { name: B, type: socks5, server: 10.0.2.2, port: 19881, udp: true }
          - { name: C, type: socks5, server: 10.0.2.2, port: 19882, udp: true }
        dns:
          enable: true
          ipv6: false
          enhanced-mode: redir-host
          nameserver: ['udp://10.0.2.2:19883#DIRECT']
        rules:
          - DOMAIN,private.example.net,DIRECT
          - DOMAIN,blocked.example.net,REJECT
          - MATCH,A
    """.trimIndent())
    private val appIds=mapOf("shell" to 2000,"one" to 10324,"two" to 10328)
    private val pins=mapOf("one" to "B","two" to "C")

    @Test fun currentAppOwnerIsResolvedForEveryInstallation() {
        assertEquals(pins,readAppNodes(JSONObject(pins).toString()))
        assertTrue(readAppNodes("").isEmpty())
        assertEquals(mapOf(10324 to "B",10328 to "C"),nodeAssignments(pins,appIds,sample.names))
        assertEquals(mapOf(11043 to "B"),nodeAssignments(pins,mapOf("one" to 11043),sample.names))
        assertTrue(nodeAssignments(pins,emptyMap(),sample.names).isEmpty())
        val shared=mapOf("one" to 10444,"two" to 10444)
        assertEquals(mapOf(10444 to "B"),nodeAssignments(pins+("two" to "B"),shared,sample.names))
        assertThrows(UserError::class.java) { nodeAssignments(pins,shared,sample.names) }
        assertThrows(UserError::class.java) { nodeAssignments(pins,appIds,listOf("A")) }
    }

    @Test fun editingOneSharedRouteKeepsDormantPinsConsistentAcrossScopes() {
        val peers=setOf("one","alias","third")
        val selected=setOf("one")
        val shared=peers.associateWith { 10324 }
        val saved=mapOf("one" to "A","alias" to "A","unrelated" to "C")
        val changed=editAppNodes(saved,selected,peers,"B")
        assertEquals(mapOf("one" to "B","alias" to "B","unrelated" to "C"),changed)
        assertEquals(mapOf(10324 to "B"),nodeAssignments(changed,shared,sample.names))
        assertEquals(setOf("one"),selected)
        assertEquals(changed,editAppNodes(changed,setOf("unrelated"),peers,"C"))
        assertEquals(mapOf("unrelated" to "C"),editAppNodes(changed,selected,peers,null))
        assertEquals("C",editAppNodes(changed,null,peers,"C")["third"])
    }

    @Test fun webApkUsesOnlySelectedBrowserAndExactHost() {
        val host=WebSite("app.example.net",443)
        assertEquals(host,webSite("https://App.Example.net/profile?ref=one"))
        assertEquals(WebSite(host.host,8443),webSite("https://app.example.net:8443/"))
        assertEquals(WebSite(host.host,80),webSite("http://app.example.net/"))
        for (url in listOf(null,"file:///x","http://user@example.com","https://10.1.1.1",
            "https://*.example.net","https://x.example.net,DIRECT","https://x.example.net)"))
            assertNull(webSite(url))
        val web="org.chromium.webapk.one"
        val same="org.chromium.webapk.two"
        val owner=WebApp("browser",host,"Browser")
        val installed=mapOf("browser" to 10324,web to 10328)
        val saved=mapOf("browser" to "B",web to "C")
        val sites=browserRoutes(installed,saved) { owner }
        assertEquals(mapOf(10324 to mapOf(owner.site to "C")),sites)
        val alt=WebSite(host.host,8443)
        val split=browserRoutes(installed+(same to 10329),saved+(same to "B")) {
            if (it==same) owner.copy(site=alt) else owner
        }
        assertEquals(mapOf(host to "C",alt to "B"),split[10324])
        assertThrows(UserError::class.java) { browserRoutes(installed-"browser",saved) { owner } }
        assertThrows(UserError::class.java) { browserRoutes(installed,saved) { null } }
        assertThrows(UserError::class.java) { browserRoutes(installed+(same to 10329),saved) { owner } }
        assertTrue(browserRoutes(installed,emptyMap()) { error("no pin") }.isEmpty())
        for (mode in Mode.entries) {
            val policy=Policy(mode,true,false,installed.keys,installed.values.toList(),10321,emptyList(),
                packageUids=installed,nodes=nodeAssignments(saved,installed,sample.names),browsers=sites)
            val ports=Ports()
            val rules=AppRoutes(sample,policy,ports)
            val browser=if (mode==Mode.VPN) {
                val inlet=rules.listeners.single { it["port"]==ports.browserPort(10324) }
                assertNotEquals(ports.appPort("C"),inlet["port"])
                "IN-NAME,"+inlet["name"]
            } else "UID,10324"
            assertEquals("AND,(($browser),(DST-PORT,443),(DOMAIN,app.example.net)),RuleProxyApp2",rules.path[0])
            assertEquals("$browser,RuleProxyApp1",rules.path[2])
            val follow=browserRoutes(installed,saved-web) { owner }
            val defaults=AppRoutes(sample,policy.copy(nodes=mapOf(10324 to "B"),browsers=follow),Ports())
            assertTrue(defaults.path.first().endsWith("(DOMAIN,app.example.net)),$SELECT"))
        }
    }

    @Test fun globalLooksUpOnlyOverridesAndTheirCurrentBrowserWithoutWideningSelection() {
        val web="org.chromium.webapk.one"
        val owner=WebApp("one",WebSite("app.example.net",443),"Browser")
        val installed=appIds+(web to 10331)
        val lookups=mutableListOf<Set<String>>()
        fun resolve(scope: Set<String>?, overrides: Map<String,String>, available: Map<String,Int> = installed) =
            resolveAppBindings(scope,overrides,{ pkg -> assertEquals(web,pkg); owner }) { keys ->
                lookups.add(keys)
                available.filterKeys { it in keys }
            }

        val webOnly=mapOf(web to "C")
        val global=resolve(null,webOnly)
        assertEquals(listOf(setOf(web),setOf("one")),lookups)
        assertEquals(setOf(web,"one"),global.packages.keys)
        assertEquals(mapOf(10324 to mapOf(owner.site to "C")),global.browsers)
        assertEquals(mapOf(10331 to "C"),nodeAssignments(webOnly,global.packages,sample.names))
        val split=resolve(null,webOnly+("one" to "B"),installed+("one" to 13000))
        assertEquals(mapOf(13000 to mapOf(owner.site to "C")),split.browsers)
        assertEquals(13000,split.packages["one"])
        assertThrows(UserError::class.java) { resolve(null,webOnly,installed-"one") }
        assertThrows(UserError::class.java) { resolve(setOf(web),webOnly) }
        assertTrue(resolve(null,webOnly,installed-web).packages.isEmpty())
        assertTrue(resolve(null,emptyMap()).packages.isEmpty())

        // A pin written in All apps must not add its owner to Selected apps,
        // nor must a removed node on a dormant app break the selected list.
        val saved=webOnly+("two" to "gone")
        val selected=resolve(setOf("shell"),saved)
        assertEquals(mapOf("shell" to 2000),selected.packages)
        assertTrue(selected.browsers.isEmpty())
        assertTrue(nodeAssignments(saved,selected.packages,sample.names).isEmpty())
        assertThrows(UserError::class.java) { nodeAssignments(saved,resolve(null,saved).packages,sample.names) }
    }

    @Test fun lateBrowserDefersOnlyItsSiteAndNeverWidensTheScope() {
        val web="org.chromium.webapk.reader"
        val site=WebSite("reader.example.org",443)
        val scope=setOf("one","two",web)
        val pins=mapOf(web to "C","two" to "B")
        val early=mapOf("two" to 10110,web to 10111)
        fun resolve(names: Set<String>,host: String?,available: Map<String,Int>)=
            resolveAppBindings(names,pins,{ if ("one" in available) WebApp("one",site,"Browser") else null },
                { host }) { selected -> available.filterKeys { it in selected } }
        val waiting=resolve(scope,"one",early)
        assertEquals(mapOf("two" to 10110),waiting.packages)
        assertEquals(setOf(web,"one"),waiting.pending(scope))
        assertEquals(mapOf(10110 to "B"),nodeAssignments(pins,waiting.packages,sample.names))
        val ready=resolve(scope,"one",early+("one" to 10112))
        assertTrue(ready.pending(scope).isEmpty())
        assertEquals(mapOf(10112 to mapOf(site to "C")),ready.browsers)
        assertThrows(UserError::class.java) { resolve(scope-"one","one",early) }
        assertThrows(UserError::class.java) { resolve(scope,"unknown",early) }
    }

    @Test fun defaultGlobalAndProbeKeepTheirExistingRoutes() {
        val profile=sample.copy(selected="C")
        for (mode in Mode.entries) {
            val policy=Policy(mode,true,false,appIds.keys,appIds.values.toList(),10321,emptyList(),packageUids=appIds)
            for (p in listOf(policy,policy.copy(apps=null,uids=emptyList(),packageUids=emptyMap()))) {
                val runtime=profile.runtime(Ports(),p)
                assertFalse("sub-rules" in runtime || "find-process-mode" in runtime)
                assertEquals("MATCH,$SELECT",(runtime["rules"] as List<*>).last())
                assertFalse(runtime.entriesFor("listeners").any { it["type"]=="socks" })
                assertEquals("C",runtime.entriesFor("proxy-groups").first { it.name==PROBE }["default-selected"])
            }
        }
    }

    @Test fun generatedAliasesAndGroupedUidsCannotInjectRules() {
        val strange="A,REJECT,Ü"
        val profile=Profile.imported("""
            proxies:
              - { name: RuleProxyApp1, type: http, server: 127.0.0.1, port: 2381 }
              - { name: '$strange', type: http, server: 127.0.0.1, port: 2382 }
        """.trimIndent())
        val policy=Policy(Mode.TPROXY,true,false,appIds.keys,appIds.values.toList(),10321,emptyList(),
            nodes=mapOf(10328 to strange,10324 to strange))
        val routes=AppRoutes(profile,policy,Ports())
        assertEquals(listOf(strange),routes.groups.single()["proxies"])
        assertEquals("UID,10324/10328,RuleProxyApp2",routes.path.first())
        assertEquals("UID,10324/10328,REJECT",routes.path[1])
        assertFalse(routes.path.any { strange in it })
    }

    @Test fun routeEveryProxyActionWithOneListenerPerDistinctVpnNode() {
        for (mode in Mode.entries) for (global in listOf(false,true)) {
            val p=Ports()
            val bound=if (global) appIds-"shell" else appIds
            val policy=Policy(mode,true,false,if (global) null else bound.keys,bound.values.toList(),10321,emptyList(),
                packageUids=bound,nodes=nodeAssignments(pins,bound,sample.names))
            val runtime=sample.runtime(p,policy)
            val rules=runtime["rules"] as List<*>
            assertTrue("DOMAIN,private.example.net,DIRECT" in rules)
            assertTrue("DOMAIN,blocked.example.net,REJECT" in rules)
            assertEquals("MATCH,RuleProxyApp",rules.last())
            val sub=(runtime["sub-rules"] as Map<*,*>)["RuleProxyApp"] as List<*>
            assertEquals("MATCH,$SELECT",sub[sub.lastIndex-1])
            assertEquals("MATCH,REJECT",sub.last())
            assertFalse(sample.json().toString().contains("RuleProxyApp"))
            if (mode==Mode.VPN) {
                val assigned=runtime.entriesFor("listeners").filter { it["type"]=="socks" }
                assertEquals(setOf(p.appPort("B"),p.appPort("C")),assigned.map { it["port"] }.toSet())
                for (item in assigned) {
                    assertEquals("127.0.0.1",item["listen"])
                    assertEquals(true,item["udp"])
                    assertEquals(p.bridge,item.entriesFor("users").single()["password"])
                    assertTrue("IN-NAME,${item.name},${item.name}" in sub)
                }
            } else {
                assertTrue("UID,10324,RuleProxyApp1" in sub)
                if (global && mode==Mode.TUN) {
                    val tun=runtime["tun"] as Map<*,*>
                    assertFalse("include-uid" in tun)
                    assertEquals(listOf(policy.self),tun["exclude-uid"])
                    assertTrue(policy.tunDnsSpec(p,runtime["dns"] as Map<*,*>).endsWith("except 10321\n"))
                }
                System.getProperty("ruleproxy.ciInputs")?.let { output ->
                    val root=daemonConfig("/data/local/tmp/rp-accept/active",policy,p,runtime["dns"] as Map<*,*>)
                    val name=if (global) "NODES-GLOBAL-${mode.name}" else "NODES-${mode.name}"
                    val dir=File(output).apply { mkdirs() }
                    val withWeb=sample.runtime(p,policy.copy(
                        browsers=mapOf(10324 to mapOf(WebSite("webapp.example.net",443) to "C"))))
                    File(dir,"$name.json").writeText(JSONObject(withWeb).toString().yamlText())
                    File(dir,"$name.root.json").writeText(root.toString())
                    File(dir,"$name.dns").writeText(policy.tunDnsSpec(p,withWeb["dns"] as Map<*,*>))
                }
            }
        }
    }
}
