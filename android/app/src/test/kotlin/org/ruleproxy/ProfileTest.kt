// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import org.junit.Assert.*
import org.junit.Test
import org.json.JSONObject

class ProfileTest {
    private val fixture = javaClass.getResourceAsStream("/ruleproxy.json")!!.bufferedReader().readText()
    private val base = Profile.decode(fixture)

    @Test fun rootNormalizesDaemonPoolAndDowngradesPerAppFakeIp() {
        assertEquals("198.18.0.0/16", fakeDnsPool(null))
        assertEquals("198.18.0.0/16", fakeDnsPool("198.18.0.1/16"))
        assertEquals("198.18.16.0/20", fakeDnsPool("198.18.31.254/20"))
        assertEquals("198.18.1.252/30", fakeDnsPool("198.18.1.253/30"))
        for (bad in listOf("198.18.0.1/0","198.18.0.1/31","bad/8","999.1.1.1/24","::1/64","198.18.0.1"))
            assertThrows(UserError::class.java) { fakeDnsPool(bad) }
        val dns = mapOf(
            "enable" to true,
            "enhanced-mode" to "fake-ip",
            "fake-ip-range" to "198.19.0.1/16",
            "nameserver" to listOf("223.5.5.5", "119.29.29.29")
        )
        val profile = base.copy(source=base.source + ("dns" to dns))
        val ports = Ports()
        // Global Root TPROXY retains fake-ip and publishes canonical CIDR to asteriskd.
        val globalPolicy = Policy(Mode.TPROXY,true,false,null,emptyList(),10321,emptyList())
        val globalRuntime = profile.runtime(ports,globalPolicy)
        val globalDns = globalRuntime.getValue("dns") as Map<*,*>
        val globalRoot = daemonConfig("/data/local/tmp/rp-accept/active",globalPolicy,ports,globalDns)
        assertEquals("fake-ip",globalDns["enhanced-mode"])
        assertEquals("198.19.0.1/16",globalDns["fake-ip-range"])
        assertEquals(true,globalDns["respect-rules"])
        assertEquals("198.19.0.0/16",globalRoot.getJSONObject("network").getString("fakeDnsIpv4Pool"))
        assertTrue(globalRoot.getJSONObject("network").getBoolean("enableFakeDns"))
        assertEquals(dns,profile.source["dns"])

        // Per-app Root (TPROXY and TUN) downgrades fake-ip to redir-host with proxied DoH so
        // shared netd cache never blackholes unselected apps or Android NetworkMonitor.
        for (mode in listOf(Mode.TPROXY, Mode.TUN)) {
            val perApp = Policy(mode,true,false,setOf("com.android.shell"),listOf(2000),10321,emptyList())
            val perAppRuntime = profile.runtime(Ports(),perApp)
            val perAppDns = perAppRuntime.getValue("dns") as Map<*,*>
            val perAppRoot = daemonConfig("/data/local/tmp/rp-accept/active",perApp,ports,perAppDns)
            assertEquals("redir-host",perAppDns["enhanced-mode"])
            assertFalse(perAppDns.containsKey("fake-ip-range"))
            val ns = (perAppDns["nameserver"] as List<*>).filterIsInstance<String>()
            assertTrue(ns.isNotEmpty() && ns.all { it.endsWith("#$SELECT") })
            assertFalse(perAppRoot.getJSONObject("network").getBoolean("enableFakeDns"))
            assertTrue(perAppRoot.getJSONObject("network").isNull("fakeDnsIpv4Pool"))
        }
        assertEquals(dns,profile.source["dns"])

        // Stale proxy-group detours in user DNS are rewritten to RuleProxySelected while DIRECT is kept.
        val detoured = base.copy(source=base.source + ("dns" to mapOf(
            "enable" to true,
            "enhanced-mode" to "redir-host",
            "nameserver" to listOf("https://1.1.1.1/dns-query#Route&h3=true", "https://223.5.5.5/dns-query#DIRECT")
        )))
        val compiledDetourRuntime = detoured.runtime(Ports(), globalPolicy)
        val compiledDetour = compiledDetourRuntime.getValue("dns") as Map<*,*>
        assertEquals(
            listOf("https://1.1.1.1/dns-query#$SELECT&h3=true", "https://223.5.5.5/dns-query#DIRECT"),
            compiledDetour["nameserver"]
        )
        val opportunisticRules = (compiledDetourRuntime.getValue("rules") as List<*>).filterIsInstance<String>()
        assertTrue(opportunisticRules.contains("DST-PORT,853,REJECT"))
        assertFalse(opportunisticRules.any { "UID," in it })
        val strictRules = (detoured.runtime(Ports(), globalPolicy.copy(strictPrivateDns=true)).getValue("rules") as List<*>).filterIsInstance<String>()
        assertFalse(strictRules.contains("DST-PORT,853,REJECT"))

        assertTrue(rootFailure("RP_SPAWN","invalid runtime configuration").zh.contains("校验"))
        System.getProperty("ruleproxy.ciInputs")?.let { output ->
            val dir = java.io.File(output).apply { mkdirs() }
            java.io.File(dir,"FAKE.json").writeText(JSONObject(globalRuntime).toString().yamlText())
            java.io.File(dir,"FAKE.root.json").writeText(globalRoot.toString())
        }
    }

    private val scoped = Policy(Mode.TPROXY, true, false, setOf("com.android.shell", "org.ruleproxy.netcheck"),
        listOf(2000, 10324), 10321, emptyList())

    @Test fun dotOnlyFallbackSurvivesColdAppAndGlobalStarts() {
        val source = mapOf(
            "enable" to true, "ipv6" to true, "enhanced-mode" to "redir-host", "respect-rules" to false,
            "nameserver" to listOf("udp://127.0.0.1:38298#DIRECT"),
            "fallback" to listOf("tls://8.8.8.8#RULES"),
            "fallback-filter" to mapOf("geoip" to false, "domain" to listOf("+.example.com"))
        )
        val profile = base.copy(source=base.source + mapOf("dns" to source,
            "rules" to listOf("DOMAIN-SUFFIX,example.com,A","IP-CIDR,198.18.0.0/15,A,no-resolve","MATCH,DIRECT")))
        val original = profile.json().toString()
        for ((label,policy) in listOf("SELECTED" to scoped, "ALL" to scoped.copy(apps=null,uids=emptyList()),
            "TUN" to scoped.copy(mode=Mode.TUN), "TUN-ALL" to scoped.copy(mode=Mode.TUN,apps=null,uids=emptyList()))) {
            val ports = Ports()
            val runtime = profile.runtime(ports, policy)
            val dns = runtime.getValue("dns") as Map<*, *>
            assertEquals(listOf("tls://8.8.8.8#$SELECT", "https://8.8.8.8/dns-query#$SELECT"), dns["fallback"])
            assertEquals(source["nameserver"], dns["nameserver"])
            assertEquals(source["fallback-filter"], dns["fallback-filter"])
            assertEquals(false, dns["respect-rules"])
            assertEquals("redir-host", dns["enhanced-mode"])
            assertEquals(original, profile.json().toString())
            System.getProperty("ruleproxy.ciInputs")?.let { output ->
                val dir = java.io.File(output).apply { mkdirs() }
                java.io.File(dir,"RESOLVER-$label.json").writeText(JSONObject(runtime).toString().yamlText())
                val root = daemonConfig("/data/local/tmp/rp-accept/active", policy, ports, dns)
                java.io.File(dir,"RESOLVER-$label.root.json").writeText(root.toString())
                java.io.File(dir,"RESOLVER-$label.dns").writeText(policy.tunDnsSpec(ports,dns))
            }
        }
    }

    @Test fun portableVisionProfileKeepsItsDnsRuleAndSelection() {
        val key=java.util.UUID.randomUUID()
        val yaml="""
            proxies:
              - {name: Edge, type: vless, server: edge.example.test, port: 18891, uuid: "$key", tls: true, servername: edge.example.test, flow: xtls-rprx-vision, network: tcp, udp: true}
              - {name: dns-out, type: dns}
            proxy-groups:
              - {name: Route, type: select, proxies: [Edge]}
            rules:
              - AND,((NETWORK,UDP),(DST-PORT,53)),dns-out
              - MATCH,Route
              - NETWORK,UDP,REJECT
            dns:
              enable: true
              enhanced-mode: redir-host
              prefer-h3: false
              use-hosts: true
              use-system-hosts: true
              respect-rules: false
              ipv6: true
              nameserver: ['udp://127.0.0.1:38298#DIRECT']
              fallback: ['tls://8.8.8.8#RULES']
              fallback-filter: {geoip: true, geoip-code: CN, domain: ['+.example.com']}
        """.trimIndent()
        val doc=JSONObject().put("version",1).put("yaml",yaml)
            .put("order",org.json.JSONArray().put("Edge")).put("selected","Edge")
        val profile=Profile.decode(doc.toString())
        val ports=Ports()
        val runtime=profile.runtime(ports,scoped)
        val dns=runtime.getValue("dns") as Map<*,*>
        val rules=runtime.getValue("rules") as List<*>
        assertEquals("Edge",profile.active)
        assertEquals(listOf("AND,((NETWORK,UDP),(DST-PORT,53)),$DNS","MATCH,$SELECT","NETWORK,UDP,REJECT"),rules.takeLast(3))
        assertEquals("redir-host",dns["enhanced-mode"])
        assertEquals(2,(dns["fallback"] as List<*>).size)
        assertEquals(listOf("tls://8.8.8.8#RULES"),(profile.source["dns"] as Map<*,*>)["fallback"])
        System.getProperty("ruleproxy.ciInputs")?.let { output ->
            val dir=java.io.File(output).apply { mkdirs() }
            java.io.File(dir,"RESOLVER-VISION.json").writeText(JSONObject(runtime).toString().yamlText())
            val root=daemonConfig("/data/local/tmp/rp-accept/active",scoped,ports,dns)
            java.io.File(dir,"RESOLVER-VISION.root.json").writeText(root.toString())
        }
    }

    @Test fun dnsRecoveryPreservesBoundariesAndResolverOperator() {
        val dot = "tls://8.8.4.4:853#Route"
        val upgraded = listOf("tls://8.8.4.4:853#$SELECT", "https://8.8.4.4/dns-query#$SELECT")
        val raw = mapOf("nameserver" to listOf(dot), "nameserver-policy" to mapOf(
            "+.example.org" to dot,
            "+.example.net" to listOf("tls://1.1.1.1#$SELECT"),
            "+.example.test" to "tls://dns.google#DIRECT"))
        val compiled = compileDns(raw, scoped)
        assertEquals(upgraded,compiled["nameserver"])
        val rules = compiled["nameserver-policy"] as Map<*,*>
        assertEquals(upgraded,rules["+.example.org"])
        assertEquals(listOf("tls://1.1.1.1#$SELECT","https://1.1.1.1/dns-query#$SELECT"),rules["+.example.net"])
        assertEquals("tls://dns.google#DIRECT",rules["+.example.test"])
        assertEquals(compiled,compileDns(compiled,scoped))
        for (mode in listOf(Mode.TUN,Mode.VPN)) {
            assertEquals(upgraded,compileDns(raw,scoped.copy(mode=mode))["nameserver"])
        }
        for (list in listOf(
            listOf("tls://8.8.8.8#DIRECT"), listOf("tls://8.8.8.8"),
            listOf("tls://resolver.example.com#$SELECT"), listOf("tls://8.8.8.8:9443#$SELECT"),
            listOf("tls://8.8.8.8#$SELECT&disable-ipv6=true"), listOf("tls://8.8.8.8.example.com#$SELECT"),
            listOf("tls://8.8.8.8#$SELECT","tls://1.1.1.1#$SELECT"),
            listOf("https://8.8.8.8/dns-query#$SELECT")
        )) {
            assertEquals(list,compileDns(mapOf("fallback" to list),scoped)["fallback"])
        }
        assertEquals(raw + ("enable" to false),compileDns(raw + ("enable" to false),scoped))
    }

    @Test fun rootManagerAndLifecycleStages() {
        assertEquals("/sbin/su", suExecutable { it == "/sbin/su" })
        assertEquals("/system/bin/su", suExecutable { true })
        assertEquals("su", suExecutable { false })
        assertTrue(rootFailure("missing").zh.contains("su"))
        assertTrue(rootFailure("denied").zh.contains("授权"))
        assertTrue(rootFailure("RP_BUSY").zh.contains("其他"))
        assertTrue(rootFailure("RP_SPAWN","invalid config").zh.contains("校验"))
        assertFalse(rootFailure("RP_SPAWN","sensitive").en.contains("sensitive"))
    }

    @Test fun androidEscapesAndRegexBackslashes() {
        assertEquals("https://1.1.1.1/dns-query", """https:\/\/1.1.1.1\/dns-query""".yamlText())
        assertEquals("""\\/""","""\\\/""".yamlText())
        assertEquals("""\\/""","""\\/""".yamlText())
    }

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
            assertEquals(mode==Mode.TUN,(data["tun"] as? Map<*,*>)?.get("enable")==true)
            val dnsListeners=data.entriesFor("listeners").filter { it["type"]=="tunnel" }
            if (mode==Mode.TUN) {
                assertEquals(listOf("127.0.0.1","::1"),dnsListeners.map { it["listen"] })
                for (item in dnsListeners) {
                    assertEquals(ports.transparent,item["port"])
                    assertEquals(DNS,item["proxy"])
                    assertEquals(listOf("tcp","udp"),item["network"])
                }
            } else assertTrue(dnsListeners.isEmpty())
            assertFalse(data.entriesFor("listeners").any { it["type"]=="tun" })
            assertEquals(mode==Mode.TPROXY,data.entriesFor("listeners").any { it["type"]=="tproxy" })
        }
    }

    @Test fun managedDefaultsAndNativeInputs() {
        val profile = base.options(null, false, false)
        for (mode in Mode.entries) {
            val ports = Ports()
            val policy = Policy(mode, true, true, setOf("com.android.shell"), listOf(2000), 10321, emptyList())
            val runtime = profile.runtime(ports, policy)
            val config = JSONObject(runtime)
            val dns = config.getJSONObject("dns")
            assertTrue(dns.getBoolean("enable") && dns.getBoolean("ipv6"))
            assertTrue(dns.getJSONArray("nameserver").strings().all { it.startsWith("https://") && it.endsWith("#$SELECT") })
            assertTrue(config.getJSONObject("sniffer").getJSONObject("sniff").keys().asSequence().toSet().containsAll(listOf("HTTP","TLS","QUIC")))
            System.getProperty("ruleproxy.ciInputs")?.let { output ->
                val dir = java.io.File(output).apply { mkdirs() }
                java.io.File(dir, "${mode.name}.json").writeText(config.toString().yamlText())
                if (mode!=Mode.VPN) {
                    val root=daemonConfig("/data/local/tmp/rp-accept/active",policy,ports,runtime.getValue("dns") as Map<*,*>)
                    java.io.File(dir, "${mode.name}.root.json").writeText(root.toString())
                    java.io.File(dir, "${mode.name}.dns").writeText(policy.tunDnsSpec(ports,runtime["dns"] as Map<*,*>))
                }
            }
        }
    }

    @Test fun transientPackageInfoGapsDoNotSilentlyDropASubsetOrExpandIt() {
        val apps=setOf("self","one","two","shared","missing","alias","work","unmapped")
        val primary=mapOf("one" to 10324, "shared" to 10324, "alias" to 10321, "work" to 110328, "unmapped" to -1)
        val requests=mutableListOf<String>()
        val backup=mutableListOf<String>()
        val selected=resolveSelection(apps,"self",10321,
            { requests.add(it); primary[it] },
            { backup.add(it); if (it=="two") 10328 else null })
        assertEquals(mapOf("one" to 10324,"two" to 10328,"shared" to 10324),selected)
        assertEquals(apps.size-1,requests.size)
        assertEquals(listOf("two","missing"),backup)
        assertTrue(resolveSelection(setOf("missing"),"self",10321,{null},{null}).isEmpty())
        assertEquals(mapOf("work" to 110328),resolveSelection(apps,"self",110321,{primary[it]},{null}))
    }

    @Test fun sparseRootUidsStaySeparateFromSelfAndUnselectedNeighbours() {
        val ports = Ports()
        val apps = setOf("com.android.shell", "org.example.first", "org.example.second")
        val cfg = base.options(null,false,false)
        for (mode in listOf(Mode.TPROXY, Mode.TUN)) {
            val policy = Policy(mode,true,false,apps,listOf(2000,10324,10328),10321,emptyList())
            val runtime = cfg.runtime(ports,policy)
            val root = daemonConfig("/data/local/tmp/rp-accept/active",policy,ports,runtime["dns"] as Map<*,*>)
            if (mode == Mode.TUN) {
                val tun = runtime["tun"] as Map<*,*>
                assertEquals(listOf(0,1051,1052,2000,10324,10328),tun["include-uid"])
                assertFalse("exclude-uid" in tun)
                val shared = cfg.runtime(ports,policy.copy(uids=listOf(10321,10324,10324)))["tun"] as Map<*,*>
                assertEquals(listOf(0,1051,1052,10324),shared["include-uid"])
                val global = cfg.runtime(ports,policy.copy(apps=null))["tun"] as Map<*,*>
                assertEquals(listOf(10321),global["exclude-uid"])
                assertFalse("include-uid" in global)
                val dns=runtime["dns"] as Map<*,*>
                assertEquals("${ports.transparent} 6 only 0 1051 1052 2000 10324 10328\n",policy.tunDnsSpec(ports,dns))
                assertEquals("${ports.transparent} 4 except 10321\n",policy.copy(apps=null,ipv6=false).tunDnsSpec(ports,dns))
                assertEquals("off\n",policy.tunDnsSpec(ports,mapOf("enable" to false)))
            } else {
                val scope = root.getJSONObject("network").getJSONObject("appPolicy")
                val uids = scope.getJSONArray("uids")
                assertEquals(listOf(1051,2000,10324,10328),List(uids.length()) { uids.getInt(it) })
                assertEquals(10321,scope.getJSONArray("bypassUids").getInt(0))
            }
            System.getProperty("ruleproxy.ciInputs")?.let { output ->
                val dir = java.io.File(output).apply { mkdirs() }
                val name = "SCOPED-${mode.name}"
                java.io.File(dir,"$name.json").writeText(JSONObject(runtime).toString().yamlText())
                java.io.File(dir,"$name.root.json").writeText(root.toString())
                java.io.File(dir,"$name.dns").writeText(policy.tunDnsSpec(ports,runtime["dns"] as Map<*,*>))
            }
        }
    }

    @Test fun manualOrderPersistsWithoutChangingExplicitOrImplicitSelection() {
        for (p in listOf(base,base.copy(selected=null))) {
            val sorted = p.sorted.reversed()
            val next = Profile.decode(p.reordered(sorted).json().toString())
            assertEquals(sorted,next.sorted)
            assertEquals(p.active,next.active)
            assertEquals(p.source,next.source)
            assertEquals(sorted,Profile.merge(p,next,p).sorted)
            assertThrows(IllegalArgumentException::class.java) { p.reordered(sorted+sorted.last()) }
            assertThrows(IllegalArgumentException::class.java) { p.reordered(sorted.drop(1)) }
            assertThrows(IllegalArgumentException::class.java) { p.reordered(listOf("unknown")+sorted.drop(1)) }
        }
    }

    @Test fun dragSupportsBothDirectionsAndMeasuredSortKeepsTiesStable() {
        val ids=intArrayOf(0,1,2,3)
        assertArrayEquals(intArrayOf(1,2,3,0),ids.moveRow(0,3))
        assertArrayEquals(intArrayOf(0,3,1,2),ids.moveRow(3,1))
        assertArrayEquals(ids,ids.moveRow(2,2))
        assertArrayEquals(intArrayOf(0,1,2,3),ids)
        val order=listOf("D","B","C","A")
        val stats=mapOf("A" to Measurement(70,30.0,11.0),
            "B" to Measurement(70,20.0,21.0),"C" to Measurement(null))
        assertEquals(order,rankedNodes(order,0,stats))
        assertEquals(listOf("B","A","D","C"),rankedNodes(order,1,stats))
        assertEquals(listOf("A","B","D","C"),rankedNodes(order,2,stats))
        assertEquals(listOf("B","A","D","C"),rankedNodes(order,3,stats))
    }

    @Test fun rejectReservedAndUnsupported() {
        for (broken in listOf(fixture.replace("name: A","name: $PROBE"),fixture.replace("\"version\": 1","\"version\": 7"))) {
            assertThrows(Exception::class.java) { Profile.decode(broken) }
        }
    }

    @Test fun acceptEmptyProvidersNullValuesStringPortAndDnsOut() {
        val raw = """
            proxy-providers: {}
            rule-providers:
            proxies:
              - name: Node1
                type: vless
                server: example.com
                port: "443"
                uuid: 11111111-1111-1111-1111-111111111111
                extra-empty:
              - name: dns-out
                type: dns
            proxy-groups:
              - name: Proxy
                type: select
                proxies:
                  - Node1
            rules:
              - AND,((NETWORK,UDP),(DST-PORT,53)),dns-out
              - MATCH,Proxy
        """.trimIndent()
        val imported = Profile.imported(raw)
        assertEquals(listOf("Node1"), imported.names)
        assertEquals("Node1", imported.active)
        assertEquals(443, imported.nodes.single()["port"])
        assertThrows(UserError::class.java) {
            Profile.imported("proxy-providers:\n  sub:\n    type: http\nproxies:\n  - {name: A, type: http, server: example.com, port: 443}")
        }
    }
}

class SyncTest {
    @Test fun cloudDriveTail() {
        val doc=JSONObject().put("version",1).put("yaml","节点")
        val bytes=padded(doc,400)
        assertEquals(400,bytes.size)
        assertEquals("节点",strictObject(bytes.decodeToString()).getString("yaml"))
        assertTrue(bytes.takeLast(100).all { it.toInt()==32 })
        assertThrows(Exception::class.java) { strictObject(bytes.decodeToString()+"x") }
        assertThrows(Exception::class.java) { Dav("http://example.org","user","test") }
    }
    @Test fun rootV7() {
        val p=Ports()
        val policy=Policy(Mode.TPROXY,true,false,setOf("org.example.app"),listOf(12001),12002,listOf("wlan+"))
        fun network(mode: Mode)=daemonConfig("/test",policy.copy(mode=mode),p,emptyMap<String,Any>()).getJSONObject("network")
        val t=network(Mode.TPROXY)
        assertTrue(t.getJSONArray("bypassPrivateCidrs").strings().containsAll(listOf("10.0.0.0/8","fc00::/7")))
        assertEquals("whitelist",t.getJSONObject("appPolicy").getString("mode"))
        val tproxyUids=t.getJSONObject("appPolicy").getJSONArray("uids")
        assertEquals(listOf(AID_DNS,12001),List(tproxyUids.length()) { tproxyUids.getInt(it) })
        assertEquals("global",network(Mode.TUN).getJSONObject("appPolicy").getString("mode"))
        assertThrows(IllegalArgumentException::class.java) { network(Mode.VPN) }
        assertTrue(bridgeConfig(p,true).contains(p.bridge))
        assertFalse(bridgeConfig(p,false).contains("ipv6:"))
    }
}

class MeterTest {
    @Test fun timeWindowAndUploadConfirmation() {
        val m = Meter()
        assertEquals(4_000_000_000L, m.start(false,0))
        assertEquals(4_000_000_000L, m.start(false,1))
        m.record(100000,250000000)
        m.record(1000000,750000000)
        assertNull(m.peak(false))
        m.finish(1100000,1000000000)
        assertEquals(16.0,m.peak(false)!!,0.01)
        val u = Meter()
        u.start(true,0)
        u.record(100000,100000000)
        u.record(2000000,600000000)
        u.finish(2100000,2100000000)
        assertEquals(20.0,u.peak(true)!!,0.01)
    }
}
