// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

// Isolated runner fixtures. Only enabled when Gradle is building the emulator test variant.
internal object Targets {
    val delay = if (BuildConfig.FIXTURE) "http://10.0.2.2:18882/generate_204" else "https://www.gstatic.com/generate_204"
    val down = if (BuildConfig.FIXTURE) "http://10.0.2.2:18882/down" else "https://speed.cloudflare.com/__down?bytes=26214400"
    val up = if (BuildConfig.FIXTURE) "http://10.0.2.2:18882/up" else "https://speed.cloudflare.com/__up"
    val overrides = if (BuildConfig.FIXTURE) mapOf("hosts" to mapOf("a.example.org" to "10.0.2.2","b.example.org" to "10.0.2.2")) else emptyMap()
}
