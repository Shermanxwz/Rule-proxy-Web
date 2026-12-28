// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

internal object Targets {
    const val delay = "https://www.gstatic.com/generate_204"
    const val down = "https://speed.cloudflare.com/__down?bytes=26214400"
    const val up = "https://speed.cloudflare.com/__up"
    val downFallbacks: List<String> = listOf(
        "https://proof.ovh.net/files/10Mb.dat",
        "https://cachefly.cachefly.net/10mb.test",
    )
    val upFallbacks: List<String> = listOf(
        "https://httpbin.org/post",
    )
    val overrides = emptyMap<String,Any>()
}
