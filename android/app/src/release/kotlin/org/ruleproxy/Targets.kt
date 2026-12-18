// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

internal object Targets {
    const val delay = "https://www.gstatic.com/generate_204"
    const val down = "https://speed.cloudflare.com/__down?bytes=8388608"
    const val up = "https://speed.cloudflare.com/__up"
    val overrides = emptyMap<String,Any>()
}
