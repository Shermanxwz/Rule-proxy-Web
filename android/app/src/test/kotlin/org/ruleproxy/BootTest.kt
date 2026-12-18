// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import org.junit.Assert.*
import org.junit.Test

class BootTest {
    @Test fun optInIsLocalAndIndependent() {
        for (mode in Mode.entries) {
            val vpn = mode==Mode.VPN
            val flag = if (vpn) VPN_BOOT else "boot"
            val other = if (vpn) "boot" else VPN_BOOT
            assertFalse(bootEnabled(mode, initialOptions(emptySet(),false)))
            assertFalse(bootEnabled(mode,setOf(other)))
            assertTrue(bootEnabled(mode,setOf(flag)))
            assertTrue(bootEnabled(mode,setOf(flag,other)))
        }
    }

    @Test fun onlyPreparedSessionsMayResume() {
        for (mode in Mode.entries) for (flag in listOf(emptySet(),setOf("boot"),setOf(VPN_BOOT),setOf("boot",VPN_BOOT)))
            for (ready in listOf(false,true)) for (interrupted in listOf(false,true)) {
                val enabled=ready && (if (mode==Mode.VPN) VPN_BOOT in flag else "boot" in flag)
                assertEquals(enabled,mayResume(mode,flag,ready,false,interrupted))
                assertEquals(enabled && mode==Mode.VPN && interrupted,mayResume(mode,flag,ready,true,interrupted))
            }
    }
}
