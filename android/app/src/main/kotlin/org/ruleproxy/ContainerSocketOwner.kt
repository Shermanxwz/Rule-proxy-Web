// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.nio.ByteOrder

// Some ReDroid hosts lack the kernel's tcp_diag/udp_diag handlers. A VPN on
// such a host still receives packets, but Android reports INVALID_UID for
// every lookup. Use only tables already readable by the unprivileged app.
// No shell, privilege request, persisted socket list or cross-flow cache.
internal object ContainerSocketOwner {
    private const val HEX="0123456789ABCDEF"
    // A one-shot HTTP client can half-close immediately after writing.
    // A pending reply still belongs to that live FIN_WAIT socket.
    private val activeTcp=setOf("01","02","03","04","05","08")
    private val fields=Regex("\\s+")

    // Linux renders addresses in native-endian words, including IPv4-mapped IPv6.
    private fun address(raw: ByteArray)=buildString {
        val little=ByteOrder.nativeOrder()==ByteOrder.LITTLE_ENDIAN
        for (i in raw.indices) {
            val byte=raw[if (little) i xor 3 else i].toInt() and 255
            append(HEX[byte ushr 4])
            append(HEX[byte and 15])
        }
    }
    private fun port(n: Int)=":"+n.toString(16).uppercase().padStart(4,'0')

    fun lookup(
        protocol: Int, local: InetSocketAddress, remote: InetSocketAddress,
        accepts: (Int)->Boolean,
        open: (String)->BufferedReader = { File("/proc/net/$it").bufferedReader(Charsets.US_ASCII) }
    ): Int {
        val udp=protocol==17
        if ((!udp && protocol!=6) || local.port==0 || remote.port==0) return -1
        val src=local.address?.address ?: return -1
        val dst=remote.address?.address ?: return -1
        if (src.size!=dst.size) return -1
        val sport=port(local.port)
        val dport=port(remote.port)
        var owner=-1
        val started=System.nanoTime()
        try {
            for (v6 in listOf(false,true)) {
                if (!v6 && src.size!=4) continue
                val prefix=if (v6 && src.size==4) address(ByteArray(10)+byteArrayOf(-1,-1)) else ""
                val from=prefix+address(src)+sport
                val to=prefix+address(dst)+dport
                val any="0".repeat(if (v6) 32 else 8)
                val unbound=any+sport
                val wildcard=any+":0000"
                val net=(if (udp) "udp" else "tcp")+(if (v6) "6" else "")
                val key=sport+" "
                open(net).useLines { rows ->
                    for ((index,line) in rows.withIndex()) {
                        if (index>=4096 || System.nanoTime()-started>160_000_000L) return -1
                        if (!line.contains(key)) continue
                        val cols=line.trim().split(fields,limit=9)
                        if (cols.size<9) return -1
                        if (cols[1]!=from && !(udp && cols[1]==unbound)) continue
                        if (cols[2]!=to && !(udp && cols[2]==wildcard)) continue
                        if (!udp && cols[3] !in activeTcp) continue
                        val uid=cols[7].toIntOrNull() ?: return -1
                        if (uid<=0 || !accepts(uid) || (owner>=0 && owner!=uid)) return -1
                        owner=uid
                    }
                }
            }
        } catch (_: IOException) {
            return -1
        } catch (_: SecurityException) {
            return -1
        }
        return owner
    }
}
