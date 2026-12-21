// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.net.ConnectivityManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import java.io.Closeable
import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlin.concurrent.thread

// The SOCKS bridge otherwise loses the original source tuple. Ask Android
// inside the active VPN before opening the bridge socket. This requires
// neither a public control port nor another VPN.
internal class VpnAppRoutes(
    private val manager: ConnectivityManager, policy: Policy, ports: Ports
) : Closeable {
    private val routes=buildMap {
        for ((uid,node) in policy.nodes) if (uid !in policy.browsers) put(uid,ports.appPort(node))
        for (uid in policy.browsers.keys) put(uid,ports.browserPort(uid))
    }
    // In All apps the UID table contains routing overrides, not a whitelist.
    private val accepts=policy.socketOwners()
    private val normal=ports.mixed
    private val pair=ParcelFileDescriptor.createSocketPair()
    val fd get()=pair[0].fd
    private val worker=thread(isDaemon=true,name="RuleProxy owner") { serve() }
    val alive get()=worker.isAlive

    private fun serve() {
        try {
            DataInputStream(ParcelFileDescriptor.AutoCloseInputStream(pair[1])).use { input ->
                if (Build.VERSION.SDK_INT<29) return
                val address=ByteArray(32)
                val answer=ByteArray(2)
                while (true) {
                    val protocol=input.readUnsignedByte()
                    val size=input.readUnsignedByte()
                    val source=input.readUnsignedShort()
                    val target=input.readUnsignedShort()
                    if (size!=4 && size!=16) return
                    input.readFully(address)
                    fun endpoint(start: Int,port: Int)=InetSocketAddress(
                        InetAddress.getByAddress(address.copyOfRange(start,start+size)),port)
                    val local=endpoint(0,source)
                    val remote=endpoint(16,target)
                    val reported=manager.getConnectionOwnerUid(protocol,local,remote)
                    val uid=if (reported<0 && Build.HARDWARE=="redroid") {
                        ContainerSocketOwner.lookup(protocol,local,remote,accepts)
                    } else reported
                    // An unidentified socket cannot safely use another app's node.
                    val port=if (uid<0) 0 else routes[uid] ?: normal
                    answer[0]=(port ushr 8).toByte()
                    answer[1]=port.toByte()
                    if (Os.write(pair[1].fileDescriptor,answer,0,2)!=2) return
                }
            }
        } catch (_: IOException) {
            // The engine shuts down its endpoint after joining HEV.
        } catch (_: android.system.ErrnoException) {
            // A broken channel is handled by the existing engine recovery.
        } catch (_: RuntimeException) {
            // Permission can be revoked while Binder is handling the lookup.
        }
    }

    override fun close() {
        runCatching { Os.shutdown(pair[0].fileDescriptor,OsConstants.SHUT_RDWR) }
        runCatching { pair[0].close() }
        runCatching { worker.join(500) }
    }
}
