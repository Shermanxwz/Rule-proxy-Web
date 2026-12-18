// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import okhttp3.Call
import okhttp3.Credentials
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.ConnectionPool
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

internal data class Measurement(val delay: Int?, val down: Double? = null, val up: Double? = null)

internal class Core(val ports: Ports) {
    private val control = direct.newBuilder().callTimeout(6,TimeUnit.SECONDS).build()
    private val pending = ConcurrentHashMap.newKeySet<Call>()
    private val speedLock = ReentrantLock()
    val cancelled = AtomicBoolean(false)
    private val auth = Credentials.basic("probe",ports.password)
    private val tunnel = direct.newBuilder()
        .proxy(Proxy(Proxy.Type.HTTP,InetSocketAddress("127.0.0.1",ports.probe)))
        .proxyAuthenticator { _, response ->
            if (response.request.header("Proxy-Authorization")!=null) null
            else response.request.newBuilder().header("Proxy-Authorization",auth).build()
        }.connectionPool(ConnectionPool(0,1,TimeUnit.SECONDS)).build()

    fun cancel() {
        cancelled.set(true)
        pending.forEach { it.cancel() }
    }

    private fun <T> measured(call: Call, read: (okhttp3.Response) -> T): T {
        pending.add(call)
        try {
            check(!cancelled.get())
            return call.execute().use(read)
        } finally { pending.remove(call) }
    }

    private fun api(path: String) = Request.Builder().url("http://127.0.0.1:${ports.api}/$path")
        .header("Authorization","Bearer ${ports.token}")

    fun info(path: String): JSONObject = control.newCall(api(path).build()).execute().use {
        check(it.isSuccessful)
        JSONObject(it.bounded(8 * 1024 * 1024).decodeToString())
    }

    private fun select(group: String, name: String) {
        val req = api("proxies/$group").put(JSONObject().put("name",name).toString()
            .toRequestBody("application/json".toMediaType())).build()
        control.newCall(req).execute().use { check(it.isSuccessful) }
    }

    fun switch(name: String) = select(SELECT,name)

    fun delay(name: String): Int? {
        val url = "http://127.0.0.1:${ports.api}/proxies/".toHttpUrl().newBuilder()
            .addPathSegment(name).addPathSegment("delay")
            .addQueryParameter("url",Targets.delay).addQueryParameter("timeout","5000")
            .addQueryParameter("expected","204").build()
        return measured(control.newCall(api("").url(url).build())) {
            if (!it.isSuccessful) null else JSONObject(it.body!!.string()).optInt("delay").takeIf { n -> n > 0 }
        }
    }

    private fun rate(upload: Boolean): Double {
        val size = if (upload) 2*1024*1024 else 8*1024*1024
        val request = Request.Builder().header("Connection","close").header("Accept-Encoding","identity")
        if (upload) request.url(Targets.up).post(ByteArray(size).toRequestBody("application/octet-stream".toMediaType()))
        else request.url(Targets.down)
        val call = tunnel.newCall(request.build())
        val start = System.nanoTime()
        return measured(call) { response ->
            check(response.isSuccessful)
            val read = response.bounded(size).size
            val elapsed = (System.nanoTime()-start).coerceAtLeast(1)
            if (!upload) check(read == size)
            size * 8000.0 / elapsed
        }
    }

    fun speed(name: String): Measurement = speedLock.withLock {
        val ms = delay(name) ?: return Measurement(null)
        check(!cancelled.get())
        select(PROBE,name)
        val down = runCatching { rate(false) }.getOrNull()
        val up = runCatching { rate(true) }.getOrNull()
        Measurement(ms,down,up)
    }
}
