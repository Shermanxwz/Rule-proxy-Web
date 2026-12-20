// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import java.util.concurrent.Executors
import okhttp3.RequestBody
import okio.BufferedSink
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

// In the pinned core, the DNS dialer tags proxied lookups Inner and
// specialProxy. Never close user sockets, the speed-test group, DIRECT,
// or any connection solely because it uses a common port such as 443.
private val trackerId = Regex("[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
internal fun selectedResolverIds(snapshot: JSONObject): Set<String> = buildSet {
    val connections=snapshot.optJSONArray("connections") ?: return@buildSet
    for (i in 0 until connections.length()) {
        val connection=connections.optJSONObject(i) ?: continue
        val meta=connection.optJSONObject("metadata") ?: continue
        if (meta.optString("type")=="Inner" && meta.optString("specialProxy")==SELECT) {
            val id=connection.optString("id")
            if (trackerId.matches(id)) add(id)
        }
    }
}

// The dashboard needs the controller and isolated probe, never the tunnel's SOCKS credentials.
internal class Control(val api: Int, val token: String, val probe: Int, val password: String)

internal class Core(val ports: Control) {
    constructor(ports: Ports) : this(Control(ports.api,ports.token,ports.probe,ports.password))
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

    private val refresh=control.newBuilder().callTimeout(1200,TimeUnit.MILLISECONDS).build()
    private fun send(req: Request)=runCatching {
        refresh.newCall(req).execute().use { it.isSuccessful }
    }.getOrDefault(false)

    // Clearing the answer cache alone does not retire pooled DoT/DoH sockets
    // on the previous node. Take a bounded snapshot, never a wildcard delete.
    fun refreshResolver(): Boolean {
        val until=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(1400)
        val ids=runCatching {
            refresh.newCall(api("connections").build()).execute().use {
                check(it.isSuccessful)
                selectedResolverIds(JSONObject(it.bounded(8 * 1024 * 1024).decodeToString()))
            }
        }.getOrDefault(emptySet())
        for (id in ids.take(32)) {
            if (System.nanoTime()>=until) break
            send(api("connections/$id").delete().build())
        }
        return flushAnswers()
    }

    private fun flushAnswers()=send(api("cache/dns/flush").post(ByteArray(0).toRequestBody()).build())

    // A complete socket reset is reserved for a real network handover.
    fun resetUplink(): Boolean {
        val closed=send(api("connections").delete().build())
        return flushAnswers() && closed
    }

    // /connections contains cached RSS. /memory samples the process and starts
    // with a synthetic zero frame. Close the stream when the service stops.
    @Volatile var memoryBytes=0L
        private set

    fun watchMemory(): Call {
        val call=control.newBuilder().callTimeout(0,TimeUnit.SECONDS).build().newCall(api("memory").build())
        call.enqueue(object : okhttp3.Callback {
            override fun onFailure(call: Call, e: java.io.IOException) { memoryBytes=0L }
            override fun onResponse(call: Call, response: okhttp3.Response) {
                response.use {
                    if (!it.isSuccessful) return
                    runCatching {
                        val source=checkNotNull(it.body).source()
                        while (!call.isCanceled()) {
                            val bytes=JSONObject(source.readUtf8LineStrict(1024)).optLong("inuse")
                            if (bytes>0) memoryBytes=bytes
                        }
                    }
                    memoryBytes=0L
                }
            }
        })
        return call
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

    private fun stream(upload: Boolean, meter: Meter) {
        check(!cancelled.get())
        val buffer = ByteArray(65536)
        var sent = 0L
        val request = Request.Builder().header("Connection","close").header("Accept-Encoding","identity")
            .header("Cache-Control","no-store").header("User-Agent","RuleProxy-Speedtest/1.0")
        val url = if (upload) Targets.up else Targets.down
        request.url(url)
        // Plain HTTP is restricted to the emulator fixture. HTTPS authorizes the CONNECT only.
        if (BuildConfig.DEBUG && !url.toHttpUrl().isHttps) request.header("Proxy-Authorization",auth)
        if (upload) request.post(object : RequestBody() {
            override fun contentType() = "application/octet-stream".toMediaType()
            override fun isOneShot() = true
            override fun writeTo(sink: BufferedSink) {
                val deadline = meter.start(true)
                while (sent < 16 * 1024 * 1024 && System.nanoTime() < deadline) {
                    check(!cancelled.get())
                    sink.write(buffer)
                    sent += buffer.size
                    if (sent > 512 * 1024) meter.record(buffer.size)
                }
            }
        })
        measured(tunnel.newCall(request.build())) { response ->
            check(response.isSuccessful)
            if (upload) {
                response.bounded(1024 * 1024)
                meter.finish(sent)
            } else {
                val input = response.body!!.byteStream()
                val deadline = meter.start(false)
                var received = 0L
                while (received < 25 * 1024 * 1024 && System.nanoTime() < deadline) {
                    check(!cancelled.get())
                    val n = input.read(buffer)
                    if (n < 0) break
                    meter.record(n)
                    received += n
                }
                meter.finish(received)
            }
        }
    }

    private fun rate(upload: Boolean): Double? {
        val meter = Meter()
        val pool = Executors.newFixedThreadPool(2)
        try {
            val workers = List(2) {
                pool.submit {
                    try { stream(upload,meter) }
                    catch (e: Exception) {
                        if (BuildConfig.DEBUG) android.util.Log.d("RuleProxy","Transfer: "+e.javaClass.simpleName)
                    }
                }
            }
            workers.forEach { it.get() }
            return meter.peak(upload)
        } finally {
            pool.shutdownNow()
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
