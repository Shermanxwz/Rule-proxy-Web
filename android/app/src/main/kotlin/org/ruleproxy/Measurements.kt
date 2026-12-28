// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.round
import okhttp3.Call
import okhttp3.ConnectionPool
import okhttp3.Credentials
import okhttp3.EventListener
import okhttp3.OkHttpClient
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okio.BufferedSink
import org.json.JSONObject

internal val PURE_UDP_TYPES = setOf("hysteria", "hysteria2", "tuic", "wireguard")

internal data class Measurement(
    val delay: Int?,
    val down: Double? = null,
    val up: Double? = null,
    val lossPct: Double? = null,
    val jitterMs: Double? = null,
    val probeKind: String? = null,
    val downError: String? = null,
    val upError: String? = null,
    val errorKind: String? = null,
)

internal const val SPEEDTEST_USER_AGENT = "Mozilla/5.0 (compatible; RuleProxy/1.0)"
internal const val PARTIAL_MIN_BYTES = 64L * 1024L
internal val UPLOAD_CHUNK_SIZES = intArrayOf(
    128 * 1024,
    256 * 1024,
    512 * 1024,
    1024 * 1024,
    2 * 1024 * 1024,
)
internal const val UPLOAD_SCALE_THRESHOLD_NS = 500_000_000L
internal const val UPLOAD_MAX_BYTES_PER_STREAM = 16L * 1024L * 1024L
internal const val UPLOAD_MAX_RESPONSE_DRAIN_BYTES = 64L * 1024L

internal fun shouldRetryPrimary(error: String?): Boolean =
    error != "proxy_auth" && error != "forbidden" && error != "rate_limited"

internal fun classifySpeedtestError(statusCode: Int? = null, error: Throwable? = null): String {
    if (statusCode != null) {
        return when (statusCode) {
            429 -> "rate_limited"
            403 -> "forbidden"
            407 -> "proxy_auth"
            else -> "http_$statusCode"
        }
    }
    val msg = error?.message?.lowercase().orEmpty()
    return when {
        error is java.net.SocketTimeoutException || error is java.io.InterruptedIOException && "timeout" in msg -> "timeout"
        "407" in msg -> "proxy_auth"
        "timeout" in msg || "timed out" in msg -> "timeout"
        "reset" in msg || "broken pipe" in msg || "eof" in msg || error is java.io.EOFException || error is javax.net.ssl.SSLException -> "reset"
        error != null -> "err_${error.javaClass.simpleName.lowercase()}"
        else -> "empty"
    }
}

internal fun shouldSettlePartialDownload(
    cancelled: Boolean,
    receivedBytes: Long,
    eofReached: Boolean,
    minPartialBytes: Long = PARTIAL_MIN_BYTES,
): Boolean = !cancelled && (receivedBytes >= minPartialBytes || (eofReached && receivedBytes > 0L))

internal data class StabilityResult(
    val lossPct: Double?,
    val jitterMs: Double?,
    val probeKind: String,
    val sent: Int = 0,
    val received: Int = 0,
    val lost: Int = 0,
    val retransmitSpikes: Int = 0,
)

private fun round1(value: Double): Double = round(value * 10.0) / 10.0

internal fun computeLossJitterStats(
    samplesMs: List<Double?>,
    totalProbes: Int = samplesMs.size,
    detectSynRetransmit: Boolean = true,
): StabilityResult {
    val total = max(totalProbes, samplesMs.size)
    if (total <= 0) {
        return StabilityResult(null, null, "tcp", 0, 0, 0, 0)
    }
    val valid = samplesMs.filterNotNull()
    var clean = valid
    var spikes = 0
    if (detectSynRetransmit && valid.size >= 2) {
        val fast = valid.filter { it < 950.0 }.sorted()
        if (fast.isNotEmpty() && fast.first() < 350.0) {
            val medianFast = fast[fast.size / 2]
            val threshold = max(950.0, medianFast * 3.0)
            clean = valid.filter { it < threshold }
            spikes = valid.size - clean.size
        }
    }
    val received = clean.size
    val lost = max(0, total - received)
    val lossPct = round1(lost * 100.0 / total.toDouble())
    val jitterMs = if (clean.size >= 2) {
        var diffSum = 0.0
        for (i in 1 until clean.size) {
            diffSum += abs(clean[i] - clean[i - 1])
        }
        round1(diffSum / (clean.size - 1).toDouble())
    } else null
    return StabilityResult(
        lossPct = lossPct,
        jitterMs = jitterMs,
        probeKind = "tcp",
        sent = total,
        received = received,
        lost = lost,
        retransmitSpikes = spikes,
    )
}

internal fun resolveNodeTargets(host: String, ipVersion: String? = null): List<InetAddress> {
    val all = runCatching { InetAddress.getAllByName(host).toList() }.getOrDefault(emptyList())
    if (all.isEmpty()) return emptyList()
    val v4 = all.filterIsInstance<Inet4Address>()
    val v6 = all.filterIsInstance<Inet6Address>()
    return when (ipVersion?.lowercase()) {
        "ipv4" -> v4
        "ipv6" -> v6
        "ipv4-prefer" -> v4 + v6
        "ipv6-prefer" -> v6 + v4
        else -> all
    }
}

private fun tcpConnectOnce(
    target: InetAddress,
    port: Int,
    timeoutMs: Int,
    protectSocket: ((Socket) -> Boolean)? = null,
): Double? {
    val sock = Socket()
    return try {
        if (protectSocket != null && !protectSocket(sock)) return null
        val start = System.nanoTime()
        sock.connect(InetSocketAddress(target, port), timeoutMs)
        (System.nanoTime() - start) / 1_000_000.0
    } catch (_: Exception) {
        null
    } finally {
        runCatching { sock.close() }
    }
}

internal fun probeTcpLossJitter(
    host: String,
    port: Int,
    ipVersion: String? = null,
    count: Int = 12,
    concurrency: Int = 3,
    timeoutMs: Int = 1500,
    staggerMs: Long = 40L,
    protectSocket: ((Socket) -> Boolean)? = null,
    cancelled: (() -> Boolean)? = null,
    targetsOverride: List<InetAddress>? = null,
): StabilityResult {
    val total = max(1, count)
    val targets = targetsOverride ?: resolveNodeTargets(host, ipVersion)
    if (targets.isEmpty() || port !in 1..65535) {
        return StabilityResult(100.0, null, "tcp", total, 0, total, 0)
    }
    if (cancelled?.invoke() == true) {
        return StabilityResult(null, null, "tcp", 0, 0, 0, 0)
    }
    // Select one reachable target on probe 0, falling back across resolved addresses
    // (e.g. dual-stack domain returning unreachable IPv6 first on an IPv4-only link).
    var activeTarget = targets.first()
    var firstRtt = tcpConnectOnce(activeTarget, port, timeoutMs, protectSocket)
    if (firstRtt == null && targets.size > 1) {
        for (candidate in targets.drop(1)) {
            if (cancelled?.invoke() == true) break
            val altRtt = tcpConnectOnce(candidate, port, timeoutMs, protectSocket)
            if (altRtt != null) {
                activeTarget = candidate
                firstRtt = altRtt
                break
            }
        }
    }
    if (total == 1) {
        return computeLossJitterStats(listOf(firstRtt), totalProbes = 1, detectSynRetransmit = true)
            .copy(probeKind = "tcp")
    }
    val pool = Executors.newFixedThreadPool(min(max(1, concurrency), total - 1))
    try {
        val futures = List(total - 1) { idx ->
            pool.submit<Double?> {
                if (cancelled?.invoke() == true) return@submit null
                if (staggerMs > 0L) {
                    val delay = (idx % max(1, concurrency)) * staggerMs
                    if (delay > 0L) runCatching { Thread.sleep(delay) }
                }
                if (cancelled?.invoke() == true) return@submit null
                tcpConnectOnce(activeTarget, port, timeoutMs, protectSocket)
            }
        }
        val samples = buildList(total) {
            add(firstRtt)
            for (fut in futures) add(runCatching { fut.get() }.getOrNull())
        }
        return computeLossJitterStats(samples, totalProbes = total, detectSynRetransmit = true)
            .copy(probeKind = "tcp")
    } finally {
        pool.shutdownNow()
    }
}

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
        }
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .writeTimeout(12, TimeUnit.SECONDS)
        .callTimeout(20, TimeUnit.SECONDS)
        .connectionPool(ConnectionPool(0,1,TimeUnit.SECONDS)).build()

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

    private fun tunnelStability(
        count: Int = 10,
        concurrency: Int = 2,
        timeoutMs: Long = 2500L,
        staggerMs: Long = 40L,
    ): StabilityResult {
        val total = max(1, count)
        val probeClient = tunnel.newBuilder()
            .callTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .build()
        val url = Targets.delay
        val pool = Executors.newFixedThreadPool(min(max(1, concurrency), total))
        try {
            val futures = List(total) { index ->
                pool.submit<Double?> {
                    if (cancelled.get()) return@submit null
                    if (staggerMs > 0L && index > 0) {
                        val wait = (index % max(1, concurrency)) * staggerMs
                        if (wait > 0L) runCatching { Thread.sleep(wait) }
                    }
                    if (cancelled.get()) return@submit null
                    val req = Request.Builder().url(url).head()
                        .header("Connection", "close")
                        .header("Cache-Control", "no-store")
                        .header("User-Agent", "RuleProxy-Stability/1.0")
                    if (BuildConfig.DEBUG && !url.toHttpUrl().isHttps) req.header("Proxy-Authorization", auth)
                    runCatching {
                        val start = System.nanoTime()
                        measured(probeClient.newCall(req.build())) { resp ->
                            if (resp.code in 200..399) (System.nanoTime() - start) / 1_000_000.0 else null
                        }
                    }.getOrNull()
                }
            }
            val samples = futures.map { runCatching { it.get() }.getOrNull() }
            return computeLossJitterStats(samples, totalProbes = total, detectSynRetransmit = false)
                .copy(probeKind = "tunnel")
        } finally {
            pool.shutdownNow()
        }
    }

    private fun streamDownload(url: String, meter: Meter): String? {
        check(!cancelled.get())
        val buffer = ByteArray(65536)
        val request = Request.Builder()
            .url(url)
            .header("Connection", "close")
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-store")
            .header("User-Agent", SPEEDTEST_USER_AGENT)
        // Plain HTTP is restricted to the emulator fixture. HTTPS authorizes the CONNECT only.
        if (BuildConfig.DEBUG && !url.toHttpUrl().isHttps) request.header("Proxy-Authorization", auth)
        return measured(tunnel.newCall(request.build())) { response ->
            if (!response.isSuccessful) {
                return@measured classifySpeedtestError(statusCode = response.code)
            }
            val input = response.body!!.byteStream()
            val deadline = meter.streamDeadline(upload = false)
            var received = 0L
            var eof = false
            var error: String? = null
            try {
                while (received < 25 * 1024 * 1024 && System.nanoTime() < deadline) {
                    check(!cancelled.get())
                    val n = input.read(buffer)
                    if (n < 0) {
                        eof = true
                        break
                    }
                    meter.record(n)
                    received += n
                }
            } catch (e: Exception) {
                error = classifySpeedtestError(error = e)
                if (BuildConfig.DEBUG) android.util.Log.d("RuleProxy", "Download: " + e.javaClass.simpleName)
            } finally {
                if (shouldSettlePartialDownload(cancelled.get(), received, eof)) {
                    meter.finish(received)
                }
            }
            if (shouldSettlePartialDownload(cancelled.get(), received, eof)) null else (error ?: "empty")
        }
    }

    private fun drainSmallResponse(response: okhttp3.Response, maxBytes: Long = UPLOAD_MAX_RESPONSE_DRAIN_BYTES) {
        val source = response.body?.source() ?: return
        var drained = 0L
        val buf = ByteArray(8192)
        while (drained <= maxBytes) {
            val read = source.read(buf, 0, min(buf.size.toLong(), maxBytes - drained + 1L).toInt())
            if (read <= 0) break
            drained += read.toLong()
        }
    }

    private fun streamUpload(url: String, meter: Meter, client: OkHttpClient): String? {
        check(!cancelled.get())
        val payloadPool = ByteArray(UPLOAD_CHUNK_SIZES.last())
        val mediaType = "application/octet-stream".toMediaType()
        val deadline = meter.streamDeadline(upload = true)
        var chunkIdx = 0
        var totalAcked = 0L
        var lastError: String? = null
        while (totalAcked < UPLOAD_MAX_BYTES_PER_STREAM && System.nanoTime() < deadline) {
            check(!cancelled.get())
            val remaining = (UPLOAD_MAX_BYTES_PER_STREAM - totalAcked).toInt()
            val chunkSize = min(UPLOAD_CHUNK_SIZES[chunkIdx], remaining)
            if (chunkSize <= 0) break
            val body = payloadPool.toRequestBody(mediaType, 0, chunkSize)
            val request = Request.Builder()
                .url(url)
                .header("Connection", "keep-alive")
                .header("Cache-Control", "no-store")
                .header("User-Agent", SPEEDTEST_USER_AGENT)
                .post(body)
            // Plain HTTP is restricted to the emulator fixture. HTTPS authorizes the CONNECT only.
            if (BuildConfig.DEBUG && !url.toHttpUrl().isHttps) request.header("Proxy-Authorization", auth)
            val roundStart = System.nanoTime()
            val roundError = try {
                measured(client.newCall(request.build())) { response ->
                    if (!response.isSuccessful) {
                        drainSmallResponse(response)
                        classifySpeedtestError(statusCode = response.code)
                    } else {
                        drainSmallResponse(response)
                        val doneAt = System.nanoTime()
                        totalAcked += chunkSize.toLong()
                        meter.recordConfirmed(chunkSize.toLong(), doneAt)
                        if (doneAt - roundStart < UPLOAD_SCALE_THRESHOLD_NS && chunkIdx + 1 < UPLOAD_CHUNK_SIZES.size) {
                            chunkIdx++
                        }
                        null
                    }
                }
            } catch (e: Exception) {
                if (BuildConfig.DEBUG) android.util.Log.d("RuleProxy", "Upload: " + e.javaClass.simpleName)
                classifySpeedtestError(error = e)
            }
            if (roundError != null) {
                lastError = roundError
                break
            }
        }
        return if (totalAcked > 0L) null else (lastError ?: "empty")
    }

    private fun rate(upload: Boolean): Pair<Double?, String?> {
        val primary = if (upload) Targets.up else Targets.down
        val fallbacks = if (upload) Targets.upFallbacks else Targets.downFallbacks
        val candidates = listOf(primary) + fallbacks
        var lastError: String? = "empty"
        for ((idx, url) in candidates.withIndex()) {
            val attempts = if (idx == 0) 2 else 1
            for (attempt in 0 until attempts) {
                if (cancelled.get()) break
                val meter = Meter()
                val uploadPool = if (upload) ConnectionPool(4, 15, TimeUnit.SECONDS) else null
                val uploadClient = if (uploadPool != null) {
                    tunnel.newBuilder()
                        .connectionPool(uploadPool)
                        .eventListener(object : EventListener() {
                            override fun requestHeadersStart(call: Call) {
                                meter.markUploadStart()
                            }
                        })
                        .build()
                } else null
                val pool = Executors.newFixedThreadPool(2)
                val errors = java.util.Collections.synchronizedList(mutableListOf<String>())
                try {
                    val workers = List(2) {
                        pool.submit {
                            try {
                                val err = if (upload) streamUpload(url, meter, uploadClient!!) else streamDownload(url, meter)
                                if (err != null) errors.add(err)
                            } catch (e: Exception) {
                                errors.add(classifySpeedtestError(error = e))
                                if (BuildConfig.DEBUG) android.util.Log.d("RuleProxy", "Transfer: " + e.javaClass.simpleName)
                            }
                        }
                    }
                    workers.forEach { it.get() }
                    val peak = meter.peak(upload)
                    if (peak != null) return peak to null
                    if (errors.isNotEmpty()) lastError = errors.last()
                    if (lastError == "proxy_auth") return null to lastError
                    if (!shouldRetryPrimary(lastError)) break
                } finally {
                    pool.shutdownNow()
                    uploadPool?.evictAll()
                }
            }
        }
        return null to lastError
    }

    fun speed(
        name: String,
        node: Fields? = null,
        tcpProber: ((host: String, port: Int, ipVersion: String?) -> StabilityResult?)? = null,
        ipVersionOverride: String? = null,
    ): Measurement = speedLock.withLock {
        var ms = delay(name)
        if (ms == null && !cancelled.get()) {
            runCatching { Thread.sleep(150L) }
            if (!cancelled.get()) ms = delay(name)
        }
        if (ms == null) return Measurement(delay = null, errorKind = "node_unreachable")
        check(!cancelled.get())
        select(PROBE, name)
        val stability = runCatching {
            val type = (node?.get("type") as? String)?.lowercase()
            val server = (node?.get("server") as? String)?.trim()
            val port = (node?.get("port") as? Number)?.toInt()
            val ipVersion = ipVersionOverride ?: (node?.get("ip-version") as? String)
            if (type != null && type !in PURE_UDP_TYPES && !server.isNullOrEmpty() && port != null && port in 1..65535) {
                if (tcpProber != null) tcpProber(server, port, ipVersion)
                else probeTcpLossJitter(server, port, ipVersion, cancelled = { cancelled.get() })
            } else {
                tunnelStability()
            }
        }.getOrNull()
        val (down, downError) = runCatching { rate(false) }.getOrElse { null to classifySpeedtestError(error = it) }
        val (up, upError) = runCatching { rate(true) }.getOrElse { null to classifySpeedtestError(error = it) }
        val errorKind = if (down == null && up == null) "speedtest_failed" else null
        Measurement(ms, down, up, stability?.lossPct, stability?.jitterMs, stability?.probeKind, downError, upError, errorKind)
    }
}
