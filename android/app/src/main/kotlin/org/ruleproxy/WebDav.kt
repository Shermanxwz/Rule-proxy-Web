// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import okhttp3.Credentials
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.net.Proxy
import java.util.concurrent.TimeUnit

internal val direct = OkHttpClient.Builder().proxy(Proxy.NO_PROXY)
    .followRedirects(false).followSslRedirects(false).callTimeout(25,TimeUnit.SECONDS).build()

internal fun Response.bounded(max: Int): ByteArray {
    val stream = checkNotNull(body).source()
    require(!stream.request(max.toLong()+1))
    return stream.readByteArray()
}

internal fun strictObject(s: String): JSONObject {
    val stream = JSONTokener(s)
    val result = stream.nextValue() as JSONObject
    require(stream.nextClean() == '\u0000' && '\u0000' !in s)
    return result
}

internal fun padded(doc: JSONObject, size: Int): ByteArray {
    val raw = doc.toString().toByteArray()
    require(maxOf(raw.size,size) <= LIMIT)
    return if (raw.size>=size) raw else raw + ByteArray(size-raw.size) { 32 }
}

internal class Dav(private val endpoint: String, user: String, pass: String) {
    private val base = endpoint.trimEnd('/').toHttpUrl()
    private val credentials = Credentials.basic(user,pass,Charsets.UTF_8)
    init {
        require(base.isHttps && base.username.isEmpty() && base.password.isEmpty() &&
            base.query == null && base.fragment == null && user.isNotBlank() && ':' !in user && pass.isNotEmpty())
    }

    private fun request(name: String) = Request.Builder()
        .url(base.newBuilder().addPathSegment(name).build())
        .header("Authorization",credentials).header("Cache-Control","no-cache, no-store")
        .header("Accept-Encoding","identity")

    private data class Previous(val bytes: ByteArray?, val tag: String?)
    private fun get(name: String): Previous = direct.newCall(request(name).build()).execute().use {
        if (it.code == 404) return Previous(null,null)
        check(it.code == 200)
        Previous(it.bounded(LIMIT), it.header("ETag"))
    }

    private fun write(name: String, doc: JSONObject, old: Previous) {
        val bytes = padded(doc,old.bytes?.size ?: 0)
        val req = request(name)
        when {
            old.bytes == null -> req.header("If-None-Match","*")
            old.tag != null && !old.tag.startsWith("W/") -> req.header("If-Match",old.tag)
            else -> check(old.bytes.contentEquals(get(name).bytes)) { CONFLICT }
        }
        direct.newCall(req.put(bytes.toRequestBody("application/json; charset=utf-8".toMediaType())).build())
            .execute().use {
                check(it.code != 412) { CONFLICT }
                check(it.code in setOf(200,201,204))
            }
        check(bytes.contentEquals(get(name).bytes)) { "回读校验失败 / Verification failed" }
    }

    fun sync(action: String, previous: Profile?, local: Profile?, dns: Boolean, selection: Boolean): Pair<Profile,Profile> {
        val name = "ruleproxy.json"
        val old = get(name)
        val remote = old.bytes?.let { Profile.decode(it.decodeToString(throwOnInvalidSequence=true)) }
        val left = local?.options(remote,dns,selection)
        val next = when (action) {
            "pull" -> checkNotNull(remote)
            "push" -> checkNotNull(left)
            "merge" -> when {
                remote == null -> checkNotNull(left)
                left == null -> remote
                else -> Profile.merge(previous,left,remote)
            }
            else -> error("Invalid operation")
        }
        val doc = next.json()
        val canonical = Profile.decode(doc.toString())
        val applied = canonical.options(local,dns,selection).let { it.copy(selected=it.active) }
        applied.json()
        if (action != "pull") write(name,doc,old)
        return applied to canonical
    }

    fun apps(upload: Set<String>?): Set<String> {
        val name = "ruleproxy_android_apps.json"
        val old = get(name)
        val saved = old.bytes?.let { strictObject(it.decodeToString(throwOnInvalidSequence=true)) }
        if (saved != null) require(saved.get("version")==1 && saved.has("packages"))
        val items = upload ?: checkNotNull(saved).getJSONArray("packages").strings().toSet()
        check(items.size <= 10000 && items.all { it.matches(Regex("[A-Za-z0-9_.]{1,255}")) })
        if (upload != null) {
            write(name,JSONObject().put("version",1).put("packages",JSONArray(items.sorted())),old)
        }
        return items
    }
}
