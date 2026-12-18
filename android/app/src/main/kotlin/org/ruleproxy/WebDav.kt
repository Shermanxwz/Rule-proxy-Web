// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import okhttp3.Credentials
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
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

internal fun davHttpError(code: Int): UserError {
    val reason = when(code) {
        in 300..399 -> "请填写重定向后的 HTTPS 目录" to "Enter the final HTTPS folder URL"
        401 -> "请检查用户名和应用密码" to "Check username and app password"
        403 -> "当前账号无权访问，请检查目录权限" to "Check folder permissions"
        404,409 -> "请确认 WebDAV 目录已存在" to "Make sure the WebDAV folder exists"
        405,501 -> "该地址不支持此 WebDAV 操作" to "This endpoint does not support this WebDAV operation"
        412 -> "云端已变更，请重新拉取或合并" to "Cloud data changed. Pull or merge again."
        413 -> "文件超过服务器限制" to "File exceeds the server limit"
        423 -> "文件已锁定，请稍后再试" to "File locked. Try later."
        429 -> "请求过于频繁，请稍后再试" to "Too many requests. Try later."
        507 -> "云端空间不足" to "Remote storage full"
        in 500..599 -> "服务暂不可用，请稍后重试" to "Service unavailable. Try later."
        else -> "请检查目录和访问权限" to "Check the folder and access rights"
    }
    return UserError("WebDAV $code · ${reason.first}", "WebDAV $code · ${reason.second}")
}

internal inline fun <T> davOperation(run: () -> T): T = try { run() }
catch (e: UserError) { throw e }
catch (_: javax.net.ssl.SSLException) { throw UserError("WebDAV 证书或 TLS 验证失败","WebDAV certificate or TLS verification failed") }
catch (_: java.net.UnknownHostException) { throw UserError("无法解析 WebDAV 域名，请检查地址与 DNS","Check the WebDAV hostname and DNS") }
catch (_: java.io.InterruptedIOException) { throw UserError("WebDAV 连接超时，请稍后再试","WebDAV connection timed out") }
catch (_: java.io.IOException) { throw UserError("无法连接 WebDAV，请检查网络和服务地址","Cannot reach WebDAV. Check the network and URL.") }
catch (e: Exception) {
    if (e.message == CONFLICT) throw UserError("同步冲突，请选择上传或拉取以保留需要的版本","Sync conflict. Choose upload or pull to keep one version.")
    throw UserError("同步数据校验失败，未替换本机配置","Sync validation failed. Local profile unchanged.")
}

internal class Dav(endpoint: String, user: String, pass: String) {
    private val base = endpoint.trim().trimEnd('/').toHttpUrlOrNull()?.takeIf {
        endpoint.trim().startsWith("https://",true) && it.isHttps && it.username.isEmpty() && it.password.isEmpty()
            && it.query == null && it.fragment == null && '\\' !in endpoint
            && '@' !in endpoint.trim().substring(8).substringBefore('/')
            && it.pathSegments.last() !in setOf("ruleproxy.json","ruleproxy_android_apps.json")
    } ?: throw UserError("请填写 HTTPS 目录地址，不含文件名、账号或参数","Enter an HTTPS folder URL without a filename, login or query")
    private val credentials: String
    init {
        if (user.isBlank() || ':' in user || pass.isEmpty() || user.length>=4096 || pass.length>=4096)
            throw UserError("请填写用户名和应用密码，用户名不能含冒号","Enter username and app password. Omit colons in the username.")
        credentials = Credentials.basic(user,pass,Charsets.UTF_8)
    }

    private fun request(name: String) = Request.Builder()
        .url(base.newBuilder().addPathSegment(name).build())
        .header("Authorization",credentials).header("Cache-Control","no-cache, no-store")
        .header("Accept-Encoding","identity")

    // Never write a test file. A missing profile alone does not prove that the directory exists.
    fun checkConnection(): Boolean {
        val content=get("ruleproxy.json").bytes
        if (content!=null) { decodeProfile(content); return true }
        val req=request("").header("Depth","0").method("PROPFIND",ByteArray(0).toRequestBody()).build()
        direct.newCall(req).execute().use { if (it.code!=207) throw davHttpError(it.code) }
        return false
    }

    private fun decodeProfile(bytes: ByteArray): Profile = try {
        Profile.decode(bytes.decodeToString(throwOnInvalidSequence=true))
    } catch (_: Exception) {
        throw UserError("云端 ruleproxy.json 格式或版本不受支持，请检查文件","Invalid or unsupported remote ruleproxy.json")
    }

    private data class Previous(val bytes: ByteArray?, val tag: String?)
    private fun get(name: String): Previous = direct.newCall(request(name).build()).execute().use {
        if (it.code == 404) return Previous(null,null)
        if (it.code!=200) throw davHttpError(it.code)
        val data=try { it.bounded(LIMIT) } catch (_: IllegalArgumentException) {
            throw UserError("云端文件超过 4 MiB","Remote file exceeds 4 MiB")
        }
        Previous(data,it.header("ETag"))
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
                if (it.code !in setOf(200,201,204)) throw davHttpError(it.code)
            }
        if (!bytes.contentEquals(get(name).bytes))
            throw UserError("云端回读不一致，请检查存储服务后重试","Cloud read-back differs. Check the storage service and try again.")
    }

    fun sync(action: String, previous: Profile?, local: Profile?, dns: Boolean, selection: Boolean): Pair<Profile,Profile> {
        val name = "ruleproxy.json"
        val old = get(name)
        val remote = old.bytes?.let { decodeProfile(it) }
        val left = local?.options(remote,dns,selection)
        val next = when (action) {
            "pull" -> remote ?: throw UserError("目录中没有 ruleproxy.json，请先从另一端上传","No ruleproxy.json here. Upload from another device first.")
            "push" -> left ?: throw UserError("请先导入本地配置","Import a local profile first")
            "merge" -> when {
                remote == null -> left ?: throw UserError("两端均无配置，请先导入 YAML 或订阅","No profile on either side. Import YAML or a subscription first.")
                left == null -> remote
                else -> Profile.merge(previous,left,remote)
            }
            else -> error("Invalid operation")
        }
        val doc = next.json()
        val canonical = Profile.decode(doc.toString())
        val applied = canonical.options(local,dns,selection).let { it.copy(selected=it.active) }
        applied.json()
        if (action != "pull" && left != null) write(name,doc,old)
        return applied to canonical
    }

    fun apps(upload: Set<String>?): Set<String> {
        val name = "ruleproxy_android_apps.json"
        val old = get(name)
        val saved = old.bytes?.let { strictObject(it.decodeToString(throwOnInvalidSequence=true)) }
        if (saved != null) require(saved.get("version")==1 && saved.has("packages"))
        val items = upload ?: saved?.getJSONArray("packages")?.strings()?.toSet()
            ?: throw UserError("云端还没有应用名单备份","No app list backup in this folder")
        check(items.size <= 10000 && items.all { it.matches(Regex("[A-Za-z0-9_.]{1,255}")) })
        if (upload != null) {
            write(name,JSONObject().put("version",1).put("packages",JSONArray(items.sorted())),old)
        }
        return items
    }
}
