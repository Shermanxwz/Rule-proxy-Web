// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

private const val SHELL="org.chromium.webapk.shell_apk."
internal fun isWebApk(pkg: String)=pkg.startsWith("org.chromium.webapk.")

// Keep only the route key. Paths and query strings from launch URLs
// are never written into the runtime, preferences, logs or sync documents.
internal data class WebSite(val host: String, val port: Int) {
    val label get()=if (port==443 || port==80) host else "$host:$port"
}

internal fun webSite(value: String?): WebSite? {
    val url=value?.toHttpUrlOrNull() ?: return null
    val name=url.host.removeSuffix(".")
    if (url.username.isNotEmpty() || url.password.isNotEmpty() || name.length>253 ||
        name.none { it in 'a'..'z' } || '.' !in name) return null
    if (url.port !in 1..65535 || !name.split('.').all { label ->
        label.length in 1..63 && !label.startsWith("-") && !label.endsWith("-") &&
            label.all { c -> c in 'a'..'z' || c in '0'..'9' || c=='-' }
    }) return null
    return WebSite(name,url.port)
}

internal data class WebApp(val browser: String, val site: WebSite, val label: String)

private fun PackageManager.webMetadata(pkg: String)=getApplicationInfo(pkg,
    PackageManager.GET_META_DATA or PackageManager.MATCH_DIRECT_BOOT_AWARE or
        PackageManager.MATCH_DIRECT_BOOT_UNAWARE).metaData

// This unverified declaration may only defer a site until an explicitly
// selected browser returns. It must never admit a UID or establish a route.
internal fun PackageManager.declaredHost(pkg: String)=runCatching {
    if (isWebApk(pkg)) webMetadata(pkg)?.getString(SHELL+"runtimeHost") else null
}.getOrNull()

internal fun PackageManager.webApp(pkg: String): WebApp? {
    if (!isWebApk(pkg)) return null
    return runCatching {
        val meta=webMetadata(pkg) ?: return null
        val site=webSite(meta.getString(SHELL+"startUrl")) ?: return null
        val scope=meta.getString(SHELL+"scope")
        if (!scope.isNullOrBlank() && webSite(scope)!=site) return null
        val bound=meta.getString(SHELL+"runtimeHost")?.takeIf { it.isNotBlank() }
        // Do not treat an arbitrary app named by manifest data as a browser.
        val intent=Intent(Intent.ACTION_VIEW,Uri.parse("https://example.com/"))
            .addCategory(Intent.CATEGORY_BROWSABLE).setPackage(bound)
        val info=resolveActivity(intent,PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo?.applicationInfo ?: return null
        if (!info.enabled || info.packageName==pkg || info.packageName=="android" ||
            (bound!=null && info.packageName!=bound)) return null
        WebApp(info.packageName,site,info.loadLabel(this).toString())
    }.getOrNull()
}

internal data class AppBindings(
    val packages: Map<String,Int>, val browsers: Map<Int,Map<WebSite,String?>>
)

// A null scope already captures every app. Resolve only pinned packages and
// their browser hosts there, never the saved allow-list or the full device.
// In selected mode a host must have been explicitly allowed by the user.
internal fun resolveAppBindings(
    scope: Set<String>?, saved: Map<String,String>, web: (String)->WebApp?,
    declaredHost: (String)->String?={ null },
    installed: (Set<String>)->Map<String,Int>
): AppBindings {
    val pins=if (scope==null) saved else saved.filterKeys { it in scope }
    val base=installed(scope ?: pins.keys)
    if (pins.isEmpty()) return AppBindings(base,emptyMap())
    val sites=base.keys.filter(::isWebApk).associateWith(web)
    val hosts=sites.values.mapNotNull { it?.browser }.toSet() - base.keys
    val packages=when {
        scope==null && hosts.isNotEmpty() -> base+installed(hosts)
        scope!=null && scope.size>base.size -> base - sites.keys.filter { pkg ->
            if (pkg !in pins) return@filter false
            val browser=sites[pkg]?.browser ?: declaredHost(pkg)
            browser!=null && browser in scope && browser !in base
        }.toSet()
        else -> base
    }
    return AppBindings(packages,browserRoutes(packages,pins,global=scope==null,resolve=sites::get))
}

// A WebAPK launches a host browser. Match its selected browser UID AND
// its exact hostname and port. Never silently add another UID to the app list.
internal fun browserRoutes(
    selected: Map<String,Int>, saved: Map<String,String>, global: Boolean=false, resolve: (String)->WebApp?
): Map<Int,Map<WebSite,String?>> {
    if (saved.isEmpty()) return emptyMap()
    val routes=mutableMapOf<Int,MutableMap<WebSite,String?>>()
    for (pkg in selected.keys.filter(::isWebApk)) {
        val app=resolve(pkg)
        val uid=app?.let { selected[it.browser] }
        if (app==null || uid==null) {
            if (pkg in saved && global) throw UserError(
                "无法识别网页应用的宿主浏览器，请检查浏览器或将该应用改为默认",
                "Cannot verify the web app's browser. Check the browser or reset the app to Default.")
            if (pkg in saved) throw UserError(
                "请同时选中网页应用的浏览器，或将该应用改为默认",
                "Select the browser hosting the web app or reset the app to Default.")
            continue
        }
        val node=saved[pkg]
        val hosts=routes.getOrPut(uid) { mutableMapOf() }
        if (app.site in hosts && hosts[app.site]!=node) throw UserError(
            "同一浏览器中使用相同域名和端口的网页应用需选择同一节点",
            "Web apps on the same host and port in one browser must use the same node.")
        hosts[app.site]=node
    }
    return routes.filter { (uid,hosts) ->
        hosts.values.any { it!=null } || saved.keys.any { selected[it]==uid }
    }
}
