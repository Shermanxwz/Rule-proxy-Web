// Copyright 2026, AsteriskMETA contributors
// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal const val VPN_BOOT = "vpn-boot"
private const val PERMISSION_ID = 88
private const val CHANNEL = "auto-connect"

internal fun bootEnabled(mode: Mode, options: Set<String>) =
    (if (mode == Mode.VPN) VPN_BOOT else "boot") in options

internal fun mayResume(mode: Mode, options: Set<String>, ready: Boolean, update: Boolean, interrupted: Boolean) =
    ready && bootEnabled(mode,options) && (!update || mode == Mode.VPN && interrupted)

// No profiles or credentials in either marker. Only the service owns the
// request. Package replacement additionally requires a previously live bridge.
internal fun Context.sessionMarker() = File(noBackupFilesDir,"vpn-session")
internal fun Context.resumeMarker(vpn: Boolean=true) =
    File(noBackupFilesDir,if (vpn) "vpn-requested" else "root-requested")
internal fun Context.endSession() {
    resumeMarker().delete()
    sessionMarker().delete()
}

internal fun Context.updateBootReceiver() {
    val component = ComponentName(this,Boot::class.java)
    val enabled = bootEnabled(Store.mode,Store.options)
    val desired = if (enabled) PackageManager.COMPONENT_ENABLED_STATE_ENABLED
        else PackageManager.COMPONENT_ENABLED_STATE_DISABLED
    // The manifest default preserves existing Root users across the first upgrade.
    runCatching {
        if (packageManager.getComponentEnabledSetting(component) != desired)
            packageManager.setComponentEnabledSetting(component,desired,PackageManager.DONT_KILL_APP)
    }.onFailure {
        Store.message=Store.text("无法更改开机自启，请检查系统设置","Cannot change startup. Check system settings.")
    }
}

internal fun Context.prepared() = runCatching { VpnService.prepare(this) == null }.getOrDefault(false)

private fun ready() = Store.idle && !Store.working && Store.profile != null &&
    (Store.all || Store.apps.isNotEmpty())

class Boot : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val update = when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED -> false
            Intent.ACTION_MY_PACKAGE_REPLACED -> true
            else -> return
        }
        val pending = goAsync()
        val app = context.applicationContext
        Store.scope.launch(Dispatchers.IO) {
            try {
                Store.init(app)
                val interrupted = app.sessionMarker().isFile
                withContext(Dispatchers.Main.immediate) {
                    if (!mayResume(Store.mode,Store.options,ready(),update,interrupted)) return@withContext
                    if (Store.mode == Mode.VPN) {
                        if (!app.prepared()) {
                            app.endSession()
                            app.requestRenewal()
                            return@withContext
                        }
                    }
                    app.command(boot=true)
                }
            } finally {
                pending.finish()
            }
        }
    }
}

internal fun Context.clearRenewal() {
    getSystemService(NotificationManager::class.java).cancel(PERMISSION_ID)
    Store.prefs.edit().remove("needs-vpn-consent").apply()
}

private fun Context.requestRenewal() {
    Store.prefs.edit().putBoolean("needs-vpn-consent",true).apply()
    // MainActivity can reuse the process that received BOOT_COMPLETED.
    Store.showConsentReminder()
    val manager = getSystemService(NotificationManager::class.java)
    if (!manager.areNotificationsEnabled()) return
    val title=Store.text("开机自动连接","Connect on startup")
    manager.createNotificationChannel(NotificationChannel(CHANNEL,title,NotificationManager.IMPORTANCE_LOW))
    val consent=PendingIntent.getActivity(this,PERMISSION_ID,Intent(this,RenewVpn::class.java),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    val note=Notification.Builder(this,CHANNEL).setContentIntent(consent)
        .setSmallIcon(android.R.drawable.stat_sys_warning).setOnlyAlertOnce(true).setAutoCancel(true)
        .setContentTitle("RuleProxy · $title")
        .setContentText(Store.text("VPN 授权已失效，点按重新授权并连接","Tap to approve VPN access and reconnect."))
        .build()
    runCatching { manager.notify(PERMISSION_ID,note) }
}

// A private, user-initiated notification action. Never launch an activity from Boot.
class RenewVpn : ComponentActivity() {
    private fun eligible() = Store.mode == Mode.VPN && VPN_BOOT in Store.options && ready()
    private fun connect() {
        if (eligible() && prepared()) command()
        finish()
    }

    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) connect() else finish()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Store.init(this)
        if (!eligible()) { finish(); return }
        if (savedInstanceState != null) return
        runCatching {
            val request = VpnService.prepare(this)
            if (request == null) connect() else consent.launch(request)
        }.onFailure { finish() }
    }
}
