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
import android.os.Build
import android.os.Bundle
import android.os.UserManager
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import java.io.File
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal const val VPN_BOOT = "vpn-boot"
private const val PERMISSION_ID = 88
private const val CHANNEL = "auto-connect"

internal fun bootEnabled(mode: Mode, options: Set<String>) =
    !independentEnabled(mode,options) && (if (mode == Mode.VPN) VPN_BOOT else "boot") in options

// service.d remains the only authority to start independent Root. The
// receiver can replay a package notification deferred until first unlock.
internal fun observeBootScope(mode: Mode, options: Set<String>, tracked: Boolean) =
    tracked && independentEnabled(mode,options) && "boot" in options

internal const val SCOPE_PENDING="scope-pending"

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

private val bootRevision=AtomicLong()
private val bootLock=Any()

internal fun Context.updateBootReceiver() {
    val app=applicationContext
    val component = ComponentName(app,Boot::class.java)
    val enabled = bootEnabled(Store.mode,Store.options)
    val observe = observeBootScope(Store.mode,Store.options,Store.routedPackages.isNotEmpty())
    val desired = if (enabled || observe) PackageManager.COMPONENT_ENABLED_STATE_ENABLED
        else PackageManager.COMPONENT_ENABLED_STATE_DISABLED
    val revision=bootRevision.incrementAndGet()
    // A quick reboot can lose PackageManager's deferred component write
    // even when the app preference already says enabled. Commit changes
    // on a worker, serializing rapid toggles. Never wake a stopped service.
    Store.scope.launch(Dispatchers.IO) {
        val failure=synchronized(bootLock) {
            if (bootRevision.get()!=revision) return@launch
            runCatching {
                val flag=app.createDeviceProtectedStorageContext().getSharedPreferences("startup",Context.MODE_PRIVATE)
                if (flag.getBoolean("enabled",false)!=enabled || !enabled && flag.contains("pending") ||
                    !observe && flag.contains(SCOPE_PENDING)) {
                    val edit=flag.edit().putBoolean("enabled",enabled)
                    if (!enabled) edit.remove("pending")
                    if (!observe) edit.remove(SCOPE_PENDING)
                    check(edit.commit())
                }
                val pm=app.packageManager
                if (pm.getComponentEnabledSetting(component)!=desired) {
                    val persist=if (Build.VERSION.SDK_INT>=30) PackageManager.SYNCHRONOUS else 0
                    pm.setComponentEnabledSetting(component,desired,PackageManager.DONT_KILL_APP or persist)
                }
            }.exceptionOrNull()
        }
        if (failure!=null) withContext(Dispatchers.Main) {
            if (bootRevision.get()==revision)
                Store.message=Store.text("无法更改开机自启，请检查系统设置","Cannot change startup. Check system settings.")
        }
    }
}

// Android 15 also sends BOOT_COMPLETED when a force-stopped package is opened.
// Record the current boot at opt-in and consume each subsequent boot once.
// Never touch credential-protected preferences until the user is unlocked.
private const val SEEN_BOOT = "startup-boot-count"
internal fun Context.rememberStartupBoot(): Boolean {
    val count = runCatching {
        Settings.Global.getInt(contentResolver, Settings.Global.BOOT_COUNT, -1)
    }.getOrDefault(-1)
    if (count < 0) return true // Keep startup working on ROMs without a boot counter.
    if (Store.prefs.getInt(SEEN_BOOT, -1) == count) return false
    Store.prefs.edit().putInt(SEEN_BOOT, count).apply()
    return true
}

internal fun Context.prepared() = runCatching { VpnService.prepare(this) == null }.getOrDefault(false)

private fun ready() = Store.idle && !Store.working && Store.profile != null &&
    (Store.all || Store.apps.isNotEmpty())

class Boot : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action !in setOf(Intent.ACTION_LOCKED_BOOT_COMPLETED,Intent.ACTION_BOOT_COMPLETED,
                Intent.ACTION_MY_PACKAGE_REPLACED)) return
        val flags=context.createDeviceProtectedStorageContext().getSharedPreferences("startup",Context.MODE_PRIVATE)
        val unlocked=context.getSystemService(UserManager::class.java).isUserUnlocked
        // The direct-boot receiver runs before credential storage is available.
        // It never opens the profile, account, preference provider or service.
        if (intent.action==Intent.ACTION_LOCKED_BOOT_COMPLETED || !unlocked) {
            if (!unlocked && flags.getBoolean("enabled",false)) {
                flags.edit().putBoolean("pending",true).apply()
                if (BuildConfig.DEBUG) android.util.Log.i("RuleProxy","Deferred until unlock")
            }
            return
        }
        if (flags.contains("pending")) flags.edit().remove("pending").apply()
        val update = when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED -> false
            Intent.ACTION_MY_PACKAGE_REPLACED -> true
            else -> return
        }
        val recheck=!update && flags.getBoolean(SCOPE_PENDING,false)
        if (recheck) flags.edit().remove(SCOPE_PENDING).apply()
        val pending = goAsync()
        val app = context.applicationContext
        Store.scope.launch(Dispatchers.IO) {
            try {
                Store.init(app)
                val interrupted = app.sessionMarker().isFile
                withContext(Dispatchers.Main.immediate) {
                    if (Store.independent) {
                        if (recheck && observeBootScope(Store.mode,Store.options,Store.routedPackages.isNotEmpty()))
                            Resident.packagesChanged()
                        return@withContext
                    }
                    // Seed existing opt-ins on their first upgrade. A package replacement
                    // still uses the independent "previously live VPN" test below.
                    if (update && !Store.prefs.contains(SEEN_BOOT)) app.rememberStartupBoot()
                    if (!update && !app.rememberStartupBoot()) {
                        if (BuildConfig.DEBUG) android.util.Log.i("RuleProxy","Ignored same-boot replay")
                        return@withContext
                    }
                    val resume=mayResume(Store.mode,Store.options,ready(),update,interrupted)
                    if (BuildConfig.DEBUG) android.util.Log.i("RuleProxy","Startup update=$update resume=$resume")
                    if (!resume) return@withContext
                    if (Store.mode == Mode.VPN) {
                        if (!app.prepared()) {
                            if (BuildConfig.DEBUG) android.util.Log.i("RuleProxy","Startup needs VPN consent")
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
