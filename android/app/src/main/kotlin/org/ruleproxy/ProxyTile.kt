// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.provider.Settings
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.compose.runtime.snapshotFlow
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.ruleproxy.Store.text

internal enum class TileAction { WAIT, OPEN, MANAGE, STOP, START }
internal fun tileAction(busy: Boolean, running: Boolean, managed: Boolean,
                        configured: Boolean, authorized: Boolean): TileAction = when {
    busy -> TileAction.WAIT
    running && managed -> TileAction.MANAGE
    running -> TileAction.STOP
    !configured || !authorized -> TileAction.OPEN
    else -> TileAction.START
}

class ProxyTile : TileService() {
    private var detach: (() -> Unit)?=null
    private var observer: Job?=null

    override fun onStartListening() {
        super.onStartListening()
        Store.init(this)
        if (observer!=null) return
        detach=EngineLink.attach(dashboard=false)
        observer=Store.scope.launch {
            snapshotFlow {
                when {
                    Store.attaching || Store.stopping -> Tile.STATE_UNAVAILABLE to text("更新中","Updating")
                    Store.checkRoot -> Tile.STATE_INACTIVE to text("检查 Root 授权","Check root access")
                    Store.waiting -> Tile.STATE_ACTIVE to text("等待网络","Waiting for network")
                    Store.recovering -> Tile.STATE_ACTIVE to text("正在重连","Reconnecting")
                    Store.starting -> Tile.STATE_UNAVAILABLE to text("正在连接","Connecting")
                    Store.core!=null -> Tile.STATE_ACTIVE to if (Store.alwaysOn) text("始终开启","Always-on") else Store.mode.title
                    else -> Tile.STATE_INACTIVE to text("已停止","Stopped")
                }
            }.collect { (nextState,nextLabel) ->
                qsTile?.apply {
                    this.state=nextState
                    this.label="RuleProxy"
                    if (Build.VERSION.SDK_INT>=29) subtitle=nextLabel
                    contentDescription="RuleProxy · $nextLabel"
                    updateTile()
                    if (BuildConfig.DEBUG) android.util.Log.i("RuleProxy","Tile state=$nextState")
                }
            }
        }
    }

    override fun onStopListening() {
        release()
        super.onStopListening()
    }

    override fun onDestroy() { release(); super.onDestroy() }

    private fun release() {
        observer?.cancel()
        observer=null
        detach?.invoke()
        detach=null
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) unlockAndRun { click() } else click()
    }

    private fun click() {
        if (observer==null) return
        if (Store.checkRoot) return open(Intent(this,MainActivity::class.java))
        val ready=Store.profile!=null && (Store.all || Store.apps.isNotEmpty())
        when (tileAction(Store.attaching || Store.stopping || Store.working,Store.canStop,
                Store.alwaysOn,ready,Store.mode!=Mode.VPN || prepared())) {
            TileAction.STOP -> command(stop=true)
            TileAction.START -> command()
            TileAction.OPEN -> open(Intent(this,MainActivity::class.java))
            TileAction.MANAGE -> open(Intent(Settings.ACTION_VPN_SETTINGS))
            TileAction.WAIT -> Unit
        }
    }

    @Suppress("DEPRECATION")
    private fun open(destination: Intent) {
        destination.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT>=34) startActivityAndCollapse(PendingIntent.getActivity(
            this,31,destination,PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
        else startActivityAndCollapse(destination)
    }
}
