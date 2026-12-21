// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.app.Activity
import android.app.ActivityManager
import android.content.Context
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.Bitmap
import android.graphics.Canvas as BitmapCanvas
import android.net.Uri
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.ruleproxy.Store.text

@Composable
internal fun Profiles(navigate:(Int)->Unit) {
    val app=Store.app
    val picker=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri!=null) Store.task {
            val name=app.contentResolver.query(uri,arrayOf(OpenableColumns.DISPLAY_NAME),null,null,null)
                ?.use { if(it.moveToFirst()) it.getString(0) else null } ?: "YAML"
            val raw=app.contentResolver.openInputStream(uri)!!.use { stream ->
                val buffer=ByteArray(LIMIT/2+1)
                var n=0
                while (n<buffer.size) {
                    val count=stream.read(buffer,n,buffer.size-n)
                    if (count<0) break
                    n+=count
                }
                if(n>=buffer.size) throw UserError("配置文件超过 2 MiB","Profile exceeds 2 MiB")
                buffer.decodeToString(endIndex=n,throwOnInvalidSequence=true)
            }
            Store.add(name,raw)
        }
    }
    var url by remember { mutableStateOf("") }
    var remove by remember { mutableStateOf<String?>(null) }
    val editable=Store.idle && !Store.working
    val removable=editable && !Store.independent && !Resident.publishing
    remove?.let { id ->
        AlertDialog(containerColor=MaterialTheme.colorScheme.surface,onDismissRequest={ remove=null },
            title={ Text(text("从本机移除配置？","Remove local profile?")) },
            text={ Text(Store.title(id)+"\n\n"+text(
                "只移除应用内的本地配置，保留源文件和 WebDAV 上的内容。此操作无法撤销。",
                "This removes the local profile only. The source file and WebDAV are unchanged. This cannot be undone.")) },
            dismissButton={ TextButton({ remove=null }) { Text(text("取消","Cancel")) } },
            confirmButton={ TextButton({ remove=null; Store.removeLocal(id) },enabled=removable && id in Store.files) {
                Text(text("从本机移除","Remove from device"),color=MaterialTheme.colorScheme.error)
            } })
    }
    Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=gap) {
        if (Store.files.isNotEmpty()) Panel {
            Store.files.forEach { id ->
                Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically) {
                    Box(Modifier.weight(1f)) {
                        Line(Store.title(id),if (id==Store.active) "✓" else "",editable) { Store.task { Store.activate(id) } }
                    }
                    val label=text("移除本地配置","Remove local profile")+" "+Store.title(id)
                    IconButton({ remove=id },enabled=removable,
                        modifier=Modifier.semantics { contentDescription=label }) {
                        val tint=if (removable) muted else muted.copy(alpha=.38f)
                        Canvas(Modifier.size(20.dp)) {
                            val u=size.width/20f
                            fun stroke(x:Int,y:Int,a:Int,b:Int) = drawLine(tint,
                                androidx.compose.ui.geometry.Offset(x*u,y*u),
                                androidx.compose.ui.geometry.Offset(a*u,b*u),1.5f*u,
                                cap=androidx.compose.ui.graphics.StrokeCap.Round)
                            stroke(3,5,17,5)
                            stroke(8,2,12,2)
                            stroke(5,5,6,17)
                            stroke(15,5,14,17)
                            stroke(6,17,14,17)
                            stroke(8,8,8,14)
                            stroke(12,8,12,14)
                        }
                    }
                }
            }
        }
        Panel {
            Line(text("导入本地 YAML","Open local YAML"),enabled=Store.idle && !Store.working) { picker.launch(arrayOf("*/*")) }
            OutlinedTextField(url,{ url=it },label={ Text(text("订阅链接","Subscription URL")) },
                modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(12.dp),singleLine=true,visualTransformation=PasswordVisualTransformation())
            Button({ Store.fetch(url.trim()) },enabled=Store.idle && !Store.working && url.isNotBlank()) {
                Text(text("导入订阅","Import subscription"))
            }
        }
        Panel { Line("WebDAV",Store.status.ifBlank { text("同步与备份","Sync and backup") }) { navigate(5) } }
        if (!Store.idle) Text(text("停用代理后可切换配置","Stop before switching profiles"),color=muted)
    }
}

private fun changeOption(key: String, enabled: Boolean) {
    Store.options=if (enabled) Store.options+key else Store.options-key
    Store.savePrefs()
}

@Composable
private fun Toggle(key: String, label: String, enabled: Boolean=true, change: (Boolean)->Unit={ changeOption(key,it) }) {
    val checked=key in Store.options
    Row(Modifier.fillMaxWidth().heightIn(min=48.dp).toggleable(checked,enabled,role=Role.Switch,onValueChange=change),
        verticalAlignment=Alignment.CenterVertically) {
        Text(label,Modifier.weight(1f),fontSize=15.sp,color=if (enabled) MaterialTheme.colorScheme.onSurface else muted)
        Switch(checked,null,enabled=enabled,colors=SwitchDefaults.colors(
            uncheckedTrackColor=MaterialTheme.colorScheme.surfaceVariant,
            uncheckedThumbColor=muted,uncheckedBorderColor=MaterialTheme.colorScheme.outlineVariant))
    }
}

@Composable
internal fun DAV() {
    val revision=Store.accountRevision
    val saved=remember(revision) { Store.pref("url").isNotEmpty() }
    var editing by remember(revision) { mutableStateOf(!saved) }
    var confirm by remember { mutableStateOf("") }
    val ready=saved && !editing && !Store.working
    val focus=LocalFocusManager.current
    val scroll=rememberScrollState()
    LaunchedEffect(revision) { scroll.scrollTo(0) }
    Column(Modifier.verticalScroll(scroll),verticalArrangement=gap) {
        Panel {
            if (editing) {
                var url by remember { mutableStateOf(Store.pref("url")) }
                var user by remember { mutableStateOf(Store.pref("user")) }
                var pass by remember { mutableStateOf("") }
                Section(text("连接设置","Connection"))
                Text(text("填写已有的私有 HTTPS 目录。配置含明文节点凭据。","Use a private HTTPS folder. Profiles contain plaintext proxy credentials."),
                    lineHeight=18.sp,fontSize=12.sp,color=muted)
                val shape=RoundedCornerShape(12.dp)
                OutlinedTextField(url,{ url=it },label={ Text(text("HTTPS 目录","HTTPS folder")) },singleLine=true,
                    enabled=!Store.working,modifier=Modifier.fillMaxWidth(),shape=shape,
                    keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Uri))
                OutlinedTextField(user,{ user=it },label={ Text(text("用户名","Username")) },singleLine=true,
                    enabled=!Store.working,modifier=Modifier.fillMaxWidth(),shape=shape)
                val sameAccount = saved && url.trim()==Store.pref("url") && user.trim()==Store.pref("user")
                OutlinedTextField(pass,{ pass=it },label={ Text(if (sameAccount) text("应用密码 · 留空不变","Password · blank to keep")
                    else text("应用密码","App password")) },singleLine=true,
                    enabled=!Store.working,visualTransformation=PasswordVisualTransformation(),modifier=Modifier.fillMaxWidth(),shape=shape,
                    keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Password))
                Row(verticalAlignment=Alignment.CenterVertically) {
                    Button({
                        focus.clearFocus()
                        val secret=if (sameAccount && pass.isEmpty()) Store.pref("pass") else pass
                        if (saved && !sameAccount && pass.isEmpty())
                            Store.message=text("更换目录或用户名后，请重新输入应用密码","Enter the app password again for the new folder or user.")
                        else Store.task { Store.saveDav(url.trim(),user.trim(),secret) }
                    },enabled=!Store.working) { Text(text("保存设置","Save")) }
                    if (saved) TextButton({ editing=false; Store.message="" },enabled=!Store.working) { Text(text("取消","Cancel")) }
                }
            } else {
                Row(verticalAlignment=Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Section(text("私有目录","Private folder"))
                        Text(Store.status.ifBlank { text("已保存","Saved") },fontSize=15.sp,lineHeight=22.sp,fontWeight=FontWeight.SemiBold)
                    }
                    TextButton({ editing=true; Store.message="" },enabled=ready) { Text(text("编辑","Edit")) }
                }
                Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.SpaceBetween) {
                    OutlinedButton({ Store.sync("check") },enabled=ready) { Text(text("测试连接","Test connection")) }
                    TextButton({ confirm="forget" },enabled=ready) { Text(text("清除","Forget"),color=MaterialTheme.colorScheme.error) }
                }
            }
        }
        if (!editing) {
            Panel {
                Section(text("配置同步","Profile sync"))
                Text(text("节点、代理组、规则和排序始终同步。开关即时保存，手动操作才会传输配置。","Nodes, groups, rules and order always sync. Changes are saved locally until you sync."),color=muted,fontSize=13.sp,lineHeight=19.sp)
                Toggle("selection",text("同步当前节点","Sync current node"),ready)
                Toggle("dns",text("同步源 DNS","Sync profile DNS"),ready)
                if (!Store.idle || Store.profile==null) Text(
                    if (!Store.idle) text("停止代理后可拉取或合并。","Stop before pulling or merging.")
                    else text("本机还没有配置，可先拉取。导入配置后才能上传。","Pull a profile or import one before uploading."),
                    fontSize=13.sp,lineHeight=19.sp,color=muted)
                Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(6.dp)) {
                    Button({ Store.sync("merge") },modifier=Modifier.weight(1.35f),contentPadding=PaddingValues(horizontal=4.dp),
                        enabled=ready && Store.idle) { Text(text("智能合并","Merge")) }
                    OutlinedButton({ confirm="pull" },modifier=Modifier.weight(1f),contentPadding=PaddingValues(horizontal=4.dp),
                        enabled=ready && Store.idle) { Text(text("拉取","Pull")) }
                    OutlinedButton({ confirm="push" },modifier=Modifier.weight(1f),contentPadding=PaddingValues(horizontal=4.dp),
                        enabled=ready && Store.profile!=null) { Text(text("上传","Push")) }
                }
            }
            Panel {
                Section(text("应用名单 · 仅 Android","App list · Android only"))
                Line(text("备份选中应用","Back up apps"),enabled=ready) { confirm="backup" }
                Line(text("恢复选中应用","Restore apps"),enabled=ready && Store.idle) { confirm="restore" }
            }
        } else if (!saved) {
            Text(text("保存后可测试连接、同步配置和备份应用名单。","Save to test, sync profiles or back up app selections."),
                color=muted,fontSize=13.sp,lineHeight=19.sp,modifier=Modifier.padding(horizontal=8.dp))
        }
        Spacer(Modifier.height(12.dp))
    }
    if (confirm!="") AlertDialog(containerColor=MaterialTheme.colorScheme.surface,onDismissRequest={confirm=""},title={
        Text(when (confirm) {
            "forget" -> text("清除本机 WebDAV 设置？","Forget WebDAV on this device?")
            "push" -> text("用本机配置覆盖云端？","Replace the cloud profile?")
            "pull" -> if (Store.profile==null) text("拉取云端配置？","Pull the cloud profile?") else text("用云端配置替换当前配置？","Replace the active profile?")
            "backup" -> text("覆盖云端应用名单？","Replace the saved app list?")
            else -> text("替换本机已选应用？","Replace selected apps on this device?")
        })
    },confirmButton={ TextButton({
        if (confirm=="forget") Store.forget() else Store.sync(confirm)
        confirm=""
    }) { Text(text("确认","Confirm")) } },dismissButton={ TextButton({confirm=""}) {Text(text("取消","Cancel"))} })
}

@Composable
private fun Section(title: String) {
    Text(title,color=accent,fontSize=13.sp,lineHeight=20.sp,fontWeight=FontWeight.SemiBold)
}

@Composable
private fun ScopeChoice(standalone: Boolean=false) {
    Segment(listOf(text("选中应用","Selected apps"),text("全部应用 · 全局","All apps")),
        if (Store.all) 1 else 0, Store.idle && !Store.working,
        if (standalone) MaterialTheme.colorScheme.surface else MaterialTheme.colorScheme.background) {
        Store.all=it==1
        Store.savePrefs()
        Store.message=""
    }
    if (Store.all || !Store.idle) Text(when {
        !Store.idle -> text("停止代理后可更改引擎和接管范围。","Stop the proxy to change engine or app scope.")
        else -> text("所有应用按配置规则分流，直连规则仍有效。","Profile rules apply to all apps, including direct routes.")
    },color=muted,fontSize=13.sp,lineHeight=19.sp,modifier=Modifier.padding(vertical=3.dp))
}

@Composable
private fun VpnAutoConnect() {
    val app=Store.app
    fun allow() {
        Store.message=""
        app.clearRenewal()
        changeOption(VPN_BOOT,true)
    }
    val consent=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (Store.mode==Mode.VPN) {
            if (it.resultCode==Activity.RESULT_OK && app.prepared()) allow()
            else Store.message=text("未授权 VPN，开机自动连接保持关闭","VPN access declined. Auto connect is off.")
        }
    }
    Toggle(VPN_BOOT,text("开机自动连接","Connect on startup"),!Store.starting) { enable ->
        Store.message=""
        if (!enable) changeOption(VPN_BOOT,false) else runCatching {
            val request=VpnService.prepare(app)
            if (request==null) allow() else consent.launch(request)
        }.onFailure { Store.message=text("无法请求 VPN 授权，请检查系统设置","Cannot request VPN access. Check system settings.") }
    }
    if (VPN_BOOT in Store.options) {
        val help=when {
            Store.profile==null -> text("导入配置后，重启解锁时自动连接。","Import a profile to connect after reboot and unlock.")
            !Store.all && Store.apps.isEmpty() -> text("请选择应用或切换到全部应用。","Choose apps or switch to All apps.")
            else -> text("重启解锁后在后台连接 VPN，无需打开应用。","VPN connects in the background after reboot and unlock.")
        }
        Text(help, fontSize=13.sp, lineHeight=19.sp, color=muted)
    }
}

@Composable
private fun BackgroundStatus() {
    var protection by rememberSaveable { mutableStateOf(false) }
    val restricted=Store.app.backgroundRestricted()
    Line(text("后台运行","Background operation"),when {
        Store.independent -> text("独立 Root 守护","Independent root")
        Store.lockdown -> text("始终开启 · 阻止直连","Always-on · Block")
        Store.alwaysOn -> text("始终开启 VPN","Always-on VPN")
        restricted -> text("系统已限制","Restricted")
        Store.recovering -> text("正在重连","Reconnecting")
        Store.core!=null -> text("已连接 · 自动恢复","Auto-recovery on")
        else -> text("自动恢复","Auto-recovery")
    }) { protection=true }
    if (protection) BackgroundOptions { protection=false }
}

private fun Context.backgroundRestricted()=Build.VERSION.SDK_INT>=28 &&
    getSystemService(ActivityManager::class.java).isBackgroundRestricted

private fun Context.openSettingsPage(intent: Intent) {
    runCatching { startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }.onFailure {
        Store.message=text("请在系统设置中打开对应选项","Open this option in Android settings.")
    }
}

internal fun Context.openVpnSettings() = openSettingsPage(Intent(Settings.ACTION_VPN_SETTINGS))

@Composable
private fun BackgroundOptions(dismiss: ()->Unit) {
    val app=Store.app
    val vpn=Store.mode==Mode.VPN
    val unrestricted=app.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(app.packageName)
    AlertDialog(containerColor=MaterialTheme.colorScheme.surface,onDismissRequest=dismiss,
        title={ Text(text("后台运行","Background operation"),fontSize=21.sp) },
        text={
            Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(6.dp)) {
                Text(if (Store.independent) text("独立守护由 Root 管理器启动。应用仅作控制台，离开后不再轮询。停止会暂停后续自启，重新点启动或再次开启自启可恢复。",
                    "The root manager runs the supervisor. Closing the dashboard ends polling. Stop also pauses boot until you tap Start or re-enable startup.")
                    else if (vpn) text("划掉最近任务不影响 VPN。核心异常退出会自动重连，重启后需先解锁。",
                    "Swiping away the app keeps the VPN active. It retries a failed core and reads the profile after first unlock.")
                    else text("划掉最近任务不会停止代理。核心意外退出时，先确认旧路由已清理，再用已授权的 Root 会话恢复连接。请在 Root 管理器中保留授权。",
                        "Swiping away the app keeps the proxy running. After a core failure, the service checks route cleanup before reconnecting. Keep permission in your root manager."),
                    fontSize=14.sp,lineHeight=21.sp)
                if (vpn) {
                    HorizontalDivider(Modifier.padding(top=6.dp))
                    Line(text("始终开启 VPN","Always-on VPN"),if (Store.alwaysOn) text("已开启","On") else text("系统设置","Settings")) {
                        dismiss()
                        app.openVpnSettings()
                    }
                    Text(text("点 RuleProxy 旁的齿轮开启或关闭。屏蔽无 VPN 连接时，未选中的应用可能断网。",
                        "Tap the gear beside RuleProxy to enable or disable always-on. Blocking non-VPN traffic can block unselected apps."),
                        color=muted,fontSize=13.sp,lineHeight=19.sp)
                }
                HorizontalDivider(Modifier.padding(top=6.dp))
                if (!unrestricted) Line(text("允许忽略电池优化","Allow unrestricted battery"),text("申请","Request")) {
                    dismiss()
                    val ask=Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,Uri.parse("package:"+app.packageName))
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    runCatching { app.startActivity(ask) }.onFailure {
                        app.openSettingsPage(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                    }
                }
                Line(text("电池与自启动","Battery & startup"),when {
                    app.backgroundRestricted() -> text("受限","Restricted")
                    unrestricted -> text("不受电池优化限制","Exempt")
                    else -> text("应用信息","App info")
                }) {
                    dismiss()
                    app.openSettingsPage(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.parse("package:"+app.packageName)))
                }
                Text(text("HyperOS 请允许自启动，省电策略选「无限制」。ColorOS 或 OriginOS 请允许自启动与后台运行，关闭应用省电限制。",
                    "On HyperOS allow autostart and select No restrictions. On ColorOS or OriginOS allow autostart and background use without battery restrictions."),
                    color=muted,fontSize=13.sp,lineHeight=19.sp)
                if (!Store.independent) Text(text("强行停止或撤销授权后，请手动连接。",
                    "After force stop or revoked access, start manually."),
                    color=muted,fontSize=13.sp,lineHeight=19.sp)
            }
        },
        confirmButton={ TextButton(onClick=dismiss) { Text(text("知道了","Done")) } })
}

@Composable
private fun RootStartup() {
    var consent by rememberSaveable { mutableStateOf(false) }
    val active=Store.independent
    val editable=!Store.working && !Resident.publishing && !Store.starting && !Store.stopping && !Store.attaching
    Toggle(INDEPENDENT,text("独立 Root 守护","Independent root"),editable && (Store.idle || Store.checkRoot)) { enable ->
        if (enable) consent=true else Resident.enable(false)
    }
    if (active) {
        Text(text("进程回收不影响代理。切换引擎或卸载前，请停止代理并关闭独立守护。",
            "The session runs separately. Stop it and turn this off before switching engines or uninstalling."),
            color=muted,fontSize=13.sp,lineHeight=19.sp)
        if (Resident.publishing) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (Store.checkRoot) Line(text("确认守护状态","Verify supervisor"),text("重新检查","Retry"),editable) {
            Resident.checkStatus()
        } else if (Resident.needsSync && !Resident.publishing) {
            Line(text("独立配置待同步","Root profile pending"),text("重试","Retry"),editable) { Resident.changed() }
        }
    }
    Toggle("boot",text("开机自启 · ROOT","Start on boot · ROOT"),editable && !Store.checkRoot) {
        if (active) Resident.boot(it) else changeOption("boot",it)
    }
    if ("boot" in Store.options) Text(when {
        !active -> text("解锁后按当前模式连接，需要已授予 Root 权限。",
            "Connect after unlock using an existing root grant.")
        Resident.manuallyStopped -> text("已手动停止，自启暂停。点启动或重新开启自启即可恢复。",
            "Paused after Stop. Tap Start or re-enable startup to resume.")
        Resident.needsSync -> text("请先同步当前配置，避免按旧设置启动。","Sync the latest settings before boot.")
        else -> text("由 Root 管理器在开机后启动，无需打开应用。","The root manager starts the proxy at boot.")
    },color=muted,fontSize=13.sp,lineHeight=19.sp)
    if (consent) AlertDialog(containerColor=MaterialTheme.colorScheme.surface,onDismissRequest={ consent=false },
        title={ Text(text("启用独立 Root 守护？","Enable independent root?")) },
        text={ Text(text("强行停止应用后，代理仍可运行。请用首页或快捷磁贴停止代理。\n\n配置和节点凭据会复制到 /data/adb 下仅 Root 可读的目录。开启自启后，service.d 可在首次解锁前启动代理。\n\n卸载前请关闭此选项，删除脚本和配置副本。",
            "The proxy can run even when the app is force-stopped. Stop it from Home or the tile.\n\nThe profile and credentials are copied to a root-only directory under /data/adb. With startup enabled, service.d can run before unlock.\n\nTurn this off before uninstalling to delete scripts and copies."),
            modifier=Modifier.verticalScroll(rememberScrollState())) },
        confirmButton={ TextButton({ consent=false; Resident.enable(true) }) { Text(text("授权并启用","Allow and enable")) } },
        dismissButton={ TextButton({ consent=false }) { Text(text("取消","Cancel")) } })
}

@Composable
internal fun Settings(navigate:(Int)->Unit) {
    var hotspot by remember { mutableStateOf(false) }
    val idle=Store.idle
    Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=gap) {
        Panel {
            Section(text("代理引擎","Proxy engine"))
            Segment(Mode.entries.map { it.title },Store.mode.ordinal,idle && !Store.working && !Store.independent && !Resident.publishing) {
                Store.mode=Mode.entries[it]
                Store.savePrefs()
                Store.message=""
            }
            Spacer(Modifier.height(2.dp))
            Section(text("接管范围","App scope"))
            ScopeChoice()
            if (Store.all) Line(text("应用节点","App nodes"),if (Store.appNodes.isEmpty()) text("跟随默认","Follow default")
                else assignedCount()) { navigate(4) }
            else Line(text("选择应用","Choose apps"),if(Store.apps.isEmpty()) text("尚未选择","None selected")
                else "${Store.apps.size} "+text("项","selected")) { navigate(4) }
        }
        Panel {
            if (Store.mode==Mode.VPN) VpnAutoConnect() else RootStartup()
            BackgroundStatus()
            if (Store.mode!=Mode.VPN) {
                Line(text("热点共享","Tethering"),if (hotspot) "−" else "+") { hotspot=!hotspot }
                if (hotspot) {
                    Toggle("wifi","Wi-Fi",idle)
                    Toggle("usb","USB",idle)
                    Toggle("bt",text("蓝牙","Bluetooth"),idle)
                    Toggle("ethernet",text("以太网","Ethernet"),idle)
                }
            }
            Toggle("ipv6","IPv6",idle)
            Toggle("prefer",text("IPv6 优先","Prefer IPv6"),idle && "ipv6" in Store.options)
        }
        Panel {
            Section(text("界面与体验","Display and language"))
            if (!Store.independent) Toggle("stats",text("通知栏速度与流量统计","Notification speed and traffic"))
            else Text(text("独立守护仅在打开控制台时刷新流量。","Traffic updates when the console is open."),
                color=muted,fontSize=13.sp,lineHeight=19.sp)
            Line(text("外观","Appearance"),listOf(text("跟随系统","System"),text("浅色","Light"),text("深色","Dark"))[Store.theme]) {
                Store.theme=(Store.theme+1)%3
                Store.savePrefs()
            }
            Line(text("语言","Language"),text("简体中文","English")) { Store.english=!Store.english; Store.savePrefs() }
        }
        Panel { Line(text("关于 RuleProxy","About RuleProxy")+" · v"+BuildConfig.VERSION_NAME) { navigate(6) } }
        Spacer(Modifier.height(14.dp))
    }
}

private fun assignedCount()=text("已指定 ${Store.appNodes.size} 项","${Store.appNodes.size} assigned")

private data class AppItem(val info: ApplicationInfo,val label: String,val web: WebApp?)

@Composable
private fun ScopeDetails(items: List<AppItem>, close: ()->Unit, show: (String)->Unit) {
    val selected=Store.apps
    val running=Store.core!=null
    val names=remember(items) { items.associate { it.info.packageName to it.label } }
    val pending=if (running) Store.pendingApps else selected-names.keys
    val related by produceState<Map<String,Set<String>>?>(null,items,selected) {
        value=withContext(Dispatchers.IO) {
            relatedApps(selected,items.associate { it.info.packageName to it.info.uid },
                Store.app.packageManager::networkHosts)
        }
    }
    AlertDialog(onDismissRequest=close,containerColor=MaterialTheme.colorScheme.surface,
        title={ Text(text("检查接管范围","Check app scope")) },
        text={ Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(9.dp)) {
            Text(text("已选 ${selected.size} 项 · ${pending.size} 项待就绪",
                "${selected.size} selected · ${pending.size} pending"),color=accent)
            Text(text("未选应用直连。共用同一 UID 的应用共用一条线路。",
                "Unselected apps bypass the proxy. Apps sharing one UID share a route."),color=muted)
            if (pending.isNotEmpty()) {
                Text(text("请检查应用及其宿主浏览器是否已安装，并确认读取应用列表权限。",
                    "Check that the apps and their host browsers are installed and app-list access is allowed."),color=muted)
                for (pkg in pending.sorted()) Text(names[pkg] ?: pkg,fontSize=13.sp)
            }
            HorizontalDivider()
            Text(text("可能代为联网的应用","Possible network helpers"),fontWeight=FontWeight.Medium)
            if (related==null) LinearProgressIndicator(Modifier.fillMaxWidth())
            else if (related.isNullOrEmpty()) Text(text("未发现其他已声明的关联应用。","No other declared helpers found."),color=muted)
            else {
                Text(text("依据授权和网页宿主信息推断，不代表实际流量。点按查看，需要时再手动勾选。",
                    "Based on granted permissions and web hosts. This cannot prove traffic. Tap to review before selecting."),color=muted)
                for ((host,clients) in related.orEmpty().toSortedMap()) {
                    Column(Modifier.fillMaxWidth().clickable { show(host) }.padding(vertical=6.dp)) {
                        Text(names[host] ?: host,color=accent,fontWeight=FontWeight.Medium)
                        Text(host,fontSize=12.sp,color=muted)
                        Text(clients.map { names[it] ?: it }.sorted().joinToString(" · "),
                            fontSize=12.sp,color=muted,maxLines=2,overflow=TextOverflow.Ellipsis)
                    }
                }
            }
        } },
        confirmButton={ TextButton(close) { Text(text("关闭","Close")) } })
}

@Composable
internal fun Apps() {
    ScopeChoice(standalone=true)
    val all=Store.all
    val focus=LocalFocusManager.current
    val profile=Store.profile
    val editable=Store.idle && !Store.working
    val supported=Store.mode!=Mode.VPN || Build.VERSION.SDK_INT>=29
    var link by remember(Store.active,all) { mutableStateOf<AppItem?>(null) }
    var picking by rememberSaveable(Store.active,all) { mutableStateOf<String?>(null) }
    val app=Store.app
    var search by remember { mutableStateOf("") }
    var details by remember(all) { mutableStateOf(false) }
    var items by remember { mutableStateOf(listOf<AppItem>()) }
    var loading by remember { mutableStateOf(true) }
    var reload by remember { mutableIntStateOf(0) }
    val icons = remember { mutableMapOf<String, ImageBitmap>() }
    LaunchedEffect(reload,Store.pendingApps) {
        loading=true
        items=withContext(Dispatchers.IO) {
            val pm=app.packageManager
            val merged=LinkedHashMap<String,ApplicationInfo>()
            runCatching { pm.getInstalledApplications(0) }.getOrDefault(emptyList())
                .forEach { merged[it.packageName]=it }
            val launcher=Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            runCatching { pm.queryIntentActivities(launcher,0) }.getOrDefault(emptyList())
                .mapNotNull { it.activityInfo?.applicationInfo }
                .forEach { merged.putIfAbsent(it.packageName,it) }
            merged.values.filter { it.packageName!=app.packageName && it.uid!=app.applicationInfo.uid && it.enabled }
                .map { info ->
                    val label=runCatching { info.loadLabel(pm).toString() }.getOrDefault(info.packageName)
                    AppItem(info,label.ifBlank { info.packageName },pm.webApp(info.packageName))
                }.sortedBy { it.label.lowercase() }
        }
        loading=false
    }
    Spacer(Modifier.height(10.dp))
    ScopeSearch(search) { search=it }
    Row(Modifier.fillMaxWidth().padding(horizontal=6.dp).heightIn(min=48.dp),
        horizontalArrangement=Arrangement.SpaceBetween,verticalAlignment=Alignment.CenterVertically) {
        Text(if (all) assignedCount() else text("已选 ${Store.apps.size} 项","${Store.apps.size} selected"),
            color=accent,fontWeight=FontWeight.Medium,fontSize=13.sp,lineHeight=18.sp)
        if (all) Text(text("其余跟随默认","Others follow default"),color=muted,fontSize=13.sp,lineHeight=18.sp)
        else if (!loading && Store.apps.isNotEmpty()) {
            Box(Modifier.clickable { focus.clearFocus(); details=true }.heightIn(min=48.dp),
                contentAlignment=Alignment.CenterEnd) {
                Text(text("检查接管范围  ›","Check app scope  ›"),color=accent,fontSize=13.sp,lineHeight=18.sp)
            }
        } else Text(text("未选应用直连","Other apps bypass"),color=muted,fontSize=13.sp,lineHeight=18.sp)
    }
    if (details && !all) ScopeDetails(items,{ details=false }) { pkg ->
        details=false
        search=pkg
    }
    if (loading) {
        Spacer(Modifier.height(10.dp))
        LinearProgressIndicator(Modifier.fillMaxWidth())
        Text(text("正在加载应用列表…","Loading installed apps…"),color=muted,fontSize=13.sp,modifier=Modifier.padding(top=8.dp))
    } else if (items.size<4) {
        Spacer(Modifier.height(10.dp))
        Panel {
            Text(text("应用列表可能受限，请允许系统「读取应用列表」权限。",
                "List may be restricted. Allow installed apps in system settings."),
                color=muted,fontSize=13.sp)
            Row(horizontalArrangement=Arrangement.spacedBy(8.dp)) {
                Button({
                    runCatching {
                        val intent=Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.fromParts("package",app.packageName,null))
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        app.startActivity(intent)
                    }
                }) { Text(text("打开应用权限","App settings")) }
                TextButton({ reload++ }) { Text(text("重新加载","Reload")) }
            }
        }
    }
    // All apps has no checkboxes. Do not write the installed list back
    // into the selection or its separate WebDAV backup.
    val selectedApps=if (all) remember(items) { items.mapTo(mutableSetOf()) { it.info.packageName } } else Store.apps
    val byUid=remember(items) { items.groupBy({ it.info.uid },{ it.info.packageName }) }
    val bySite=remember(items) {
        items.filter { it.web!=null }.groupBy({ it.web },{ it.info.packageName })
    }
    fun related(item: AppItem): Set<String> = buildSet {
        addAll(byUid[item.info.uid].orEmpty())
        if (item.web!=null) addAll(bySite[item.web].orEmpty())
    }
    fun activePin(item: AppItem): String? = related(item).firstNotNullOfOrNull { name ->
        if (name in selectedApps) Store.appNodes[name] else null
    }
    // Group selections on entry and on each new search. Re-sorting while
    // tapping moves the keyed row and can jump an entire screen away.
    val visible=remember(items,search,all) {
        val term=search.trim()
        items.filter { it.label.contains(term,true) || it.info.packageName.contains(term,true) || it.web?.site?.label?.contains(term,true)==true }
            .sortedByDescending { if (all) it.info.packageName in Store.appNodes else it.info.packageName in selectedApps }
    }
    val scroll=rememberLazyListState()
    LaunchedEffect(search,all) { scroll.scrollToItem(0) }
    if (visible.isEmpty() && items.isNotEmpty())
        Text(text("没有匹配的应用","No matching apps"),color=muted,fontSize=14.sp)
    if (editable && !all) link?.let { item ->
        val web=checkNotNull(item.web)
        AlertDialog(containerColor=MaterialTheme.colorScheme.surface,onDismissRequest={ link=null },
            title={ Text(text("同时选中 ${web.label}？","Also select ${web.label}?")) },
            text={ Text(text("${item.label} 通过 ${web.label} 联网。其他网站会按浏览器的设置分流。",
                "${item.label} uses ${web.label}. Other sites opened in the browser will follow its proxy settings.")) },
            confirmButton={ TextButton({
                if (Store.idle && !Store.working) {
                    Store.apps=Store.apps+item.info.packageName+web.browser
                    Store.savePrefs()
                    if (profile!=null && supported && profile.names.size>1) picking=item.info.packageName
                }
                link=null
            }) { Text(text("同时选中","Select both")) } },
            dismissButton={ TextButton({ link=null }) { Text(text("取消","Cancel")) } })
    }
    if (picking!=null && profile!=null && editable) {
        items.firstOrNull { it.info.packageName==picking && it.info.packageName in selectedApps }?.let { item ->
            val pkg=item.info.packageName
            val members=related(item)
            AppNodePicker(item.label,pkg,icons[pkg],members,profile,Store.appNodes[pkg] ?: activePin(item),
                supported && (!isWebApk(pkg) || item.web!=null),item.web) {
                picking=null
            }
        }
    }
    val width=androidx.compose.ui.platform.LocalConfiguration.current.screenWidthDp
    val compact=width<360 || androidx.compose.ui.platform.LocalDensity.current.fontScale>1.18f
    LazyColumn(state=scroll,modifier=Modifier.fillMaxWidth().clip(radius).background(MaterialTheme.colorScheme.surface),
        contentPadding=PaddingValues(vertical=4.dp)) {
        items(visible,key={it.info.packageName}) { item ->
            val pkg=item.info.packageName
            val selected=pkg in selectedApps
            val uid=item.info.uid
            val assigned=Store.appNodes[pkg] ?: activePin(item)
            val web=item.web
            val followBrowser=all && web!=null && web.browser in Store.appNodes
            val needsBrowser=!all && web!=null && web.browser !in selectedApps
            val canPin=selected && profile!=null && uid>0 && uid!=AID_DNS && uid!=AID_DNS_TETHER &&
                (assigned!=null || supported && profile.names.size>1 && (!isWebApk(pkg) || web!=null))
            val below=compact && assigned!=null && canPin
            val sub=when {
                web!=null -> "${web.label} · ${web.site.label}"
                isWebApk(pkg) -> text("未识别到宿主浏览器","Unknown browser host")
                else -> pkg
            }
            val open: ()->Unit={
                focus.clearFocus()
                if (needsBrowser) link=item else picking=pkg
            }
            val icon by produceState<ImageBitmap?>(icons[pkg],pkg) {
                if (value==null) {
                    val loaded=withContext(Dispatchers.IO) {
                        runCatching {
                            val image=Bitmap.createBitmap(72,72,Bitmap.Config.ARGB_8888)
                            item.info.loadIcon(app.packageManager).apply { setBounds(0,0,72,72); draw(BitmapCanvas(image)) }
                            image.asImageBitmap()
                        }.getOrNull()
                    }
                    if (loaded!=null) { icons[pkg]=loaded; value=loaded }
                }
            }
            val action=if (all) Modifier.clickable(enabled=editable && canPin,role=Role.Button,onClick=open)
            else Modifier.toggleable(selected,editable,role=Role.Checkbox) {
                if (it && needsBrowser) {
                    focus.clearFocus()
                    link=item
                    return@toggleable
                }
                val inherited=if (it) activePin(item) else null
                Store.apps=if (it) Store.apps+pkg else Store.apps-pkg
                if (inherited!=null && inherited in profile?.names.orEmpty()) Store.assignNode(related(item),inherited)
                else Store.savePrefs()
            }
            Row(Modifier.fillMaxWidth().then(action).padding(start=12.dp,end=if (all) 12.dp else 0.dp)
                .heightIn(min=68.dp),verticalAlignment=Alignment.CenterVertically) {
                val size=if (compact) 32.dp else 36.dp
                if (icon!=null) Image(icon!!,null,Modifier.size(size)) else Spacer(Modifier.size(size))
                Column(Modifier.weight(1f).padding(start=10.dp,end=6.dp,top=10.dp,bottom=10.dp)) {
                    Text(item.label,fontSize=15.sp,lineHeight=22.sp,fontWeight=FontWeight.Medium,maxLines=1,overflow=TextOverflow.Ellipsis)
                    if (!below || search.isNotBlank() || web!=null)
                        Text(sub,color=muted,fontSize=12.sp,lineHeight=18.sp,maxLines=1,overflow=TextOverflow.Ellipsis)
                    if (below && profile!=null && !needsBrowser)
                        NodeChip(item.label,assigned,assigned!=null && assigned !in profile.names,followBrowser,editable,open)
                }
                if (selected && needsBrowser) {
                    TextButton(open,enabled=editable) { Text(text("关联浏览器","Link browser"),fontSize=13.sp) }
                } else if (canPin && !below && profile!=null) {
                    Box(Modifier.widthIn(max=when { compact -> 84.dp; width>=420 -> 152.dp; else -> 116.dp })) {
                        NodeChip(item.label,assigned,assigned!=null && assigned !in profile.names,followBrowser,editable,open)
                    }
                }
                if (!all) Box(Modifier.size(48.dp),contentAlignment=Alignment.Center) {
                    Checkbox(selected,null,enabled=editable,
                        colors=CheckboxDefaults.colors(uncheckedColor=MaterialTheme.colorScheme.outline))
                }
            }
            if (item!=visible.last()) HorizontalDivider(Modifier.padding(start=58.dp),
                color=MaterialTheme.colorScheme.outlineVariant.copy(alpha=.7f))
        }
    }
}

@Composable
internal fun About(navigate:(Int)->Unit) {
    var details by remember { mutableStateOf("") }
    Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=gap) {
        Panel {
            Text("RuleProxy · "+BuildConfig.VERSION_NAME,style=MaterialTheme.typography.titleLarge)
            Text("Mihomo 1.19.35  ·  AsteriskMETA 1.3.5",color=muted)
            Line(text("更新 GEO 规则数据","Update GEO data"),enabled=Store.idle) { Store.geo() }
            Line(text("核心诊断日志","Core diagnostics")) { navigate(7) }
            Line(text("GPL-3.0 开源许可与上游致谢","GPL-3.0 and credits")) {
                details=if (details.isNotEmpty()) "" else listOf("NOTICE.md","LICENSE","LICENSE-APACHE-2.0").joinToString("\n") {
                    Store.app.assets.open(it).bufferedReader().use { reader -> reader.readText() }
                }
            }
        }
        if (details.isNotEmpty()) Text(details,fontSize=12.sp)
    }
}

@Composable
internal fun Diagnostics() {
    val log=remember { runCatching { Store.log.bufferedReader().use { it.readText().takeLast(18000) } }.getOrDefault("") }
    Text(log.ifBlank { text("暂无错误记录","No errors") },modifier=Modifier.verticalScroll(rememberScrollState()),fontSize=12.sp)
}
