// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.Bitmap
import android.graphics.Canvas
import android.net.Uri
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.input.PasswordVisualTransformation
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
                require(n<buffer.size)
                buffer.decodeToString(endIndex=n,throwOnInvalidSequence=true)
            }
            Store.add(name,raw)
        }
    }
    var url by remember { mutableStateOf("") }
    Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=gap) {
        if (Store.files.isNotEmpty()) Panel {
            Store.files.forEach { id ->
                Line(Store.title(id),if (id==Store.active) "✓" else "",Store.idle) { Store.task { Store.activate(id) } }
            }
        }
        Panel {
            Line(text("导入本地 YAML","Open local YAML"),enabled=Store.idle) { picker.launch(arrayOf("*/*")) }
            OutlinedTextField(url,{ url=it },label={ Text(text("订阅链接","Subscription URL")) },
                modifier=Modifier.fillMaxWidth(),singleLine=true,visualTransformation=PasswordVisualTransformation())
            Button({ Store.fetch(url.trim()); url="" },enabled=Store.idle && url.isNotBlank()) {
                Text(text("导入订阅","Import subscription"))
            }
        }
        Panel { Line("WebDAV",Store.status.ifBlank { text("同步与备份","Sync and backup") }) { navigate(5) } }
        if (!Store.idle) Text(text("停用代理后可切换配置","Stop before switching profiles"),color=muted)
    }
}

@Composable
private fun Toggle(key: String, label: String, enabled: Boolean=true) {
    val checked=key in Store.options
    Row(Modifier.fillMaxWidth().heightIn(min=44.dp),verticalAlignment=Alignment.CenterVertically) {
        Text(label,Modifier.weight(1f),fontSize=15.sp)
        Switch(checked,{ Store.options=if (it) Store.options+key else Store.options-key; Store.savePrefs() },enabled=enabled)
    }
}

@Composable
internal fun DAV() {
    var url by remember { mutableStateOf(Store.pref("url")) }
    var user by remember { mutableStateOf(Store.pref("user")) }
    var pass by remember { mutableStateOf(Store.pref("pass")) }
    var confirm by remember { mutableStateOf("") }
    val saved=remember(url,user,pass,Store.accountRevision) {
        url.isNotEmpty() && url.trim()==Store.pref("url") && user==Store.pref("user") && pass==Store.pref("pass")
    }
    Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=gap) {
        Panel {
            Text(text("私有 HTTPS 目录 · 配置含明文节点凭据","Private HTTPS folder · includes plaintext proxy secrets"),
                fontSize=12.sp,color=muted)
            OutlinedTextField(url,{ url=it },label={ Text("HTTPS") },singleLine=true,modifier=Modifier.fillMaxWidth())
            OutlinedTextField(user,{ user=it },label={ Text(text("用户名","Username")) },singleLine=true,modifier=Modifier.fillMaxWidth())
            OutlinedTextField(pass,{ pass=it },label={ Text(text("应用密码","Password")) },singleLine=true,
                visualTransformation=PasswordVisualTransformation(),modifier=Modifier.fillMaxWidth())
            Row(verticalAlignment=Alignment.CenterVertically) {
                Button({ Store.task { Store.saveDav(url.trim(),user,pass) } },enabled=!Store.working) { Text(text("保存设置","Save")) }
                if (saved) TextButton({ Store.forget(); url=""; user=""; pass="" },enabled=!Store.working) { Text(text("清除","Forget")) }
            }
        }
        Panel {
            Text(Store.status.ifBlank { text("同步范围","Sync options") },color=accent,fontSize=13.sp)
            Toggle("selection",text("同步当前节点","Sync current node"),!Store.working)
            Toggle("dns",text("同步 DNS","Sync DNS"),!Store.working)
            Row(horizontalArrangement=Arrangement.spacedBy(4.dp)) {
                Button({ Store.sync("merge") },enabled=saved && Store.idle && !Store.working) { Text(text("智能合并","Merge")) }
                TextButton({ confirm="pull" },enabled=saved && Store.idle && !Store.working) { Text(text("拉取","Pull")) }
                TextButton({ confirm="push" },enabled=saved && Store.profile!=null && !Store.working) { Text(text("上传","Push")) }
            }
            HorizontalDivider()
            Line(text("备份选中应用","Back up apps"),enabled=saved && !Store.working) { confirm="backup" }
            Line(text("恢复选中应用","Restore apps"),enabled=saved && Store.idle && !Store.working) { confirm="restore" }
        }
        Spacer(Modifier.height(12.dp))
    }
    if (confirm!="") AlertDialog(onDismissRequest={confirm=""},title={
        val cloud=confirm=="push" || confirm=="backup"
        Text(if (cloud) text("覆盖云端数据？","Replace remote data?") else text("替换本机数据？","Replace local data?"))
    },confirmButton={ TextButton({ Store.sync(confirm); confirm="" }) { Text(text("确认","Confirm")) } },
        dismissButton={ TextButton({confirm=""}) {Text(text("取消","Cancel"))} })
}

@Composable
internal fun Settings(navigate:(Int)->Unit) {
    var hotspot by remember { mutableStateOf(false) }
    val idle=Store.idle
    Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=gap) {
        Panel {
            Text(text("代理引擎","Proxy engine"),color=accent,fontSize=13.sp)
            Segment(Mode.entries.map { it.title },Store.mode.ordinal,idle) { Store.mode=Mode.entries[it]; Store.savePrefs() }
            Line(text("分应用代理","Apps"),if (Store.all) text("全部应用","All apps") else "${Store.apps.size} "+text("项","selected")) { navigate(4) }
            if (Store.mode!=Mode.VPN) {
                Toggle("boot",text("开机自启 · ROOT","Start on boot · ROOT"),idle)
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
            Text(text("同步与体验","Sync and appearance"),color=accent,fontSize=13.sp)
            Line("WebDAV",Store.status) { navigate(5) }
            Toggle("stats",text("通知栏速度与流量统计","Notification speed and traffic"))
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

private data class AppItem(val info: ApplicationInfo,val label: String)

@Composable
internal fun Apps() {
    val app=Store.app
    var search by remember { mutableStateOf("") }
    var items by remember { mutableStateOf(listOf<AppItem>()) }
    var loading by remember { mutableStateOf(true) }
    var reload by remember { mutableIntStateOf(0) }
    val icons = remember { mutableMapOf<String, ImageBitmap>() }
    LaunchedEffect(reload) {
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
            merged.values.filter { it.packageName!=app.packageName && it.enabled }
                .map { info ->
                    val label=runCatching { info.loadLabel(pm).toString() }.getOrDefault(info.packageName)
                    AppItem(info,label.ifBlank { info.packageName })
                }.sortedBy { it.label.lowercase() }
        }
        loading=false
    }
    Panel {
        Segment(listOf(text("选中应用","Selected apps"),text("全部应用","All apps")),if (Store.all) 1 else 0,Store.idle) {
            Store.all=it==1
            Store.savePrefs()
        }
        OutlinedTextField(search,{ search=it },singleLine=true,modifier=Modifier.fillMaxWidth(),
            label={ Text(text("搜索名称或包名","Filter by app or package")) })
    }
    if (loading) {
        Spacer(Modifier.height(10.dp))
        LinearProgressIndicator(Modifier.fillMaxWidth())
        Text(text("正在加载应用列表…","Loading installed apps…"),color=muted,fontSize=13.sp,modifier=Modifier.padding(top=8.dp))
    } else if (items.isEmpty()) {
        Spacer(Modifier.height(10.dp))
        Panel {
            Text(text("未获取到已安装应用，请在系统应用权限中开启「读取应用列表」后重试。",
                "No installed apps returned. Enable Get installed apps permission in system settings and reload."),
                color=muted,fontSize=13.sp)
            Row(horizontalArrangement=Arrangement.spacedBy(8.dp)) {
                Button({
                    runCatching {
                        val intent=Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.fromParts("package",app.packageName,null))
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        app.startActivity(intent)
                    }
                }) { Text(text("打开系统设置","App settings")) }
                TextButton({ reload++ }) { Text(text("重新加载","Reload")) }
            }
        }
    }
    val visible=items.filter { it.label.contains(search,true) || it.info.packageName.contains(search,true) }
        .sortedByDescending { it.info.packageName in Store.apps }
    LazyColumn(contentPadding=PaddingValues(vertical=10.dp)) {
        items(visible,key={it.info.packageName}) { item ->
            val pkg=item.info.packageName
            val selected=pkg in Store.apps
            val enabled=Store.idle && !Store.all && !Store.working
            val icon by produceState<ImageBitmap?>(icons[pkg],pkg) {
                if (value==null) {
                    val loaded=withContext(Dispatchers.IO) {
                        runCatching {
                            val image=Bitmap.createBitmap(72,72,Bitmap.Config.ARGB_8888)
                            item.info.loadIcon(app.packageManager).apply { setBounds(0,0,72,72); draw(Canvas(image)) }
                            image.asImageBitmap()
                        }.getOrNull()
                    }
                    if (loaded!=null) { icons[pkg]=loaded; value=loaded }
                }
            }
            Row(Modifier.fillMaxWidth().clickable(enabled) {
                Store.apps=if (selected) Store.apps-pkg else Store.apps+pkg
                Store.savePrefs()
            }.padding(10.dp),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=gap) {
                if (icon!=null) Image(icon!!,null,Modifier.size(38.dp))
                else Spacer(Modifier.size(38.dp))
                Column(Modifier.weight(1f)) {
                    Text(item.label,fontSize=15.sp)
                    Text(pkg,color=muted,fontSize=12.sp)
                }
                Checkbox(selected || Store.all,null,enabled=enabled)
            }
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
