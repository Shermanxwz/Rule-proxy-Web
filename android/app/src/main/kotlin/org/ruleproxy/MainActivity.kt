// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.app.Activity
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.draw.clip
import androidx.core.view.WindowCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale
import org.ruleproxy.Store.text

internal val Jade=Color(0xFF167D61)
internal val radius=RoundedCornerShape(18.dp)
internal val gap=Arrangement.spacedBy(10.dp)
internal val muted @Composable get()=MaterialTheme.colorScheme.onSurfaceVariant
internal val accent @Composable get()=MaterialTheme.colorScheme.primary

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Store.init(this)
        enableEdgeToEdge()
        setContent {
            DisposableEffect(Store.mode==Mode.VPN,Store.independent) {
                var detach: (() -> Unit)?=null
                val observer=LifecycleEventObserver { _,event ->
                    if (event==Lifecycle.Event.ON_START) detach=EngineLink.attach()
                    if (event==Lifecycle.Event.ON_STOP) { detach?.invoke(); detach=null }
                }
                lifecycle.addObserver(observer)
                onDispose { lifecycle.removeObserver(observer); detach?.invoke() }
            }
            Dashboard()
        }
    }
}

@Composable
internal fun Panel(modifier: Modifier=Modifier, content: @Composable ColumnScope.()->Unit) {
    Surface(modifier.fillMaxWidth(),shape=radius,color=MaterialTheme.colorScheme.surface) {
        Column(Modifier.padding(horizontal=16.dp,vertical=12.dp),verticalArrangement=Arrangement.spacedBy(6.dp),content=content)
    }
}

@Composable
internal fun Line(label: String, value: String="", enabled: Boolean=true, click: (() -> Unit)?=null) {
    val action=if (click==null) Modifier else Modifier.clickable(enabled=enabled,onClick=click)
    Row(Modifier.fillMaxWidth().then(action).heightIn(min=48.dp),verticalAlignment=Alignment.CenterVertically) {
        Text(label,Modifier.weight(1f),fontSize=15.sp,color=if (enabled) MaterialTheme.colorScheme.onSurface else muted)
        if (value.isNotEmpty()) Text(value,Modifier.widthIn(max=156.dp),fontSize=13.sp,lineHeight=17.sp,color=if(enabled) accent else muted,maxLines=2,overflow=TextOverflow.Ellipsis,textAlign=TextAlign.End)
        if (click!=null) Text("  ›",color=muted,fontSize=18.sp)
    }
}

@Composable
internal fun Segment(names: List<String>, selected: Int, enabled: Boolean=true, onChange: (Int)->Unit) {
    Row(Modifier.fillMaxWidth().selectableGroup().background(MaterialTheme.colorScheme.background,RoundedCornerShape(14.dp)).padding(3.dp)) {
        names.forEachIndexed { i,label ->
            Surface(modifier=Modifier.weight(1f).clip(RoundedCornerShape(11.dp)).selectable(i==selected,enabled,role=Role.RadioButton) { onChange(i) },
                color=if (i==selected) Jade else Color.Transparent,shape=RoundedCornerShape(11.dp)) {
                Box(Modifier.heightIn(min=44.dp).padding(horizontal=3.dp,vertical=4.dp),contentAlignment=Alignment.Center) {
                    Text(label,fontSize=if(names.size==2) 14.sp else 12.sp,lineHeight=16.sp,textAlign=TextAlign.Center,color=if(i==selected) Color.White else muted,fontWeight=FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
private fun ComponentActivity.Dashboard() {
    val dark=Store.theme==2 || (Store.theme==0 && isSystemInDarkTheme())
    SideEffect {
        WindowCompat.getInsetsController(window,window.decorView).apply {
            isAppearanceLightStatusBars=!dark
            isAppearanceLightNavigationBars=!dark
        }
    }
    val colors=if (dark) darkColorScheme(primary=Color(0xFF75D9B7),background=Color(0xFF101815),
        surface=Color(0xFF1B2622),onSurfaceVariant=Color(0xFFB1C5BD),surfaceVariant=Color(0xFF33473F),outline=Color(0xFF839C92),outlineVariant=Color(0xFF344D42),primaryContainer=Color(0xFF204D40),onPrimaryContainer=Color(0xFFA5F0D8))
        else lightColorScheme(primary=Jade,background=Color(0xFFF2F6F4),surface=Color.White,
            onSurface=Color(0xFF122D24),onSurfaceVariant=Color(0xFF53695F),surfaceVariant=Color(0xFFE5EEE9),outline=Color(0xFF7A9188),outlineVariant=Color(0xFFDCE8E2),primaryContainer=Color(0xFFE1F4EB),onPrimaryContainer=Color(0xFF10563F))
    MaterialTheme(colorScheme=colors) {
        var page by rememberSaveable { mutableIntStateOf(0) }
        val tabs=listOf(text("首页","Home"),text("代理","Proxies"),text("配置","Profiles"),text("设置","Settings"))
        val pages=tabs+listOf(text("接管范围","App scope"),"WebDAV",text("关于 RuleProxy","About RuleProxy"),text("核心诊断日志","Core diagnostics"))
        val consent=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode==Activity.RESULT_OK && Store.mode==Mode.VPN) command()
            else Store.message=text("未允许 VPN 连接，可重新点击启动授权","VPN access declined. Tap Start to try again.")
        }
        fun requestStart() {
            if (!Store.idle) return
            val request=if (Store.mode==Mode.VPN) VpnService.prepare(this@Dashboard) else null
            if (request!=null) consent.launch(request) else command()
        }
        val notify=rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { requestStart() }
        var parent by rememberSaveable { mutableIntStateOf(3) }
        fun open(next: Int) {
            Store.message=""
            if (next in 4..6) parent=page
            page=next
        }
        fun goBack() { Store.message=""; page=if (page==7) 6 else if (page>=4) parent else 0 }
        BackHandler(page!=0) { goBack() }
        Scaffold(containerColor=colors.background,bottomBar={
            if (page<4) Surface(color=colors.surface) {
                Row(Modifier.fillMaxWidth().navigationBarsPadding().padding(horizontal=10.dp,vertical=4.dp)) {
                    tabs.forEachIndexed { i,label ->
                        Column(Modifier.weight(1f).selectable(page==i,role=Role.Tab) { Store.message=""; page=i }.padding(vertical=3.dp),
                            horizontalAlignment=Alignment.CenterHorizontally) {
                            val tint=if (page==i) accent else muted
                            Box(Modifier.size(54.dp,30.dp).background(if(page==i) colors.primaryContainer else Color.Transparent,
                                RoundedCornerShape(18.dp)),contentAlignment=Alignment.Center) { NavIcon(i,tint) }
                            Spacer(Modifier.height(2.dp))
                            Text(label,fontSize=12.sp,lineHeight=16.sp,color=tint,fontWeight=if(page==i) FontWeight.Bold else FontWeight.Normal)
                        }
                    }
                }
            }
        }) { insets ->
            Box(Modifier.padding(insets).fillMaxSize().imePadding(),contentAlignment=Alignment.TopCenter) {
                Column(Modifier.widthIn(max=720.dp).fillMaxSize().padding(horizontal=16.dp)) {
                    Row(Modifier.fillMaxWidth().heightIn(min=56.dp),verticalAlignment=Alignment.CenterVertically) {
                        if (page>=4) TextButton(onClick=::goBack) { Text("‹  "+text("返回","Back")) }
                        Text(if(page==0) "RuleProxy" else pages[page],fontSize=23.sp,fontWeight=FontWeight.Bold,
                            letterSpacing=(-0.8).sp,modifier=Modifier.weight(1f))
                        if (page==0) Text("v"+BuildConfig.VERSION_NAME,color=muted,fontSize=12.sp)
                    }
                    if (Store.message.isNotBlank()) {
                        val success=Store.message==text("GEO 已更新","GEO updated")
                        Surface(color=if(success) colors.primaryContainer else colors.errorContainer,
                            contentColor=if(success) colors.onPrimaryContainer else colors.onErrorContainer,
                            shape=RoundedCornerShape(14.dp),modifier=Modifier.padding(bottom=8.dp)) {
                            Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically) {
                                Text(Store.message,Modifier.weight(1f).padding(start=14.dp,top=10.dp,bottom=10.dp),
                                    fontSize=13.sp,lineHeight=19.sp,maxLines=4,overflow=TextOverflow.Ellipsis)
                                TextButton({ Store.message="" },contentPadding=PaddingValues(0.dp),modifier=Modifier.size(48.dp)) {
                                    Text("×",color=if(success) accent else colors.onErrorContainer,fontSize=22.sp)
                                }
                            }
                        }
                    }
                    if (Store.working) LinearProgressIndicator(Modifier.fillMaxWidth())
                    when (page) {
                        0 -> Home(::open) {
                            when {
                                Store.checkRoot -> Resident.checkStatus()
                                Store.mode==Mode.VPN && Store.alwaysOn && Store.canStop -> openVpnSettings()
                                Store.canStop -> command(true)
                                Store.profile==null -> open(2)
                                !Store.all && Store.apps.isEmpty() -> open(4)
                                else -> {
                                    if (!Store.independent && Build.VERSION.SDK_INT>=33 && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=0)
                                        notify.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                                    else requestStart()
                                }
                            }
                        }
                        1 -> Proxies(::open)
                        2 -> Profiles(::open)
                        3 -> Settings(::open)
                        4 -> Apps()
                        5 -> DAV()
                        6 -> About { page=it }
                        7 -> Diagnostics()
                    }
                }
            }
        }
    }
}

@Composable
private fun NavIcon(i: Int,tint: Color) {
    Canvas(Modifier.size(22.dp)) {
        val w=size.width/22
        fun line(x:Int,y:Int,a:Int,b:Int)=drawLine(tint,Offset(w*x,w*y),Offset(w*a,w*b),1.8f*w)
        when(i) {
            0 -> { line(1,11,11,2); line(11,2,21,11); line(4,9,4,20); line(18,9,18,20); line(4,20,18,20) }
            1 -> { line(5,15,11,6); line(11,6,17,15)
                for ((x,y) in listOf(4 to 17,11 to 5,18 to 17)) drawCircle(tint,2.7f*w,Offset(x*w,y*w),style=Stroke(1.7f*w)) }
            2 -> { for(y in listOf(4,11,18)) { line(3,y,19,y); line(3,y+1,10,y+1) } }
            else -> { for(y in listOf(6,16)) {
                val x=if(y==6) 8 else 14
                line(2,y,x-3,y); line(x+3,y,20,y); drawCircle(tint,3*w,Offset(x*w,y*w),style=Stroke(1.7f*w))
            } }
        }
    }
}

@Composable
private fun Home(navigate: (Int)->Unit, toggle: ()->Unit) {
    val running=Store.core!=null
    val s=Store.stats
    val profile=Store.profile
    val pick=profile!=null && !Store.all && Store.apps.isEmpty()
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val compact=maxHeight<520.dp
        val tall=maxHeight>=640.dp
        val spacing=Arrangement.spacedBy(when { compact -> 8.dp; tall -> 14.dp; else -> 12.dp })
        val tileHeight=if(compact) 72.dp else (maxHeight*.145f).coerceIn(86.dp,116.dp)
        val chartHeight=if(compact) 42.dp else (maxHeight*.176f).coerceIn(64.dp,144.dp)
        Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=spacing) {
            val backdrop=if (running) listOf(Color(0xFF0B513E),Jade) else listOf(Color(0xFF102F29),Color(0xFF1B5949))
            Box(Modifier.fillMaxWidth().clip(radius).background(Brush.linearGradient(backdrop))) {
                Canvas(Modifier.matchParentSize()) {
                    val center=Offset(size.width*.94f,-size.height*.08f)
                    for(i in 1..3) drawCircle(Color.White.copy(alpha=.06f),size.width*(.18f+.09f*i),
                        center,style=Stroke(1.dp.toPx()))
                }
                Column(Modifier.fillMaxWidth().padding(horizontal=18.dp,vertical=if(compact) 12.dp else 18.dp),
                    verticalArrangement=Arrangement.spacedBy(if(compact) 5.dp else 10.dp)) {
                    Row(verticalAlignment=Alignment.CenterVertically) {
                        Canvas(Modifier.size(9.dp)) {
                            if (running) drawCircle(Color(0xFF8FF6C1))
                            else drawCircle(Color(0xFFB9DFD1),radius=size.width*.4f,style=Stroke(1.5.dp.toPx()))
                        }
                        Text(when {
                            Store.stopping -> text("正在停止","Stopping")
                            Store.waiting -> text("等待网络","Waiting for network")
                            Store.recovering -> text("正在重连","Reconnecting")
                            Store.attaching -> text("读取状态","Checking")
                            Store.checkRoot -> text("状态待确认","Unknown")
                            Store.starting -> text("切换中","Working")
                            Store.independent && running -> text("独立守护中","Independent")
                            running && Store.mode==Mode.VPN && Store.alwaysOn -> text("始终开启","Always-on")
                            running -> text("运行中","Connected")
                            else -> text("已停止","Stopped")
                        },color=Color(0xFFD0EFE3),fontSize=13.sp,lineHeight=18.sp,
                            modifier=Modifier.weight(1f).padding(start=8.dp))
                        Text(Store.mode.title,Modifier.clip(RoundedCornerShape(22.dp)).background(Color.White.copy(alpha=.13f))
                            .clickable { navigate(3) }.padding(horizontal=11.dp,vertical=6.dp),
                            color=Color.White,fontSize=12.sp,lineHeight=17.sp)
                    }
                    Text(profile?.active ?: text("未导入配置","No profile"),maxLines=2,overflow=TextOverflow.Ellipsis,
                        fontSize=if(compact) 22.sp else 25.sp,lineHeight=30.sp,fontWeight=FontWeight.SemiBold,color=Color.White,
                        modifier=if (profile!=null) Modifier.clickable { navigate(1) } else Modifier)
                    val scopeInfo: @Composable (Modifier) -> Unit = { modifier ->
                        Column(modifier.clickable { navigate(4) }.heightIn(min=48.dp),verticalArrangement=Arrangement.Center) {
                            Text(if(Store.all) text("全局 · 全部应用","All apps") else
                                text("选中应用 · ${Store.apps.size}","Selected apps · ${Store.apps.size}"),
                                color=Color.White,fontWeight=FontWeight.Medium,fontSize=14.sp,lineHeight=21.sp)
                            Text(when {
                                pick -> text("请选择接管范围  ›","Choose app scope  ›")
                                profile==null -> text("接管范围  ›","App scope  ›")
                                else -> text("按配置规则分流  ›","Profile rules  ›")
                            },color=Color(0xFFBBDFD0),fontSize=12.sp,lineHeight=18.sp)
                        }
                    }
                    val action: @Composable () -> Unit = {
                        Button(onClick=toggle,enabled=(Store.idle && !Resident.publishing) || Store.canStop ||
                            (Store.checkRoot && !Store.attaching && !Store.stopping && !Resident.publishing),
                            modifier=(if (tall) Modifier.fillMaxWidth() else Modifier.widthIn(min=102.dp))
                                .heightIn(min=if(tall) 52.dp else 48.dp),shape=RoundedCornerShape(16.dp),
                            contentPadding=PaddingValues(horizontal=16.dp,vertical=9.dp),
                            colors=ButtonDefaults.buttonColors(containerColor=Color.White,contentColor=Color(0xFF0A6149),
                                disabledContainerColor=Color.White.copy(alpha=.18f),disabledContentColor=Color.White)) {
                            Text(when {
                                Store.checkRoot -> text("检查状态","Check status")
                                Store.independent && Resident.publishing && !Store.canStop -> text("正在同步","Syncing")
                                Store.mode==Mode.VPN && Store.alwaysOn && Store.canStop -> text("管理 VPN","Manage VPN")
                                Store.canStop && Store.starting && !Store.recovering && !Store.waiting -> text("取消连接","Cancel")
                                Store.canStop -> text("停止","Stop")
                                !Store.idle -> text("处理中…","Working…")
                                profile==null -> text("导入配置","Import profile"); pick -> text("选择应用","Select apps")
                                else -> text("启动","Start") },fontSize=15.sp,fontWeight=FontWeight.SemiBold)
                        }
                    }
                    if (tall) {
                        scopeInfo(Modifier.fillMaxWidth())
                        action()
                    } else Row(verticalAlignment=Alignment.CenterVertically,horizontalArrangement=gap) {
                        scopeInfo(Modifier.weight(1f))
                        action()
                    }
                }
            }
            if (Store.checkRoot) Panel {
                if (Resident.stopSent) Text(text(
                    "已请求停止，自启已暂停。恢复 Root 授权后点「检查状态」。如需删除配置副本，请关闭独立守护。",
                    "Stop requested and startup paused. Restore root access and tap Check status. Turn off independent mode to remove the files."),
                    color=muted,fontSize=14.sp)
                else {
                    Text(text("独立代理可能仍在运行。即使 Root 授权失效，也能请求停止并暂停自启。",
                        "The proxy may still be running. You can request a stop and pause startup without root access."),
                        color=muted,fontSize=14.sp)
                    Line(text("停止独立代理","Stop independent proxy"),text("请求停止","Request stop"),
                        !Store.stopping && !Store.attaching) { Store.app.command(true) }
                }
            }
            Traffic(s,chartHeight,tall)
            Row(horizontalArrangement=spacing) {
                Tile(text("核心内存","Core memory"),if (running && s.memory>0) size(s.memory) else "—",Modifier.weight(1f),tileHeight)
                Tile(text("活动连接","Connections"),if (running) s.connections.toString() else "—",Modifier.weight(1f),tileHeight)
            }
            Row(horizontalArrangement=spacing) {
                Tile(text("今日流量","Today"),size(s.today),Modifier.weight(1f),tileHeight)
                Tile("IPv4  /  IPv6",if (s.v4=="—" && s.v6=="—") "—" else "${s.v4}\n${s.v6}",Modifier.weight(1f),tileHeight,true)
            }
            Store.pref("usage.${Store.active}").takeIf { it.isNotBlank() }?.let {
                Panel { Text(text("订阅用量","Subscription usage"),color=accent); Text(it,fontSize=12.sp) }
            }
            Spacer(Modifier.height(2.dp))
        }
    }
}

@Composable
private fun Traffic(stats: Stats,chartHeight: Dp,showTime: Boolean) {
    val downColor=accent
    val upColor=amber
    val samples=Store.trend
    Panel {
        Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.SpaceBetween) {
            Text("↓  ${size(stats.down)}/s",color=downColor,fontSize=14.sp,lineHeight=20.sp,fontWeight=FontWeight.Medium)
            Text("↑  ${size(stats.up)}/s",color=upColor,fontSize=14.sp,lineHeight=20.sp,fontWeight=FontWeight.Medium)
        }
        Canvas(Modifier.fillMaxWidth().height(chartHeight)) {
            val base=size.height-1.dp.toPx()
            for(i in 1..3) drawLine(downColor.copy(alpha=.11f),Offset(0f,base*i/3),Offset(size.width,base*i/3))
            val peak=samples.maxOfOrNull { maxOf(it.first,it.second) }?.coerceAtLeast(1024) ?: 1024
            for (down in listOf(true,false)) {
                val color=if(down) downColor else upColor
                val path=Path()
                val start=size.width*(60-samples.size)/59f
                samples.forEachIndexed { i,pair ->
                    val rate=if (down) pair.first else pair.second
                    val x=start+size.width*i/59f
                    val y=base*(1f-.93f*rate/peak)
                    if(i==0) path.moveTo(x,y) else path.lineTo(x,y)
                    if(i==samples.lastIndex) drawCircle(color,2.dp.toPx(),Offset(x,y))
                }
                drawPath(path,color,style=Stroke(1.7.dp.toPx()))
                if (samples.size>=2) {
                    path.lineTo(size.width,base)
                    path.lineTo(start,base)
                    path.close()
                    drawPath(path,Brush.verticalGradient(listOf(color.copy(alpha=.16f),Color.Transparent)))
                }
            }
        }
        if (showTime) Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.SpaceBetween) {
            Text(text("60 秒前","60s ago"),fontSize=11.sp,lineHeight=16.sp,color=muted)
            Text(text("现在","Now"),fontSize=11.sp,lineHeight=16.sp,color=muted)
        }
    }
}

@Composable
private fun Tile(label: String,value: String,modifier: Modifier,minHeight: Dp,address: Boolean=false) {
    var expanded by remember { mutableStateOf(false) }
    val clickable=if (address && value!="—") Modifier.clickable { expanded=true } else Modifier
    Surface(modifier.then(clickable).heightIn(min=minHeight),shape=radius,color=MaterialTheme.colorScheme.surface) {
        Column(Modifier.padding(horizontal=14.dp,vertical=if(minHeight<80.dp) 9.dp else 14.dp),verticalArrangement=Arrangement.Center) {
            val small=address && value!="—"
            Row(verticalAlignment=Alignment.CenterVertically) {
                Text(label,color=muted,fontSize=12.sp,lineHeight=17.sp,modifier=Modifier.weight(1f))
                if (small) Text("›",color=accent,fontSize=15.sp,lineHeight=17.sp)
            }
            Spacer(Modifier.height(if(minHeight>=100.dp) 7.dp else 3.dp))
            Text(value,fontWeight=if(small) FontWeight.Normal else FontWeight.SemiBold,fontSize=if(small) 11.sp else 20.sp,
                fontFamily=if(small) FontFamily.Monospace else FontFamily.Default,
                maxLines=2,overflow=TextOverflow.Ellipsis,lineHeight=if(small) 15.sp else 26.sp)
        }
    }
    if(expanded) AlertDialog(onDismissRequest={ expanded=false },title={ Text(label) },text={ Text(value) },
        confirmButton={ TextButton({ expanded=false }) { Text(text("关闭","Close")) } })
}

private val amber @Composable get()=if (accent==Jade) Color(0xFF935D10) else Color(0xFFFFCA7C)

private fun rate(v: Double?) = v?.let { String.format(Locale.ROOT,"%.1f",it) } ?: "—"

@Composable
private fun Proxies(navigate:(Int)->Unit) {
    val profile=Store.profile
    if (profile==null) {
        Panel {
            Text(text("还没有节点","No nodes yet"),fontWeight=FontWeight.SemiBold)
            Text(text("导入本地 YAML、订阅或从 WebDAV 拉取配置。","Open a YAML file, import a subscription or pull from WebDAV."),color=muted,fontSize=14.sp)
            Button({ navigate(2) }) { Text(text("导入配置","Import profile")) }
        }
        return
    }
    var sort by rememberSaveable { mutableIntStateOf(0) }
    var sorting by remember { mutableStateOf(false) }
    val map=Store.results
    val names=profile.sorted.sortedBy {
        val m=map[it]
        when(sort) {
            1 -> m?.delay?.toDouble() ?: Double.MAX_VALUE
            2 -> -(m?.down ?: -1.0)
            3 -> -(m?.up ?: -1.0)
            else -> 0.0
        }
    }
    val running=Store.core!=null
    val busy=Store.progress.isNotEmpty()
    Row(horizontalArrangement=gap) {
        OutlinedButton({ Store.test(false,names) },Modifier.weight(1f),enabled=running&&!busy) {
            Text(text("测试全部延迟","Test latency"))
        }
        Button({ if (busy) Store.cancel() else Store.test(true,names) },Modifier.weight(1f),enabled=running) {
            Text(if (busy) text("取消 ","Cancel ")+Store.progress else text("一键测速","Speed test"))
        }
    }
    Row(verticalAlignment=Alignment.CenterVertically) {
        val sorts=listOf(text("自定义","Custom"),text("延迟","Latency"),text("下载","Download"),text("上传","Upload"))
        Box {
            TextButton({ sorting=true },contentPadding=PaddingValues(horizontal=8.dp)) { Text(sorts[sort]+"  ▾") }
            DropdownMenu(sorting,{ sorting=false }) {
                sorts.forEachIndexed { i,label ->
                    DropdownMenuItem(text={ Text(label+if (sort==i) "  ✓" else "") },onClick={ sort=i; sorting=false })
                }
            }
        }
        Spacer(Modifier.weight(1f))
        if (sort!=0) TextButton(enabled=!busy&&!Store.working,onClick={ Store.order(names); sort=0 }) { Text(text("保存顺序","Save order")) }
        Text(if (running) "${names.size}  ·  Mbps" else text("启动后可测试","Start to measure"),color=muted,fontSize=12.sp)
    }
    LazyColumn(verticalArrangement=gap,contentPadding=PaddingValues(bottom=18.dp)) {
        items(names,key={it}) { name ->
            val m=map[name]
            val active=name==profile.active
            val ms=m?.delay
            val kind=profile.nodes.first { it.name==name }["type"].toString().uppercase()
            Surface(shape=radius,color=MaterialTheme.colorScheme.surface,border=if(active) BorderStroke(1.4.dp,accent) else null) {
                Column(Modifier.fillMaxWidth().padding(horizontal=14.dp,vertical=5.dp)) {
                    Row(Modifier.heightIn(min=44.dp).clickable(!Store.starting && !Store.working && !active) { Store.choose(name) },verticalAlignment=Alignment.CenterVertically) {
                        Text(name,modifier=Modifier.weight(1f),maxLines=2,overflow=TextOverflow.Ellipsis,fontWeight=FontWeight.SemiBold)
                        if (active) Text("●  "+text("当前","Active")+"  ",color=accent,fontSize=12.sp)
                        Text(kind,Modifier.background(MaterialTheme.colorScheme.background,RoundedCornerShape(6.dp)).padding(horizontal=6.dp,vertical=2.dp),color=muted,fontSize=11.sp,lineHeight=16.sp)
                    }
                    Row(verticalAlignment=Alignment.CenterVertically) {
                        Text(if (ms!=null) "$ms ms" else if(m==null) "— ms" else text("失败","Failed"),
                            color=when { ms==null -> if (m==null) muted else MaterialTheme.colorScheme.error; ms<150 -> accent; ms<350 -> amber; else -> MaterialTheme.colorScheme.error },
                            modifier=Modifier.clickable(running&&!busy&&!Store.starting) { Store.test(false,listOf(name)) }.padding(vertical=9.dp),fontSize=13.sp)
                        Text("  ↓ ${rate(m?.down)}  ↑ ${rate(m?.up)}",Modifier.weight(1f),fontSize=13.sp,color=muted)
                        TextButton({ Store.test(true,listOf(name)) },enabled=running&&!busy) { Text(text("测速","Test")) }
                    }
                }
            }
        }
    }
}
