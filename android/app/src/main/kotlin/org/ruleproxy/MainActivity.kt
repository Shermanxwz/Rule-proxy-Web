// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import android.app.Activity
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale
import org.ruleproxy.Store.text

internal val Jade=Color(0xFF167D61)
internal val radius=RoundedCornerShape(20.dp)
internal val gap=Arrangement.spacedBy(12.dp)
internal val muted @Composable get()=MaterialTheme.colorScheme.onSurfaceVariant
internal val accent @Composable get()=MaterialTheme.colorScheme.primary

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Store.init(this)
        enableEdgeToEdge()
        setContent { Dashboard() }
    }
}

@Composable
internal fun Panel(modifier: Modifier=Modifier, content: @Composable ColumnScope.()->Unit) {
    Surface(modifier.fillMaxWidth(),shape=radius,color=MaterialTheme.colorScheme.surface) {
        Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(9.dp),content=content)
    }
}

@Composable
internal fun Line(label: String, value: String="", enabled: Boolean=true, click: (() -> Unit)?=null) {
    val action=if (click==null) Modifier else Modifier.clickable(enabled=enabled,onClick=click)
    Row(Modifier.fillMaxWidth().then(action).heightIn(min=42.dp),verticalAlignment=Alignment.CenterVertically) {
        Text(label,Modifier.weight(1f),fontSize=15.sp,color=if (enabled) MaterialTheme.colorScheme.onSurface else muted)
        if (value.isNotEmpty()) Text(value,fontSize=13.sp,color=accent)
        if (click!=null) Text("  ›",color=muted,fontSize=18.sp)
    }
}

@Composable
internal fun Segment(names: List<String>, selected: Int, enabled: Boolean=true, onChange: (Int)->Unit) {
    Row(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.background,RoundedCornerShape(14.dp)).padding(3.dp)) {
        names.forEachIndexed { i,label ->
            Surface(modifier=Modifier.weight(1f).clickable(enabled) { onChange(i) },
                color=if (i==selected) Jade else Color.Transparent,shape=RoundedCornerShape(11.dp)) {
                Box(Modifier.heightIn(min=40.dp).padding(horizontal=3.dp),contentAlignment=Alignment.Center) {
                    Text(label,fontSize=12.sp,color=if(i==selected) Color.White else muted,fontWeight=FontWeight.Medium)
                }
            }
        }
    }
}

@Composable
private fun ComponentActivity.Dashboard() {
    val dark=Store.theme==2 || (Store.theme==0 && isSystemInDarkTheme())
    val colors=if (dark) darkColorScheme(primary=Color(0xFF75D9B7),background=Color(0xFF101815),
        surface=Color(0xFF1B2622),onSurfaceVariant=Color(0xFFA2B7AF))
        else lightColorScheme(primary=Jade,background=Color(0xFFF2F6F4),surface=Color.White,
            onSurface=Color(0xFF122D24),onSurfaceVariant=Color(0xFF576D65))
    MaterialTheme(colorScheme=colors) {
        var page by rememberSaveable { mutableIntStateOf(0) }
        val tabs=listOf(text("首页","Home"),text("代理","Proxies"),text("配置","Profiles"),text("设置","Settings"))
        val pages=tabs+listOf(text("分应用代理","Apps"),"WebDAV",text("关于 RuleProxy","About RuleProxy"),text("核心诊断日志","Core diagnostics"))
        val consent=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode==Activity.RESULT_OK && Store.mode==Mode.VPN) command()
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
                Row(Modifier.fillMaxWidth().navigationBarsPadding().padding(horizontal=14.dp,vertical=10.dp)) {
                    tabs.forEachIndexed { i,label ->
                        Column(Modifier.weight(1f).clickable { Store.message=""; page=i }.padding(vertical=6.dp),
                            horizontalAlignment=Alignment.CenterHorizontally) {
                            val tint=if (page==i) accent else muted
                            NavIcon(i,tint)
                            Spacer(Modifier.height(5.dp))
                            Text(label,fontSize=12.sp,color=tint,fontWeight=if(page==i) FontWeight.Bold else FontWeight.Normal)
                        }
                    }
                }
            }
        }) { insets ->
            Box(Modifier.padding(insets).fillMaxSize().imePadding(),contentAlignment=Alignment.TopCenter) {
                Column(Modifier.widthIn(max=720.dp).fillMaxSize().padding(horizontal=18.dp)) {
                    Row(Modifier.fillMaxWidth().heightIn(min=68.dp),verticalAlignment=Alignment.CenterVertically) {
                        if (page>=4) TextButton(onClick=::goBack) { Text("‹  "+text("返回","Back")) }
                        Text(if(page==0) "RuleProxy" else pages[page],fontSize=25.sp,fontWeight=FontWeight.Bold,
                            letterSpacing=(-0.8).sp,modifier=Modifier.weight(1f))
                        if (page==0) Text("v"+BuildConfig.VERSION_NAME,color=muted,fontSize=12.sp)
                    }
                    if (Store.message.isNotBlank()) {
                        Text(Store.message+"   ×",color=colors.error,fontSize=13.sp,modifier=Modifier.fillMaxWidth()
                            .clickable { Store.message="" }.padding(bottom=8.dp))
                    }
                    if (Store.working) LinearProgressIndicator(Modifier.fillMaxWidth())
                    when (page) {
                        0 -> Home(::open) {
                            when {
                                Store.core!=null -> command(true)
                                Store.profile==null -> page=2
                                !Store.all && Store.apps.isEmpty() -> open(4)
                                else -> {
                                    if (Build.VERSION.SDK_INT>=33 && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=0)
                                        notify.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                                    else requestStart()
                                }
                            }
                        }
                        1 -> Proxies()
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
    Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=gap) {
        Surface(color=if (running) Jade else Color(0xFF163F34),shape=radius) {
            Column(Modifier.fillMaxWidth().padding(20.dp),verticalArrangement=gap) {
                Row(verticalAlignment=Alignment.CenterVertically) {
                    Text(if(running) text("●  运行中","●  Connected") else text("○  已停止","○  Stopped"),
                        color=Color(0xFFBCEBDD),fontSize=13.sp,modifier=Modifier.weight(1f))
                    Text(Store.mode.title,Modifier.background(Color.White.copy(alpha=.13f),RoundedCornerShape(25.dp))
                        .clickable { navigate(3) }.padding(horizontal=12.dp,vertical=6.dp),color=Color.White,fontSize=12.sp)
                }
                Text(Store.profile?.active ?: text("未导入配置","No profile"),maxLines=2,overflow=TextOverflow.Ellipsis,
                    fontSize=25.sp,fontWeight=FontWeight.SemiBold,color=Color.White,
                    modifier=if (Store.profile!=null) Modifier.clickable { navigate(1) } else Modifier)
                Button(onClick=toggle,enabled=!Store.starting,modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(14.dp),
                    colors=ButtonDefaults.buttonColors(containerColor=Color.White,contentColor=Jade)) {
                    Text(when { Store.starting -> text("处理中…","Working…"); running -> text("停止","Stop")
                        Store.profile==null -> text("导入配置","Import profile"); else -> text("启动","Start") })
                }
            }
        }
        Panel {
            Row { Text("↓ ${size(s.down)}/s",color=accent,modifier=Modifier.weight(1f))
                Text("↑ ${size(s.up)}/s",color=Color(0xFFB78437)) }
            val color=accent
            val samples=Store.trend
            Canvas(Modifier.fillMaxWidth().height(84.dp)) {
                for(i in 1..3) drawLine(color.copy(alpha=.12f),Offset(0f,size.height*i/3),Offset(size.width,size.height*i/3))
                val peak=samples.maxOfOrNull { maxOf(it.first,it.second) }?.coerceAtLeast(1024) ?: 1024
                for (down in listOf(true,false)) {
                    val path=Path()
                    path.moveTo(0f,size.height)
                    samples.forEachIndexed { i,pair ->
                        val rate=if (down) pair.first else pair.second
                        path.lineTo(size.width*(61-samples.size+i)/60,size.height*(1f-.96f*rate/peak))
                    }
                    drawPath(path,if(down) color else Color(0xFFB78437),style=Stroke(2.dp.toPx()))
                }
            }
        }
        Row(horizontalArrangement=gap) {
            Tile(text("核心内存","Core memory"),size(s.memory),Modifier.weight(1f))
            Tile(text("活动连接","Connections"),s.connections.toString(),Modifier.weight(1f))
        }
        Row(horizontalArrangement=gap) {
            Tile(text("今日流量","Today"),size(s.today),Modifier.weight(1f))
            Tile("IPv4  /  IPv6","${s.v4}\n${s.v6}",Modifier.weight(1f),true)
        }
        Store.pref("usage.${Store.active}").takeIf { it.isNotBlank() }?.let {
            Panel { Text(text("订阅用量","Subscription usage"),color=accent); Text(it,fontSize=12.sp) }
        }
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun Tile(label: String,value: String,modifier: Modifier,small: Boolean=false) {
    Panel(modifier.heightIn(min=104.dp)) {
        Text(label,color=muted,fontSize=12.sp)
        Text(value,fontWeight=FontWeight.SemiBold,fontSize=if(small) 12.sp else 21.sp,lineHeight=16.sp)
    }
}

private fun rate(v: Double?) = v?.let { String.format(Locale.ROOT,"%.1f",it) } ?: "—"

@Composable
private fun Proxies() {
    val profile=Store.profile
    if (profile==null) { Text(text("请先导入配置","Import a profile first")); return }
    var sort by remember { mutableIntStateOf(0) }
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
        TextButton(onClick={ sort=(sort+1)%4 }) {
            Text(listOf(text("自定义","Custom"),text("延迟","Latency"),text("下载","Download"),text("上传","Upload"))[sort]+"  ↕")
        }
        Spacer(Modifier.weight(1f))
        if (sort!=0) TextButton(onClick={ Store.order(names); sort=0 }) { Text(text("保存顺序","Save order")) }
        Text(if (running) "${names.size}  ·  Mbps" else text("启动后可测试","Start to measure"),color=muted,fontSize=12.sp)
    }
    LazyColumn(verticalArrangement=gap,contentPadding=PaddingValues(bottom=18.dp)) {
        items(names,key={it}) { name ->
            val m=map[name]
            val active=name==profile.active
            val ms=m?.delay
            val kind=profile.nodes.first { it.name==name }["type"].toString().uppercase()
            Surface(shape=radius,color=MaterialTheme.colorScheme.surface,border=if(active) BorderStroke(1.4.dp,accent) else null) {
                Column(Modifier.fillMaxWidth().padding(14.dp),verticalArrangement=Arrangement.spacedBy(6.dp)) {
                    Row(Modifier.clickable(!Store.starting) { Store.choose(name) },verticalAlignment=Alignment.CenterVertically) {
                        Text(name,modifier=Modifier.weight(1f),maxLines=2,overflow=TextOverflow.Ellipsis,fontWeight=FontWeight.SemiBold)
                        if (active) Text("●  "+text("当前","Active")+"  ",color=accent,fontSize=12.sp)
                        Text(kind,color=muted,fontSize=11.sp)
                    }
                    Row(verticalAlignment=Alignment.CenterVertically) {
                        Text(if (ms!=null) "$ms ms" else if(m==null) "— ms" else text("失败","Failed"),
                            color=when { ms==null -> muted; ms<150 -> accent; ms<350 -> Color(0xFFB78437); else -> MaterialTheme.colorScheme.error },
                            modifier=Modifier.clickable(running&&!busy) { Store.test(false,listOf(name)) }.padding(vertical=9.dp),fontSize=13.sp)
                        Text("  ↓ ${rate(m?.down)}  ↑ ${rate(m?.up)}",Modifier.weight(1f),fontSize=13.sp,color=muted)
                        TextButton({ Store.test(true,listOf(name)) },enabled=running&&!busy) { Text(text("测速","Test")) }
                    }
                }
            }
        }
    }
}
