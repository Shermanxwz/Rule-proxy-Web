// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import androidx.compose.foundation.*
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale
import org.ruleproxy.Store.text

private enum class Mark { Pulse, Speed, Down, Check, Arrange }

@Composable
private fun Symbol(mark: Mark, tint: Color, modifier: Modifier = Modifier.size(18.dp)) {
    Canvas(modifier) {
        val u = size.minDimension / 24f
        fun line(x: Int,y: Int,toX: Int,toY: Int) =
            drawLine(tint,Offset(x*u,y*u),Offset(toX*u,toY*u),2*u,StrokeCap.Round)
        when (mark) {
            Mark.Pulse -> {
                line(2,13,6,13)
                line(6,13,10,4)
                line(10,4,14,20)
                line(14,20,18,11)
                line(18,11,22,11)
            }
            Mark.Speed -> {
                drawArc(tint,150f,240f,false,topLeft=Offset(2*u,3*u),
                    size=androidx.compose.ui.geometry.Size(20*u,20*u),style=Stroke(2*u,cap=StrokeCap.Round))
                line(12,13,17,8)
                drawCircle(tint,2*u,Offset(12*u,13*u))
            }
            Mark.Down -> { line(6,9,12,15); line(12,15,18,9) }
            Mark.Check -> { line(5,12,10,17); line(10,17,20,7) }
            Mark.Arrange -> {
                line(7,4,7,19)
                line(3,8,7,4)
                line(7,4,11,8)
                line(17,5,17,20)
                line(13,16,17,20)
                line(17,20,21,16)
            }
        }
    }
}

internal fun rankedNodes(order: List<String>, sort: Int, results: Map<String,Measurement>): List<String> =
    if (sort == 0) order else order.sortedBy {
        val m = results[it]
        when (sort) {
            1 -> m?.delay?.toDouble()
            2 -> m?.down?.unaryMinus()
            3 -> m?.up?.unaryMinus()
            else -> null
        } ?: Double.POSITIVE_INFINITY
    }

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun Proxies(navigate:(Int)->Unit) {
    val profile=Store.profile
    if (profile==null) {
        Panel {
            Text(text("还没有节点","No nodes yet"),fontWeight=FontWeight.SemiBold)
            Text(text("导入本地 YAML、订阅或从 WebDAV 拉取配置。","Open a YAML file, import a subscription or pull from WebDAV."),color=muted,fontSize=14.sp)
            Button({ navigate(2) }) { Text(text("导入配置","Import profile")) }
        }
        return
    }
    var sort by rememberSaveable(Store.active) { mutableIntStateOf(0) }
    var menu by remember { mutableStateOf(false) }
    var editing by rememberSaveable(Store.active) { mutableStateOf(false) }
    val list = rememberLazyListState()
    val results = Store.results
    val types = remember(profile.source) {
        profile.nodes.associate { it.name to it["type"].toString().uppercase(Locale.ROOT) }
    }
    val running = Store.core != null && !Store.stopping
    val busy = Store.progress.isNotEmpty()
    // Keep tap targets fixed during a batch. New readings still appear on each
    // card as they arrive, then we apply the chosen sort in a single pass.
    val snapshot = remember(profile.sorted,sort,busy) { if (busy && sort!=0) results.toMap() else null }
    val names by remember(profile.sorted,sort,snapshot) {
        derivedStateOf { rankedNodes(profile.sorted, sort, snapshot ?: results) }
    }
    val ready = running && !Store.starting && !busy
    val palette = MaterialTheme.colorScheme
    val actionShape = RoundedCornerShape(15.dp)
    val sorts = listOf(text("自定义","Custom"), text("延迟","Latency"), text("下载","Download"), text("上传","Upload"))
    val canEdit = names.size > 1 && !busy && !Store.working && !Store.starting && !Store.stopping
    // Keep the two actions together if the heading and controls need separate lines.
    FlowRow(Modifier.fillMaxWidth().heightIn(min=58.dp),
        horizontalArrangement=Arrangement.SpaceBetween,verticalArrangement=Arrangement.Center) {
        Row(Modifier.heightIn(min=48.dp),verticalAlignment=Alignment.CenterVertically) {
            Text(text("代理","Proxies"),fontSize=23.sp,letterSpacing=(-0.6).sp,fontWeight=FontWeight.Bold)
            Spacer(Modifier.width(8.dp))
            Surface(shape=RoundedCornerShape(9.dp),color=palette.outlineVariant.copy(alpha=.52f)) {
                Text(names.size.toString(),Modifier.padding(horizontal=8.dp,vertical=2.dp),
                    fontSize=12.sp,lineHeight=17.sp,fontWeight=FontWeight.Medium,color=muted)
            }
        }
        if (names.size>1) Row(Modifier.heightIn(min=48.dp),verticalAlignment=Alignment.CenterVertically) {
            Box {
                TextButton({ menu=true },contentPadding=PaddingValues(horizontal=6.dp)) {
                    Text(sorts[sort],fontSize=13.sp,color=muted)
                    Symbol(Mark.Down,muted,Modifier.size(16.dp))
                }
                DropdownMenu(menu,{ menu=false },shape=RoundedCornerShape(16.dp),
                    containerColor=palette.surface,shadowElevation=6.dp,
                    border=BorderStroke(1.dp,palette.outlineVariant)) {
                    sorts.forEachIndexed { index,label ->
                        DropdownMenuItem(text={
                            Text(label,color=if (index==sort) accent else palette.onSurface,
                                fontWeight=if (index==sort) FontWeight.SemiBold else FontWeight.Normal)
                        },onClick={ sort=index; menu=false; list.requestScrollToItem(0) },
                            trailingIcon={ if (sort==index) Symbol(Mark.Check,accent) })
                    }
                    if (sort!=0) {
                        HorizontalDivider()
                        DropdownMenuItem(enabled=canEdit,text={ Text(text("保存顺序","Save order")) },onClick={
                            menu=false
                            Store.order(names) { sort=0; list.requestScrollToItem(0) }
                        })
                    }
                }
            }
            TextButton(onClick={ editing=true },enabled=canEdit,contentPadding=PaddingValues(horizontal=5.dp)) {
                Symbol(Mark.Arrange,LocalContentColor.current)
                Spacer(Modifier.width(4.dp))
                Text(text("调整顺序","Reorder"),fontSize=13.sp)
            }
        }
    }
    if (editing) {
        OrderEditor(names,profile.names,profile.active,close={ editing=false }) { draft ->
            Store.order(draft) { editing=false; sort=0; list.requestScrollToItem(0) }
        }
    }
    if (running || busy) Row(Modifier.fillMaxWidth().padding(top=3.dp,bottom=14.dp),horizontalArrangement=gap) {
        FilledTonalButton(onClick={ Store.test(false,names) },enabled=ready,shape=actionShape,
            modifier=Modifier.weight(1f).heightIn(min=48.dp),contentPadding=PaddingValues(horizontal=6.dp),
            colors=ButtonDefaults.filledTonalButtonColors(containerColor=palette.primaryContainer,contentColor=palette.onPrimaryContainer)) {
            Symbol(Mark.Pulse,LocalContentColor.current)
            Spacer(Modifier.width(7.dp))
            Text(text("测试全部延迟","Test latency"),fontWeight=FontWeight.SemiBold)
        }
        Button(onClick={ if (busy) Store.cancel() else Store.test(true,names) },enabled=ready||busy,shape=actionShape,
            modifier=Modifier.weight(1f).heightIn(min=48.dp),contentPadding=PaddingValues(horizontal=6.dp)) {
            if (!busy) {
                Symbol(Mark.Speed,LocalContentColor.current)
                Spacer(Modifier.width(7.dp))
            }
            Text(if (busy) text("取消 ","Cancel ")+Store.progress else text("一键测速","Speed test"),
                fontWeight=FontWeight.SemiBold)
        }
    } else {
        Row(Modifier.fillMaxWidth().padding(start=2.dp,bottom=12.dp),verticalAlignment=Alignment.CenterVertically) {
            Symbol(Mark.Pulse,muted,Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text(text("在首页启动代理后即可测速","Start the proxy on Home to test speeds"),
                color=muted,fontSize=13.sp,lineHeight=18.sp)
        }
    }
    LazyColumn(modifier=Modifier.rejectSkippedSwipes(),state=list,
        verticalArrangement=Arrangement.spacedBy(9.dp),contentPadding=PaddingValues(bottom=18.dp)) {
        items(names,key={ it }) { name ->
            ProxyCard(name,types.getValue(name),name==profile.active,results[name],ready,running)
        }
    }
}

// A cold first frame or remote input may deliver DOWN and a distant UP
// without a MOVE in between. In that case the list cannot cancel the child
// click through scrolling. Only intercept a jump on release. Once a MOVE
// crossed touch slop, leave the rest of the gesture (including fling) alone.
private fun Modifier.rejectSkippedSwipes() = pointerInput(Unit) {
    awaitEachGesture {
        val down = awaitFirstDown(requireUnconsumed=false,pass=PointerEventPass.Initial)
        val start = down.position
        val slop = viewConfiguration.touchSlop
        while (true) {
            val event = awaitPointerEvent(PointerEventPass.Initial)
            val change = event.changes.firstOrNull { it.id == down.id } ?: break
            val crossed = (change.position - start).getDistance() > slop
            if (!change.pressed && crossed) change.consume()
            if (!change.pressed || crossed) break
        }
    }
}

@Composable
private fun ProxyCard(name: String, kind: String, active: Boolean, m: Measurement?, ready: Boolean, running: Boolean) {
    val colors = MaterialTheme.colorScheme
    val ms = m?.delay
    val delayColor = when {
        ms==null -> if (m==null) muted else colors.error
        ms<150 -> accent
        ms<350 -> amber
        else -> colors.error
    }
    val selectable = !Store.starting && !Store.stopping && !Store.working && !active
    Surface(shape=RoundedCornerShape(18.dp),
        color=colors.surface,
        border=BorderStroke(if (active) 1.4.dp else 0.75.dp,
            if (active) accent else colors.outlineVariant.copy(alpha=.75f))) {
        Column(Modifier.fillMaxWidth()
            .background(if (active) accent.copy(alpha=.055f) else Color.Transparent)
            .semantics { contentDescription=name }
            .clickable(enabled=selectable,role=Role.Button,
                onClickLabel=text("选择节点","Select node")) { Store.choose(name) }
            .padding(start=15.dp,end=12.dp,top=13.dp,bottom=5.dp)) {
            Row(verticalAlignment=Alignment.CenterVertically) {
                Text(name,Modifier.weight(1f),maxLines=2,overflow=TextOverflow.Ellipsis,
                    fontWeight=FontWeight.SemiBold,fontSize=16.sp,lineHeight=22.sp,
                    color=if (active) colors.onPrimaryContainer else colors.onSurface)
                if (active) {
                    Spacer(Modifier.width(9.dp))
                    Surface(color=accent,shape=RoundedCornerShape(40.dp)) {
                        Row(Modifier.padding(start=6.dp,end=9.dp,top=3.dp,bottom=3.dp),verticalAlignment=Alignment.CenterVertically) {
                            Symbol(Mark.Check,colors.onPrimary,Modifier.size(14.dp))
                            Spacer(Modifier.width(3.dp))
                            Text(text("当前","Active"),fontSize=11.sp,lineHeight=16.sp,fontWeight=FontWeight.SemiBold,
                                color=colors.onPrimary)
                        }
                    }
                }
            }
            Row(verticalAlignment=Alignment.CenterVertically,
                modifier=Modifier.fillMaxWidth().then(if (running) Modifier else Modifier.padding(top=8.dp,bottom=8.dp))) {
                Text(kind,Modifier.background(colors.outlineVariant.copy(alpha=.42f),RoundedCornerShape(6.dp))
                    .padding(horizontal=7.dp,vertical=3.dp),fontSize=10.sp,lineHeight=14.sp,
                    letterSpacing=.45.sp,color=muted,fontWeight=FontWeight.SemiBold)
                Spacer(Modifier.width(6.dp))
                if (!running && m!=null) {
                    Symbol(Mark.Pulse,delayColor,Modifier.size(15.dp))
                    Spacer(Modifier.width(5.dp))
                    Text(ms?.let { "$it ms" } ?: text("失败","Failed"),color=delayColor,fontSize=13.sp,lineHeight=18.sp)
                }
                if (running) TextButton(onClick={ Store.test(false,listOf(name)) },enabled=ready,
                    contentPadding=PaddingValues(horizontal=6.dp),modifier=Modifier.heightIn(min=48.dp)) {
                    Symbol(Mark.Pulse,delayColor,Modifier.size(15.dp))
                    Spacer(Modifier.width(5.dp))
                    Text(when {
                        ms!=null -> "$ms ms"
                        m==null -> text("测延迟","Latency")
                        else -> text("失败","Failed")
                    },color=delayColor,fontSize=13.sp,lineHeight=18.sp,fontWeight=FontWeight.Medium)
                }
                Spacer(Modifier.weight(1f))
                if (running) TextButton(onClick={ Store.test(true,listOf(name)) },enabled=ready,
                    contentPadding=PaddingValues(horizontal=4.dp),modifier=Modifier.heightIn(min=48.dp)) {
                    Symbol(Mark.Speed,LocalContentColor.current,Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(text("测速","Test"),fontSize=13.sp,lineHeight=18.sp)
                }
            }
            if (m?.down!=null || m?.up!=null) {
                HorizontalDivider(color=colors.outlineVariant.copy(alpha=.65f))
                Row(Modifier.fillMaxWidth().padding(vertical=8.dp),verticalAlignment=Alignment.CenterVertically) {
                    Rate(m.down,true,Modifier.weight(1f))
                    Rate(m.up,false,Modifier.weight(1f))
                    Text("Mbps",color=muted,fontSize=11.sp,lineHeight=16.sp)
                }
            }
        }
    }
}

@Composable
private fun Rate(value: Double?, download: Boolean, modifier: Modifier) {
    val rate = value?.let { String.format(Locale.ROOT,"%.1f",it) } ?: "—"
    val label = if (download) text("下载","Download") else text("上传","Upload")
    Row(modifier.semantics { contentDescription = "$label $rate Mbps" },verticalAlignment=Alignment.CenterVertically) {
        Text(if (download) "↓" else "↑",color=if (download) accent else amber,
            fontSize=15.sp,lineHeight=20.sp,fontWeight=FontWeight.Bold)
        Spacer(Modifier.width(6.dp))
        Text(rate,fontSize=14.sp,lineHeight=20.sp,fontWeight=FontWeight.SemiBold)
    }
}
