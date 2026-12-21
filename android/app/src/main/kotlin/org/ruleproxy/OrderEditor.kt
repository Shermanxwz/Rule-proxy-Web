// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import androidx.compose.foundation.*
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyListItemInfo
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.zIndex
import kotlinx.coroutines.isActive
import org.ruleproxy.Store.text

private val LazyListItemInfo.middle get() = offset + size / 2f

internal fun IntArray.moveRow(from: Int, to: Int): IntArray {
    require(from in indices && to in indices)
    val next = copyOf()
    if (from < to) copyInto(next,from,from+1,to+1)
    if (to < from) copyInto(next,to+1,to,from)
    next[to] = this[from]
    return next
}

@Composable
internal fun OrderEditor(order: List<String>, names: List<String>, active: String, close: ()->Unit, save: (List<String>)->Unit) {
    // Freeze the visible order, including a latency or throughput sort. Persist
    // only the permutation across recreation, never credentials or profile YAML.
    // Indices refer to source order, which remains stable when measurement
    // results vanish after process recreation. Do not save the names themselves.
    var draft by rememberSaveable {
        val ids = names.withIndex().associate { it.value to it.index }
        mutableStateOf(IntArray(order.size) { ids.getValue(order[it]) })
    }
    val list = rememberLazyListState()
    var moving by remember { mutableStateOf<String?>(null) }
    var center by remember { mutableFloatStateOf(0f) }
    val edge = with(LocalDensity.current) { 42.dp.toPx() }
    val haptic = LocalHapticFeedback.current
    val locked = Store.working
    fun move(from: Int, to: Int) {
        if (from == to || from !in draft.indices || to !in draft.indices) return
        val first = list.firstVisibleItemIndex
        if (from == first || to == first) {
            // A keyed LazyColumn otherwise follows the first item as it moves.
            list.requestScrollToItem(first,list.firstVisibleItemScrollOffset)
        }
        draft = draft.moveRow(from,to)
    }
    fun placeRow(row: LazyListItemInfo, visible: List<LazyListItemInfo>): Boolean {
        // A previous frame may have changed the permutation before remeasure.
        // Never apply that move twice or move the row now occupying its slot.
        if (names[draft[row.index]]!=row.key) return false
        val target = visible.lastOrNull { it.index>row.index && center>=it.middle } ?:
            visible.firstOrNull { it.index<row.index && center<=it.middle } ?: return false
        move(row.index,target.index)
        return true
    }
    // Follow the finger even when held still at an edge. Position comparisons
    // use the measured item centers so large fonts and multiline names work.
    LaunchedEffect(moving) {
        val key = moving ?: return@LaunchedEffect
        var last = withFrameNanos { it }
        while (isActive) {
            val now = withFrameNanos { it }
            val seconds = ((now-last)/1_000_000_000f).coerceIn(0f,.04f)
            last = now
            val layout = list.layoutInfo
            val row = layout.visibleItemsInfo.firstOrNull { it.key==key } ?: break
            if (placeRow(row,layout.visibleItemsInfo)) continue
            val distance = when {
                center < layout.viewportStartOffset + edge -> center - layout.viewportStartOffset - edge
                center > layout.viewportEndOffset - edge -> center - layout.viewportEndOffset + edge
                else -> 0f
            }
            if (distance!=0f) list.scrollBy(distance.coerceIn(-edge,edge)*seconds*12f)
        }
    }
    Dialog(onDismissRequest={ if (!locked) close() },properties=DialogProperties(usePlatformDefaultWidth=false)) {
        Surface(modifier=Modifier.padding(16.dp).widthIn(max=560.dp).fillMaxWidth().heightIn(max=700.dp),
            shape=RoundedCornerShape(25.dp),color=MaterialTheme.colorScheme.background) {
            Column(Modifier.padding(horizontal=15.dp,vertical=14.dp)) {
                Text(text("调整顺序","Reorder nodes"),fontSize=20.sp,fontWeight=FontWeight.Bold,
                    modifier=Modifier.padding(top=6.dp,start=4.dp))
                Text(text("拖动右侧手柄，当前节点保持不变","Drag a handle to move a node. Your selection stays the same."),
                    color=muted,fontSize=13.sp,lineHeight=18.sp,modifier=Modifier.padding(start=4.dp,top=4.dp,bottom=14.dp))
                if (Store.message.isNotBlank()) Text(Store.message,color=MaterialTheme.colorScheme.error,fontSize=13.sp,maxLines=2,overflow=TextOverflow.Ellipsis)
                LazyColumn(Modifier.fillMaxWidth().weight(1f,fill=false),state=list,
                    verticalArrangement=Arrangement.spacedBy(7.dp),userScrollEnabled=moving==null) {
                    itemsIndexed(draft.asList(),key={ _,id -> names[id] }) { index,id ->
                        val name=names[id]
                        val dragged=name==moving
                        val selected=name==active
                        val tint = if (selected || dragged) accent else muted
                        val up = text("上移","Move up")
                        val down = text("下移","Move down")
                        val handle = text("拖动","Drag")+" "+name
                        Surface(shape=RoundedCornerShape(14.dp),
                            modifier=Modifier.fillMaxWidth().zIndex(if (dragged) 1f else 0f)
                                .graphicsLayer {
                                    translationY=if (dragged) center - (list.layoutInfo.visibleItemsInfo
                                        .firstOrNull { it.key==name }?.middle ?: center) else 0f
                                }.semantics {
                                    customActions = buildList {
                                        if (!locked && index>0) add(CustomAccessibilityAction(up) { move(index,index-1); true })
                                        if (!locked && index<draft.lastIndex) add(CustomAccessibilityAction(down) { move(index,index+1); true })
                                    }
                                },
                            color=MaterialTheme.colorScheme.surface,
                            shadowElevation=if (dragged) 5.dp else 0.dp,
                            border=if (dragged || selected) BorderStroke(1.dp,accent) else null) {
                            Row(Modifier.heightIn(min=60.dp),verticalAlignment=Alignment.CenterVertically) {
                                Text((index+1).toString().padStart(2,'0'),Modifier.padding(horizontal=13.dp),
                                    fontSize=12.sp,color=tint,fontWeight=FontWeight.Medium)
                                Text(name,Modifier.weight(1f).padding(vertical=9.dp),color=if (selected) accent else LocalContentColor.current,
                                    fontSize=15.sp,lineHeight=20.sp,maxLines=2,overflow=TextOverflow.Ellipsis,fontWeight=FontWeight.Medium)
                                Box(Modifier.size(54.dp).semantics { contentDescription=handle }
                                    .pointerInput(name,locked) {
                                        if (!locked) detectDragGestures(
                                            orientationLock=null,
                                            onDragStart={ down,trigger,overSlop ->
                                                val item=list.layoutInfo.visibleItemsInfo.firstOrNull { it.key==name }
                                                if (item!=null) {
                                                    // onDrag receives overSlop immediately afterwards.
                                                    center=item.middle+(trigger.position.y-down.position.y)-overSlop.y
                                                    moving=name
                                                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                                }
                                            },
                                            onDragEnd={ up ->
                                                if (moving==name) {
                                                    // UP may arrive before another animation frame.
                                                    // Commit the final position now, including the last delta.
                                                    center+=up.position.y-up.previousPosition.y
                                                    val rows=list.layoutInfo.visibleItemsInfo
                                                    rows.firstOrNull { it.key==name }?.let { placeRow(it,rows) }
                                                    moving=null
                                                }
                                            },
                                            onDragCancel={ if (moving==name) moving=null },
                                            onDrag={ change,delta ->
                                                change.consume()
                                                if (moving==name) center+=delta.y
                                            })
                                    },contentAlignment=Alignment.Center) {
                                    Canvas(Modifier.size(22.dp)) {
                                        val u=size.width/22f
                                        for (x in listOf(8,14)) for (y in listOf(5,11,17))
                                            drawCircle(tint,1.55f*u,Offset(x*u,y*u))
                                    }
                                }
                            }
                        }
                    }
                }
                Row(Modifier.fillMaxWidth().padding(top=12.dp),horizontalArrangement=gap) {
                    OutlinedButton(close,enabled=!locked,modifier=Modifier.weight(1f).heightIn(min=48.dp)) {
                        Text(text("取消","Cancel"))
                    }
                    Button(onClick={ save(draft.map { names[it] }) },enabled=!locked && moving==null,
                        modifier=Modifier.weight(1f).heightIn(min=48.dp)) {
                        Text(text("保存顺序","Save order"))
                    }
                }
            }
        }
    }
}
