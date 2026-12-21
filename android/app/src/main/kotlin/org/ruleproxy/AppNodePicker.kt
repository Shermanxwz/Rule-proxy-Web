// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy

import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.ruleproxy.Store.text

@Composable
internal fun ScopeSearch(value: String, update: (String)->Unit) {
    val tint=muted
    TextField(value,update,singleLine=true,modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(16.dp),
        placeholder={ Text(text("搜索名称或包名","Search apps or packages"),color=tint,fontSize=15.sp,maxLines=1,overflow=TextOverflow.Ellipsis) },
        colors=TextFieldDefaults.colors(
            focusedContainerColor=MaterialTheme.colorScheme.surface,
            unfocusedContainerColor=MaterialTheme.colorScheme.surface,
            focusedIndicatorColor=Color.Transparent,unfocusedIndicatorColor=Color.Transparent),
        leadingIcon={
            Canvas(Modifier.size(20.dp)) {
                val unit=size.width/20
                drawCircle(tint,6.25f*unit,Offset(8.25f*unit,8.25f*unit),style=Stroke(1.7f*unit))
                drawLine(tint,Offset(13*unit,13*unit),Offset(18*unit,18*unit),1.7f*unit,StrokeCap.Round)
            }
        },
        trailingIcon=if (value.isEmpty()) null else {
            { TextButton({ update("") }) { Text(text("清空","Clear")) } }
        })
}

@Composable
internal fun NodeChip(label: String, node: String?, missing: Boolean, followBrowser: Boolean, enabled: Boolean, open: ()->Unit) {
    val colors=MaterialTheme.colorScheme
    val ink=when {
        missing -> colors.error
        node!=null -> colors.onPrimaryContainer
        else -> muted
    }
    val bg=when {
        missing -> colors.errorContainer
        node!=null -> colors.primaryContainer
        else -> colors.background
    }
    val title=when {
        missing -> text("已移除","Missing")
        node!=null -> node
        followBrowser -> text("浏览器","Browser")
        else -> text("默认","Default")
    }
    val description=text("为 $label 选择节点","Choose node for $label")
    Box(Modifier.heightIn(min=48.dp).widthIn(min=48.dp).clip(RoundedCornerShape(12.dp))
        .semantics { contentDescription=description }.clickable(enabled=enabled,role=Role.Button,onClick=open),
        contentAlignment=Alignment.Center) {
        Row(Modifier.background(bg,RoundedCornerShape(10.dp)).padding(horizontal=10.dp,vertical=6.dp),
            verticalAlignment=Alignment.CenterVertically) {
            Text(title,Modifier.weight(1f,fill=false),fontSize=13.sp,lineHeight=18.sp,color=ink,
                maxLines=1,overflow=TextOverflow.Ellipsis,fontWeight=FontWeight.Medium)
            if (enabled) {
                Spacer(Modifier.width(6.dp))
                Canvas(Modifier.size(10.dp)) {
                    val mid=Offset(size.width*.5f,size.height*.7f)
                    drawLine(ink,Offset(0f,size.height*.3f),mid,1.45.dp.toPx(),StrokeCap.Round)
                    drawLine(ink,mid,Offset(size.width,size.height*.3f),1.45.dp.toPx(),StrokeCap.Round)
                }
            }
        }
    }
}

@Composable
private fun NodeOption(title: String, subtitle: String?, selected: Boolean, pick: ()->Unit) {
    Row(Modifier.fillMaxWidth().selectable(selected,role=Role.RadioButton,onClick=pick)
        .heightIn(min=52.dp).padding(horizontal=24.dp,vertical=10.dp),
        verticalAlignment=Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title,fontSize=16.sp,lineHeight=22.sp,color=if(selected) accent else MaterialTheme.colorScheme.onSurface,
                fontWeight=if (selected) FontWeight.SemiBold else FontWeight.Normal)
            if (subtitle!=null) Text(subtitle,fontSize=13.sp,lineHeight=19.sp,color=muted)
        }
        if (selected) Text("✓",Modifier.padding(start=12.dp),color=accent,fontWeight=FontWeight.Bold,fontSize=18.sp)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun AppNodePicker(
    label: String, pkg: String, icon: ImageBitmap?, members: Set<String>, profile: Profile,
    current: String?, supported: Boolean, web: WebApp?,
    dismiss: ()->Unit
) {
    val hostNode=if (Store.all && web!=null) Store.appNodes[web.browser] else null
    val sheet=rememberModalBottomSheetState(skipPartiallyExpanded=true)
    fun select(name: String?) {
        Store.assignNode(members,name)
        dismiss()
    }
    ModalBottomSheet(onDismissRequest=dismiss,sheetState=sheet,containerColor=MaterialTheme.colorScheme.surface) {
        LazyColumn(Modifier.fillMaxWidth().selectableGroup(),contentPadding=PaddingValues(bottom=16.dp)) {
            item {
                Row(Modifier.padding(horizontal=24.dp).fillMaxWidth(),verticalAlignment=Alignment.CenterVertically) {
                    if (icon!=null) {
                        Image(icon,null,Modifier.size(38.dp))
                        Spacer(Modifier.width(12.dp))
                    }
                    Column(Modifier.weight(1f)) {
                        Text(label,fontSize=20.sp,lineHeight=26.sp,fontWeight=FontWeight.SemiBold,maxLines=2,overflow=TextOverflow.Ellipsis)
                        Text(pkg,color=muted,fontSize=12.sp,lineHeight=18.sp,maxLines=2,overflow=TextOverflow.Ellipsis)
                    }
                }
                if (web!=null) Text(text("在 ${web.label} 打开 ${web.site.label} 时，普通标签页也会使用此节点。",
                    "Tabs in ${web.label} also use this node for ${web.site.label}."),
                    Modifier.padding(horizontal=24.dp,vertical=4.dp),color=muted,fontSize=13.sp,lineHeight=19.sp)
                else if (members.size>1) Text(text("共享同一 UID 的应用会一起更改。","Apps sharing this UID use the same node."),
                    Modifier.padding(horizontal=24.dp,vertical=4.dp),color=muted,fontSize=13.sp)
                if (!supported || current!=null && current !in profile.names) Text(
                    if (isWebApk(pkg) && web==null) text("未识别到宿主浏览器，请恢复默认。","Unknown browser. Restore the default.")
                    else if (!supported) text("VPN 指定节点需要 Android 10 或更高版本。","Per-app nodes in VPN require Android 10 or later.")
                    else text("节点「$current」已移除，请重新选择。","“$current” was removed. Choose a node."),
                    Modifier.padding(horizontal=24.dp,vertical=4.dp),color=MaterialTheme.colorScheme.error,fontSize=13.sp)
                Spacer(Modifier.height(12.dp))
                HorizontalDivider(color=MaterialTheme.colorScheme.outlineVariant)
            }
            item {
                NodeOption(if (hostNode==null) text("跟随默认","Follow default") else text("跟随浏览器","Follow browser"),
                    hostNode ?: profile.active,current==null) { select(null) }
                HorizontalDivider(Modifier.padding(horizontal=24.dp),color=MaterialTheme.colorScheme.outlineVariant)
            }
            if (supported) items(profile.sorted,key={ it }) { name ->
                NodeOption(name,null,name==current) { select(name) }
            }
        }
    }
}
