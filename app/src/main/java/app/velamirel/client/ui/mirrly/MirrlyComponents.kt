package app.velamirel.client.ui.mirrly

import androidx.annotation.DrawableRes
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.TextButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R

@Composable
fun MirrlyGroupHeader(
    title: String,
    modifier: Modifier = Modifier,
) {
    val palette = LocalVelaPalette.current
    Text(
        text = title,
        fontSize = 15.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.SemiBold,
        color = palette.textPrimary,
        modifier = modifier.padding(start = 6.dp, bottom = 8.dp),
    )
}

@Composable
fun MirrlyGroupCard(
    modifier: Modifier = Modifier,
    borderColor: Color = LocalVelaPalette.current.border,
    content: @Composable ColumnScope.() -> Unit,
) {
    val palette = LocalVelaPalette.current
    val classic = LocalClassicAppearance.current
    Surface(
        shape = RoundedCornerShape(if (classic) 16.dp else 21.dp),
        color = if (classic) palette.sheetSurface.copy(alpha = if (palette.isLight) .85f else .52f) else palette.sheetSurface,
        border = if (classic || borderColor != palette.border) BorderStroke(1.dp, borderColor) else null,
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(content = content)
    }
}

@Composable
fun MirrlyHairlineDivider(modifier: Modifier = Modifier) {
    val palette = LocalVelaPalette.current
    HorizontalDivider(
        modifier = modifier.padding(horizontal = 16.dp),
        thickness = Dp.Hairline,
        color = palette.border,
    )
}

@Composable
fun MirrlyInlineHint(
    visible: Boolean,
    text: String,
) {
    val palette = LocalVelaPalette.current
    AnimatedVisibility(
        visible = visible,
        enter = expandVertically(tween(200, easing = FastOutSlowInEasing)) + fadeIn(tween(150)),
        exit = shrinkVertically(tween(160, easing = FastOutSlowInEasing)) + fadeOut(tween(110)),
    ) {
        Text(
            text = text,
            color = palette.textMuted,
            fontSize = 14.sp,
            lineHeight = 20.sp,
            modifier = Modifier.padding(top = 6.dp, bottom = 4.dp),
        )
    }
}

@Composable
private fun TideRowIcon(@DrawableRes icon: Int, active: Boolean = true) {
    val palette = LocalVelaPalette.current
    val available = minOf(LocalConfiguration.current.screenWidthDp, 480) / LocalDensity.current.fontScale
    if (available < 195) return
    val compact = available < 300
    val tint = if (!active) palette.textMuted else if (LocalClassicAppearance.current) palette.primary else when (icon) {
        R.drawable.ic_vela_warp, R.drawable.ic_vela_telegram ->
            if (palette.isLight) Color(0xFF225D9E) else Color(0xFF9CCDFF)
        R.drawable.ic_vela_dns, R.drawable.ic_vela_autopilot ->
            if (palette.isLight) Color(0xFF146B62) else Color(0xFF86E5D1)
        R.drawable.ic_vela_servers, R.drawable.ic_vela_backup ->
            if (palette.isLight) Color(0xFF6942A3) else Color(0xFFC9B4FF)
        else -> palette.primary
    }
    Box(
        Modifier.size(if (compact) 32.dp else 38.dp)
            .background(tint.copy(alpha = .11f), RoundedCornerShape(13.dp)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(painterResource(icon), null, Modifier.size(if (compact) 19.dp else 22.dp), tint = tint)
    }
    Spacer(Modifier.width(if (compact) 8.dp else 12.dp))
}

@Composable
private fun RowLabels(
    title: String,
    subtitle: String?,
    modifier: Modifier,
    value: String? = null,
    accent: Boolean = false,
) {
    val palette = LocalVelaPalette.current
    val secondary = if (accent) palette.primary else palette.textMuted
    Column(modifier, verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(title, color = palette.textPrimary, fontSize = 15.sp, lineHeight = 20.sp, fontWeight = FontWeight.SemiBold)
        if (!subtitle.isNullOrBlank()) Text(subtitle, color = secondary, fontSize = 14.sp, lineHeight = 19.sp)
        if (!value.isNullOrBlank()) Text(value, color = secondary, fontSize = 14.sp, lineHeight = 19.sp)
    }
}

@Composable
fun MirrlySwitchRow(
    @DrawableRes iconRes: Int,
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    infoKey: String? = null,
    expandedInfoKey: String? = null,
    onToggleInfo: ((String) -> Unit)? = null,
    helpText: String? = null,
    subtitle: String? = null,
    enabled: Boolean = true,
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    val hasHelp = infoKey != null && onToggleInfo != null && helpText != null
    val toggle: (Boolean) -> Unit = { next ->
        VelaHaptics.playTick(context)
        onCheckedChange(next)
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 7.dp),
    ) {
        // Keep help and the switch independent. Otherwise make the entire row one switch.
        Row(
            modifier = Modifier.fillMaxWidth().then(
                if (hasHelp) Modifier else Modifier
                    .velaFocusBorder(RoundedCornerShape(8.dp), Color.Transparent, 0.dp)
                    .toggleable(checked, enabled = enabled, role = Role.Switch, onValueChange = toggle)
                    .heightIn(min = 48.dp),
            ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                modifier = Modifier
                    .weight(1f)
                    .then(
                        if (infoKey != null && onToggleInfo != null && helpText != null) {
                            Modifier
                                .velaFocusBorder(RoundedCornerShape(8.dp), Color.Transparent, 0.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .clickable {
                                    VelaHaptics.playTick(context)
                                    onToggleInfo(infoKey)
                                }
                                .heightIn(min = 48.dp)
                                .padding(vertical = 2.dp, horizontal = 2.dp)
                        } else {
                            Modifier
                        }
                    ),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TideRowIcon(iconRes, active = checked)
                RowLabels(title, subtitle, Modifier.weight(1f))
                if (infoKey != null && helpText != null) {
                    Spacer(Modifier.width(6.dp))
                    Icon(
                        painter = painterResource(R.drawable.ic_vela_help),
                        contentDescription = null,
                        tint = if (expandedInfoKey == infoKey) palette.primary else palette.textMuted,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
            Spacer(Modifier.width(10.dp))
            Switch(
                checked = checked,
                enabled = enabled,
                onCheckedChange = if (hasHelp) toggle else null,
                modifier = if (hasHelp) Modifier.semantics { contentDescription = title } else Modifier,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = palette.onPrimary,
                    checkedTrackColor = palette.primary,
                    uncheckedThumbColor = palette.textMuted,
                    uncheckedTrackColor = Color.Transparent,
                    uncheckedBorderColor = palette.textMuted,
                ),
            )
        }
        if (infoKey != null && helpText != null) {
            MirrlyInlineHint(visible = expandedInfoKey == infoKey, text = helpText)
        }
    }
}

// Reserve space for the label and optional trailing actions before keeping a value inline.
@Composable
private fun stackRowValue(value: String?, maxWidth: Dp): Boolean {
    if (value.isNullOrBlank()) return false
    if (value.length > 32 || '\n' in value || LocalDensity.current.fontScale >= 1.3f ||
        LocalConfiguration.current.screenWidthDp < 360) return true
    val width = with(LocalDensity.current) { maxWidth.roundToPx() }
    return rememberTextMeasurer(cacheSize = 1).measure(
        text = value,
        style = LocalTextStyle.current.copy(fontSize = 14.sp),
        softWrap = false,
        maxLines = 1,
    ).size.width > width
}

@Composable
private fun RowValue(value: String, accent: Boolean, maxWidth: Dp) {
    val palette = LocalVelaPalette.current
    Spacer(Modifier.width(8.dp))
    Text(
        value, color = if (accent) palette.primary else palette.textMuted,
        fontSize = 14.sp, lineHeight = 19.sp, modifier = Modifier.widthIn(max = maxWidth),
    )
}

@Composable
fun MirrlyInfoRow(
    @DrawableRes iconRes: Int,
    title: String,
    valueText: String,
    accentValue: Boolean = false,
) {
    val stack = stackRowValue(valueText, 120.dp)
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        TideRowIcon(iconRes)
        RowLabels(title, null, Modifier.weight(1f), valueText.takeIf { stack }, accentValue)
        if (!stack && valueText.isNotBlank()) RowValue(valueText, accentValue, 120.dp)
    }
}

@Composable
fun MirrlyActionRow(
    @DrawableRes iconRes: Int,
    title: String,
    valueText: String? = null,
    subtitle: String? = null,
    accentValue: Boolean = false,
    onClick: () -> Unit,
    infoKey: String? = null,
    expandedInfoKey: String? = null,
    onToggleInfo: ((String) -> Unit)? = null,
    helpText: String? = null,
    trailingChevron: Boolean = false,
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    val shape = RoundedCornerShape(16.dp)
    val stackValue = infoKey != null || stackRowValue(valueText, 100.dp)

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .velaFocusBorder(shape = shape, idleBorderColor = Color.Transparent, idleWidth = 0.dp)
            .springPress(onClick = onClick)
            .heightIn(min = 56.dp)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            TideRowIcon(iconRes)
            RowLabels(title, subtitle, Modifier.weight(1f), valueText.takeIf { stackValue }, accentValue)
            if (infoKey != null && helpText != null && onToggleInfo != null) {
                Icon(
                    painter = painterResource(R.drawable.ic_vela_help),
                    contentDescription = stringResource(R.string.tide_help, title),
                    tint = if (expandedInfoKey == infoKey) palette.primary else palette.textMuted,
                    modifier = Modifier
                        .size(48.dp)
                        .velaFocusBorder(RoundedCornerShape(6.dp), Color.Transparent, 0.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .clickable(role = Role.Button) {
                            VelaHaptics.playTick(context)
                            onToggleInfo(infoKey)
                        }
                        .padding(14.dp),
                )
            }
            if (!stackValue && !valueText.isNullOrBlank()) RowValue(valueText, accentValue, 100.dp)
            if (trailingChevron) {
                Spacer(Modifier.width(6.dp))
                Icon(
                    painter = painterResource(R.drawable.ic_vela_chevron),
                    contentDescription = null,
                    tint = palette.textMuted,
                    modifier = Modifier
                        .size(16.dp)
                        .graphicsLayer { rotationZ = -90f },
                )
            }
        }
        if (infoKey != null && helpText != null) {
            MirrlyInlineHint(visible = expandedInfoKey == infoKey, text = helpText)
        }
    }
}

@Composable
fun MirrlyExpandableEditorRow(
    @DrawableRes iconRes: Int,
    title: String,
    summaryValue: String,
    initialValue: String,
    placeholder: String,
    onSave: (String) -> Unit,
    infoKey: String? = null,
    expandedInfoKey: String? = null,
    onToggleInfo: ((String) -> Unit)? = null,
    helpText: String? = null,
    validationError: (String) -> String? = { null },
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    var isExpanded by remember { mutableStateOf(false) }
    var draft by remember(initialValue) { mutableStateOf(initialValue) }
    var attempted by remember(initialValue, isExpanded) { mutableStateOf(false) }
    val error = if (attempted) validationError(draft) else null
    LaunchedEffect(isExpanded, initialValue) {
        if (!isExpanded) draft = initialValue
    }
    val chevronRot by animateFloatAsState(
        targetValue = if (isExpanded) 180f else 0f,
        animationSpec = tween(180),
        label = "chevron",
    )

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 8.dp),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .velaFocusBorder(RoundedCornerShape(8.dp), Color.Transparent, 0.dp)
                .clip(RoundedCornerShape(8.dp))
                .clickable {
                    VelaHaptics.playTick(context)
                    isExpanded = !isExpanded
                }
                .heightIn(min = 48.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            TideRowIcon(iconRes)
            RowLabels(title, summaryValue, Modifier.weight(1f))
            if (infoKey != null && helpText != null && onToggleInfo != null) {
                Icon(
                    painter = painterResource(R.drawable.ic_vela_help),
                    contentDescription = stringResource(R.string.tide_help, title),
                    tint = if (expandedInfoKey == infoKey) palette.primary else palette.textMuted,
                    modifier = Modifier
                        .size(48.dp)
                        .velaFocusBorder(RoundedCornerShape(6.dp), Color.Transparent, 0.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .clickable(role = Role.Button) {
                            VelaHaptics.playTick(context)
                            onToggleInfo(infoKey)
                        }
                        .padding(14.dp),
                )
            }
            Spacer(Modifier.width(6.dp))
            Icon(
                painter = painterResource(R.drawable.ic_vela_chevron),
                contentDescription = null,
                tint = palette.textMuted,
                modifier = Modifier
                    .size(18.dp)
                    .graphicsLayer { rotationZ = chevronRot },
            )
        }

        if (infoKey != null && helpText != null) {
            MirrlyInlineHint(visible = expandedInfoKey == infoKey, text = helpText)
        }

        AnimatedVisibility(
            visible = isExpanded,
            enter = expandVertically(tween(200, easing = FastOutSlowInEasing)) + fadeIn(tween(150)),
            exit = shrinkVertically(tween(160, easing = FastOutSlowInEasing)) + fadeOut(tween(110)),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = draft,
                    onValueChange = { draft = it },
                    isError = error != null,
                    supportingText = error?.let { message -> { Text(message, color = palette.danger) } },
                    placeholder = {
                        Text(placeholder, fontSize = 13.sp, color = palette.textMuted)
                    },
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedTextColor = palette.textPrimary,
                        unfocusedTextColor = palette.textPrimary,
                        focusedBorderColor = palette.primary,
                        unfocusedBorderColor = palette.border,
                        cursorColor = palette.primary,
                        focusedContainerColor = Color.Transparent,
                        unfocusedContainerColor = Color.Transparent,
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                ) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_save),
                        active = true,
                        onClick = {
                            attempted = true
                            if (validationError(draft) == null) {
                                onSave(draft)
                                isExpanded = false
                            }
                        },
                    )
                }
            }
        }
    }
}

@Composable
fun MirrlyOutlinePill(
    label: String,
    active: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    accentColor: Color = LocalVelaPalette.current.primary,
    enabled: Boolean = true,
    maxLines: Int = 1,
) {
    val palette = LocalVelaPalette.current
    val shape = RoundedCornerShape(15.dp)
    val bg = if (active && enabled) accentColor.copy(alpha = .13f) else palette.textMuted.copy(alpha = .09f)
    val textColor = if (active) accentColor else palette.textPrimary

    Surface(
        shape = shape,
        color = bg,
        modifier = modifier
            .velaFocusBorder(shape, Color.Transparent, 0.dp)
            .springPress(enabled = enabled, onClick = onClick),
    ) {
        Text(
            text = label,
            color = if (enabled) textColor else palette.textMuted,
            fontSize = 14.sp,
            lineHeight = 19.sp,
            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
            maxLines = maxLines,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.heightIn(min = 48.dp).wrapContentHeight().padding(horizontal = 13.dp, vertical = 8.dp),
        )
    }
}

/**
 * 2-tap inline confirmation pill eliminating modal confirmation popups (`minimal-ui-architecture` Law 6).
 */
@Composable
fun MirrlyTwoTapDangerButton(
    idleLabel: String,
    confirmLabel: String,
    onConfirm: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = LocalVelaPalette.current
    var armed by remember { mutableStateOf(false) }
    val shape = RoundedCornerShape(15.dp)
    val border = if (armed) palette.danger else palette.border
    val bg = if (armed) palette.danger.copy(alpha = 0.12f) else Color.Transparent
    val fg = if (armed) palette.danger else palette.textMuted

    Surface(
        shape = shape,
        color = bg,
        modifier = modifier
            .velaFocusBorder(shape = shape, idleBorderColor = border, idleWidth = 1.dp)
            .springPress {
                if (armed) {
                    armed = false
                    onConfirm()
                } else {
                    armed = true
                }
            },
    ) {
        Text(
            text = if (armed) confirmLabel else idleLabel,
            color = fg,
            fontSize = 14.sp,
            fontWeight = FontWeight.Medium,
            lineHeight = 19.sp,
            modifier = Modifier.heightIn(min = 48.dp).wrapContentHeight().padding(horizontal = 13.dp, vertical = 8.dp),
        )
    }
}

// The list owns vertical gestures, including a fling at its top edge.
@Composable
fun MirrlyBottomSheet(
    visible: Boolean,
    onDismiss: () -> Unit,
    title: String,
    headerClose: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    if (!visible) return
    val palette = LocalVelaPalette.current
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        Box(Modifier.fillMaxSize().imePadding(), contentAlignment = Alignment.BottomCenter) {
            // Keep the outside tap and accessibility action, but never focus
            // the invisible dismiss target with a remote.
            Box(Modifier.matchParentSize().focusProperties { canFocus = false }.clickable(
                interactionSource = remember { androidx.compose.foundation.interaction.MutableInteractionSource() },
                indication = null, onClick = onDismiss,
                onClickLabel = stringResource(R.string.action_close),
            ))
            Surface(
                modifier = Modifier.statusBarsPadding().widthIn(max = 640.dp).fillMaxWidth(),
                color = palette.sheetSurface.copy(alpha = 1f),
                shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
            ) {
                Column(
                    Modifier.navigationBarsPadding().padding(horizontal = 18.dp).padding(bottom = 16.dp),
                ) {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = title, color = palette.textPrimary, fontSize = 19.sp, lineHeight = 24.sp,
                            fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f).padding(vertical = 12.dp),
                        )
                        if (headerClose) TextButton(onClick = onDismiss) {
                            Text(stringResource(R.string.action_close), color = palette.primary)
                        }
                    }
                    content()
                }
            }
        }
    }
}
