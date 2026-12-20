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
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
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
        text = title.uppercase(),
        fontSize = 11.sp,
        fontWeight = FontWeight.Bold,
        letterSpacing = 1.1.sp,
        color = palette.textMuted,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
        modifier = modifier.padding(start = 4.dp, bottom = 6.dp),
    )
}

@Composable
fun MirrlyGroupCard(
    modifier: Modifier = Modifier,
    borderColor: Color = LocalVelaPalette.current.border,
    content: @Composable ColumnScope.() -> Unit,
) {
    val shape = RoundedCornerShape(16.dp)
    Surface(
        shape = shape,
        color = LocalVelaPalette.current.sheetSurface.copy(
            alpha = if (LocalVelaPalette.current.isLight) 0.85f else 0.52f,
        ),
        border = BorderStroke(1.dp, borderColor),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(content = content)
    }
}

@Composable
fun MirrlyHairlineDivider(modifier: Modifier = Modifier) {
    val palette = LocalVelaPalette.current
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(palette.border.copy(alpha = 0.6f))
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
            fontSize = 12.sp,
            lineHeight = 16.sp,
            modifier = Modifier.padding(top = 6.dp),
        )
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
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    val tint = if (checked) palette.primary else palette.textMuted

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 11.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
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
                                .padding(vertical = 2.dp, horizontal = 2.dp)
                        } else {
                            Modifier
                        }
                    ),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    painter = painterResource(iconRes),
                    contentDescription = null,
                    tint = tint,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = title,
                        color = palette.textPrimary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (!subtitle.isNullOrBlank()) {
                        Text(
                            text = subtitle,
                            color = palette.textMuted,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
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
                onCheckedChange = { next ->
                    VelaHaptics.playTick(context)
                    onCheckedChange(next)
                },
                colors = SwitchDefaults.colors(
                    checkedThumbColor = palette.onPrimary,
                    checkedTrackColor = palette.primary,
                    uncheckedThumbColor = palette.textMuted,
                    uncheckedTrackColor = Color.Transparent,
                    uncheckedBorderColor = palette.border,
                ),
            )
        }
        if (infoKey != null && helpText != null) {
            MirrlyInlineHint(visible = expandedInfoKey == infoKey, text = helpText)
        }
    }
}

@Composable
fun MirrlyInfoRow(
    @DrawableRes iconRes: Int,
    title: String,
    valueText: String,
    accentValue: Boolean = false,
) {
    val palette = LocalVelaPalette.current
    val stackVertically = valueText.length > 14
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            painter = painterResource(iconRes),
            contentDescription = null,
            tint = if (accentValue) palette.primary else palette.textMuted,
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(12.dp))
        if (stackVertically) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(
                    text = title,
                    color = palette.textPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = valueText,
                    color = if (accentValue) palette.primary else palette.textMuted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        } else {
            Text(
                text = title,
                color = palette.textPrimary,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = valueText,
                color = if (accentValue) palette.primary else palette.textMuted,
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.widthIn(max = 136.dp),
            )
        }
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
    val shape = RoundedCornerShape(10.dp)

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .velaFocusBorder(shape = shape, idleBorderColor = Color.Transparent, idleWidth = 0.dp)
            .springPress(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = null,
                tint = if (accentValue) palette.primary else palette.textMuted,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(12.dp))
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(
                    text = title,
                    color = palette.textPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                if (!subtitle.isNullOrBlank()) {
                    Text(
                        text = subtitle,
                        color = if (accentValue) palette.primary else palette.textMuted,
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            if (infoKey != null && helpText != null && onToggleInfo != null) {
                Icon(
                    painter = painterResource(R.drawable.ic_vela_help),
                    contentDescription = null,
                    tint = if (expandedInfoKey == infoKey) palette.primary else palette.textMuted,
                    modifier = Modifier
                        .size(26.dp)
                        .velaFocusBorder(RoundedCornerShape(6.dp), Color.Transparent, 0.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .clickable {
                            VelaHaptics.playTick(context)
                            onToggleInfo(infoKey)
                        }
                        .padding(4.dp),
                )
            }
            if (!valueText.isNullOrBlank()) {
                Spacer(Modifier.width(8.dp))
                Text(
                    text = valueText,
                    color = if (accentValue) palette.primary else palette.textMuted,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.widthIn(max = 112.dp),
                )
            }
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
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    var isExpanded by remember { mutableStateOf(false) }
    var draft by remember(initialValue) { mutableStateOf(initialValue) }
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
            .padding(horizontal = 14.dp, vertical = 11.dp),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .velaFocusBorder(RoundedCornerShape(8.dp), Color.Transparent, 0.dp)
                .clip(RoundedCornerShape(8.dp))
                .clickable {
                    VelaHaptics.playTick(context)
                    isExpanded = !isExpanded
                },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = null,
                tint = palette.primary,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    color = palette.textPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = summaryValue,
                    color = palette.textMuted,
                    fontSize = 12.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (infoKey != null && helpText != null && onToggleInfo != null) {
                Icon(
                    painter = painterResource(R.drawable.ic_vela_help),
                    contentDescription = null,
                    tint = if (expandedInfoKey == infoKey) palette.primary else palette.textMuted,
                    modifier = Modifier
                        .size(26.dp)
                        .velaFocusBorder(RoundedCornerShape(6.dp), Color.Transparent, 0.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .clickable {
                            VelaHaptics.playTick(context)
                            onToggleInfo(infoKey)
                        }
                        .padding(4.dp),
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
            // Flat anti-Matryoshka interior: directly on surface without inner bordered card
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = draft,
                    onValueChange = { draft = it },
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
                            onSave(draft)
                            isExpanded = false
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
) {
    val palette = LocalVelaPalette.current
    val shape = RoundedCornerShape(12.dp)
    val border = if (active) accentColor else palette.border
    val bg = if (active) accentColor.copy(alpha = 0.12f) else Color.Transparent
    val textColor = if (active) accentColor else palette.textPrimary

    Surface(
        shape = shape,
        color = bg,
        modifier = modifier
            .velaFocusBorder(shape = shape, idleBorderColor = border, idleWidth = 1.dp)
            .springPress(enabled = enabled, onClick = onClick),
    ) {
        Text(
            text = label,
            color = if (enabled) textColor else palette.textMuted,
            fontSize = 13.sp,
            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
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
    val shape = RoundedCornerShape(12.dp)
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
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
        )
    }
}

/**
 * Zero-Popup modal bottom sheet (`mirrly-ui` Dogma 2): translucent blurred surface, no outer frame border.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MirrlyBottomSheet(
    visible: Boolean,
    onDismiss: () -> Unit,
    title: String,
    content: @Composable ColumnScope.() -> Unit,
) {
    if (!visible) return
    val palette = LocalVelaPalette.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = palette.sheetSurface,
        scrimColor = palette.sheetScrim,
        shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
        tonalElevation = 0.dp,
        dragHandle = {
            Box(
                modifier = Modifier
                    .padding(vertical = 12.dp)
                    .width(38.dp)
                    .height(4.dp)
                    .clip(RoundedCornerShape(2.dp))
                    .background(palette.border),
            )
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .imePadding()
                .padding(horizontal = 18.dp)
                .padding(bottom = 16.dp),
        ) {
            Text(
                text = title,
                color = palette.textPrimary,
                fontSize = 17.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(bottom = 12.dp),
            )
            content()
        }
    }
}
