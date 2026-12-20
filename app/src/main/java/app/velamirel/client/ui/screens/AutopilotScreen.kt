package app.velamirel.client.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyActionRow
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyGroupHeader
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.MirrlySwitchRow
import app.velamirel.client.ui.mirrly.MirrlyTwoTapDangerButton
import app.velamirel.client.ui.mirrly.adaptiveMaxWidth
import app.velamirel.client.ui.mirrly.fadingEdges
import app.velamirel.client.ui.mirrly.springPress
import app.velamirel.client.ui.mirrly.velaFocusBorder

@Composable
fun AutopilotScreen(
    autopilotState: AutopilotUiState,
    currentMode: TunnelRoutingMode,
    currentManualPreset: DpiPreset,
    engineActive: Boolean,
    vpnActive: Boolean,
    autopilotWarpFallback: Boolean = true,
    manualStrategyActive: Boolean = false,
    manualStrategyName: String = "",
    onOpenStrategyStudio: () -> Unit = {},
    onOpenSynthesizedInStudio: (name: String, args: String) -> Unit = { _, _ -> },
    onCopyText: (String, String) -> Unit = { _, _ -> },
    onSetEnabled: (Boolean) -> Unit,
    onRescanNow: () -> Unit,
    onClearCache: () -> Unit,
    onSelectManualPreset: (DpiPreset) -> Unit,
    onSwitchToWarp: () -> Unit,
    onOpenNetworkTest: () -> Unit = {},
) {
    val palette = LocalVelaPalette.current
    var expandedInfoKey by rememberSaveable { mutableStateOf<String?>(null) }
    val toggleInfo: (String) -> Unit = { key ->
        expandedInfoKey = if (expandedInfoKey == key) null else key
    }

    val snap = autopilotState.snapshot
    val showRescue = autopilotState.enabled &&
        autopilotWarpFallback &&
        vpnActive &&
        snap.recommendWarp &&
        currentMode != TunnelRoutingMode.FULL_WARP_MASQUE &&
        currentMode != TunnelRoutingMode.FULL_WARP_AWG

    Column(
        modifier = Modifier
            .fillMaxSize()
            .adaptiveMaxWidth()
            .fadingEdges(topFadeHeight = 10.dp, bottomFadeHeight = 28.dp)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        Text(
            text = stringResource(R.string.autopilot_screen_title),
            color = palette.textPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold,
        )

        // Group 1: Autopilot Control & Memory
        Column(modifier = Modifier.fillMaxWidth()) {
            MirrlyGroupHeader(title = stringResource(R.string.section_control))
            MirrlyGroupCard {
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_autopilot,
                    title = stringResource(R.string.autopilot_card_title),
                    checked = autopilotState.enabled,
                    onCheckedChange = onSetEnabled,
                    infoKey = "ap_main",
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = toggleInfo,
                    helpText = stringResource(R.string.help_autopilot_toggle),
                )

                MirrlyHairlineDivider()

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.label_cached_strategies),
                        color = palette.textPrimary,
                        fontSize = 14.sp,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        text = "${snap.cachedTriplets}",
                        color = palette.primary,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                    )
                }

                MirrlyHairlineDivider()

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    val canProbe = autopilotState.enabled &&
                        engineActive &&
                        (!vpnActive || (currentMode != TunnelRoutingMode.FULL_WARP_MASQUE && currentMode != TunnelRoutingMode.FULL_WARP_AWG))
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_rescan_autopilot),
                        active = canProbe,
                        enabled = canProbe,
                        onClick = onRescanNow,
                    )
                    MirrlyTwoTapDangerButton(
                        idleLabel = stringResource(R.string.action_reset_cache),
                        confirmLabel = stringResource(R.string.action_reset_cache_confirm),
                        onConfirm = onClearCache,
                    )
                }

                MirrlyHairlineDivider()

                    MirrlyActionRow(
                    iconRes = R.drawable.ic_vela_dpi,
                    title = stringResource(R.string.studio_title),
                    valueText = if (manualStrategyActive) {
                        manualStrategyName.ifBlank { stringResource(R.string.studio_custom_short) }
                    } else {
                        stringResource(R.string.value_open)
                    },
                    accentValue = manualStrategyActive,
                    trailingChevron = true,
                    onClick = onOpenStrategyStudio,
                )
                MirrlyHairlineDivider()
                MirrlyActionRow(
                    iconRes = R.drawable.ic_vela_diagnostics,
                    title = stringResource(R.string.network_test_title),
                    valueText = stringResource(R.string.action_network_test),
                    accentValue = true,
                    trailingChevron = true,
                    onClick = onOpenNetworkTest,
                )
            }
        }

        // Group 2: Channel Diagnosis & Verified Telemetry
        Column(modifier = Modifier.fillMaxWidth()) {
            MirrlyGroupHeader(title = stringResource(R.string.section_diagnosis))
            MirrlyGroupCard {
                val (diagTitle, diagDetail, diagTint) = resolveHumanDiagnosis(
                    enabled = autopilotState.enabled,
                    engineActive = engineActive,
                    state = snap.state,
                    diagnosis = snap.diagnosis,
                    palettePrimary = palette.primary,
                    paletteWarning = palette.warning,
                    paletteDanger = palette.danger,
                    paletteMuted = palette.textMuted,
                )

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = diagTitle,
                        color = diagTint,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = diagDetail,
                        color = palette.textMuted,
                        fontSize = 12.5.sp,
                        lineHeight = 17.sp,
                    )
                    if (snap.state == "probing") {
                        Spacer(Modifier.height(4.dp))
                        LinearProgressIndicator(
                            color = palette.primary,
                            trackColor = palette.border,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(3.dp),
                        )
                    }
                    if (showRescue) {
                        Spacer(Modifier.height(4.dp))
                        MirrlyOutlinePill(
                            label = stringResource(R.string.action_switch_to_warp),
                            active = true,
                            accentColor = palette.warning,
                            onClick = onSwitchToWarp,
                        )
                    }
                }

                MirrlyHairlineDivider()

                MetricRow(
                    label = stringResource(R.string.metric_active_profile),
                    value = localizedPresetName(snap.activePresetCode),
                    highlight = autopilotState.enabled && snap.state == "active",
                )
                MirrlyHairlineDivider()
                MetricRow(
                    label = stringResource(R.string.metric_strategy_genome),
                    value = if (manualStrategyActive) {
                        manualStrategyName.ifBlank { stringResource(R.string.studio_custom_short) }
                    } else {
                        mapHumanStrategyLabel(snap.activeLabel)
                    },
                    highlight = manualStrategyActive,
                )
                MirrlyHairlineDivider()
                MetricRow(
                    label = stringResource(R.string.metric_source),
                    value = stringResource(if (snap.fromCache) R.string.source_cache else R.string.source_live),
                    highlight = false,
                )
                if (snap.handshakeMs > 0) {
                    MirrlyHairlineDivider()
                    MetricRow(
                        label = stringResource(R.string.metric_handshake),
                        value = "${snap.handshakeMs} ms",
                        highlight = false,
                    )
                }
                if (snap.mutationsCount > 0) {
                    MirrlyHairlineDivider()
                    MetricRow(
                        label = stringResource(R.string.metric_mutations),
                        value = "${snap.mutationsCount}",
                        highlight = true,
                    )
                }
                if (snap.tspuProfile.isNotBlank()) {
                    MirrlyHairlineDivider()
                    MetricRow(
                        label = stringResource(R.string.metric_tspu_profile),
                        value = formatHumanTspuProfile(snap.tspuProfile),
                        highlight = snap.tspuProfile.contains("pq_ok"),
                    )
                }
                if (snap.synthesizedArgs.isNotBlank() && !manualStrategyActive) {
                    MirrlyHairlineDivider()
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.metric_synthesized_dsl),
                            color = palette.textMuted,
                            fontSize = 12.sp,
                        )
                        Text(
                            text = snap.synthesizedArgs,
                            color = palette.textPrimary,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            lineHeight = 15.sp,
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                        ) {
                            MirrlyOutlinePill(
                                label = stringResource(R.string.studio_copy),
                                active = false,
                                onClick = {
                                    onCopyText("VelaMirel Autopilot Strategy", snap.synthesizedArgs)
                                },
                            )
                            val synthName = stringResource(R.string.autopilot_synth_name)
                            MirrlyOutlinePill(
                                label = stringResource(R.string.action_edit_in_studio),
                                active = true,
                                onClick = {
                                    onOpenSynthesizedInStudio(synthName, snap.synthesizedArgs)
                                },
                            )
                        }
                    }
                }
            }
        }

        // Group 3: Single Authority Q2 -> Manual DPI Preset picker visible ONLY when Auto-Pilot is OFF
        AnimatedVisibility(
            visible = !autopilotState.enabled,
            enter = expandVertically() + fadeIn(),
            exit = shrinkVertically() + fadeOut(),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                MirrlyGroupHeader(title = stringResource(R.string.section_manual_preset))
                MirrlyGroupCard {
                    DpiPreset.entries.forEachIndexed { idx, preset ->
                        if (idx > 0) MirrlyHairlineDivider()
                        val selected = preset == currentManualPreset
                        val rowShape = RoundedCornerShape(10.dp)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .velaFocusBorder(rowShape, Color.Transparent, 0.dp)
                                .springPress { onSelectManualPreset(preset) }
                                .padding(horizontal = 14.dp, vertical = 13.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioOutlineIndicator(
                                selected = selected,
                                activeColor = palette.primary,
                                idleColor = palette.border,
                            )
                            Spacer(Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = localizedPresetName(preset.code),
                                    color = if (selected) palette.primary else palette.textPrimary,
                                    fontSize = 14.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                )
                                Text(
                                    text = localizedPresetDesc(preset),
                                    color = palette.textMuted,
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MetricRow(
    label: String,
    value: String,
    highlight: Boolean,
) {
    val palette = LocalVelaPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            color = palette.textMuted,
            fontSize = 13.sp,
            modifier = Modifier
                .weight(1f)
                .padding(end = 8.dp),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Text(
            text = value,
            color = if (highlight) palette.primary else palette.textPrimary,
            fontSize = 12.5.sp,
            fontFamily = FontFamily.Monospace,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun RadioOutlineIndicator(
    selected: Boolean,
    activeColor: Color,
    idleColor: Color,
) {
    Canvas(modifier = Modifier.size(18.dp)) {
        val r = size.minDimension * 0.44f
        drawCircle(
            color = if (selected) activeColor else idleColor,
            radius = r,
            style = Stroke(width = 1.6.dp.toPx()),
        )
        if (selected) {
            drawCircle(
                color = activeColor,
                radius = r * 0.48f,
            )
        }
    }
}

@Composable
private fun resolveHumanDiagnosis(
    enabled: Boolean,
    engineActive: Boolean,
    state: String,
    diagnosis: String,
    palettePrimary: Color,
    paletteWarning: Color,
    paletteDanger: Color,
    paletteMuted: Color,
): Triple<String, String, Color> {
    if (!enabled) {
        return Triple(
            stringResource(R.string.diag_manual_title),
            stringResource(R.string.diag_manual_desc),
            paletteMuted,
        )
    }
    if (!engineActive || state == "idle") {
        return Triple(
            stringResource(R.string.diag_idle_title),
            stringResource(R.string.diag_idle_desc),
            paletteMuted,
        )
    }
    return when {
        state == "probing" || diagnosis == "probing" -> Triple(
            stringResource(R.string.diag_probing_title),
            stringResource(R.string.diag_probing_desc),
            palettePrimary,
        )
        diagnosis == "tspu_throttled_16kb" -> Triple(
            stringResource(R.string.diag_16kb_title),
            stringResource(R.string.diag_16kb_desc),
            paletteWarning,
        )
        diagnosis == "regional_whitelist" -> Triple(
            stringResource(R.string.diag_whitelist_title),
            stringResource(R.string.diag_whitelist_desc),
            paletteWarning,
        )
        diagnosis == "tspu_hard_block" || state == "warp_recommended" -> Triple(
            stringResource(R.string.diag_blocked_title),
            stringResource(R.string.diag_blocked_desc),
            paletteWarning,
        )
        diagnosis == "offline" || state == "offline" -> Triple(
            stringResource(R.string.diag_offline_title),
            stringResource(R.string.diag_offline_desc),
            paletteDanger,
        )
        else -> Triple(
            stringResource(R.string.diag_ok_title),
            stringResource(R.string.diag_ok_desc),
            palettePrimary,
        )
    }
}

@Composable
private fun localizedPresetName(code: Int): String = stringResource(
    when (code) {
        DpiPreset.MOBILE_LTE.code -> R.string.preset_mobile_lte
        DpiPreset.HOME_ISP.code -> R.string.preset_home_isp
        DpiPreset.AGGRESSIVE_16KB.code -> R.string.preset_aggressive_16kb
        else -> R.string.preset_auto_balanced
    }
)

@Composable
private fun localizedPresetDesc(preset: DpiPreset): String = stringResource(
    when (preset) {
        DpiPreset.AUTO_BALANCED -> R.string.preset_desc_auto
        DpiPreset.MOBILE_LTE -> R.string.preset_desc_mobile
        DpiPreset.HOME_ISP -> R.string.preset_desc_home
        DpiPreset.AGGRESSIVE_16KB -> R.string.preset_desc_16kb
    }
)

@Composable
private fun mapHumanStrategyLabel(raw: String): String = when {
    raw.isBlank() -> stringResource(R.string.strategy_default_label)
    raw.contains("16kb", ignoreCase = true) -> stringResource(R.string.strategy_anti16kb)
    raw.contains("hostfake", ignoreCase = true) -> stringResource(R.string.strategy_hostfake)
    raw.contains("disorder", ignoreCase = true) -> stringResource(R.string.strategy_disorder)
    raw.contains("oob", ignoreCase = true) -> stringResource(R.string.strategy_oob)
    raw.contains("learned", ignoreCase = true) -> stringResource(R.string.strategy_mutated)
    else -> stringResource(R.string.strategy_multisplit)
}

@Composable
private fun formatHumanTspuProfile(raw: String): String {
    if (raw.isBlank()) return "-"
    return raw.split('|')
        .filter { it.isNotBlank() }
        .joinToString(" · ") { tag ->
            when (tag) {
                "pq_ok" -> "PQ-TLS OK"
                "16kb_shaper" -> "16KB"
                "sni_blackhole" -> "Blackhole"
                "sni_rst" -> "RST"
                "zero_eof" -> "0-EOF"
                "tls_alert" -> "Alert"
                "http_redirect" -> "302"
                "clean_split" -> "Split"
                "disorder" -> "Disorder"
                "chameleon" -> "Chameleon"
                "disoob" -> "DisOOB"
                "smartdns_proxy" -> "SmartDNS"
                "cache_hit" -> "Cache"
                else -> tag
            }
        }
}
