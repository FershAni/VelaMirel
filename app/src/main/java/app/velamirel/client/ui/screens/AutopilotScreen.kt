package app.velamirel.client.ui.screens

import android.os.SystemClock
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.autopilot.RescanBlockReason
import app.velamirel.client.autopilot.VelaAutopilotController
import app.velamirel.client.autopilot.hasCurrentStrategy
import app.velamirel.client.autopilot.rescanBlockReason
import app.velamirel.client.core.AutopilotDecision
import app.velamirel.client.core.AutopilotHealth
import app.velamirel.client.core.AutopilotStatusSnapshot
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.forNetworkOwner
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyActionRow
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyGroupHeader
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.MirrlySwitchRow
import app.velamirel.client.ui.mirrly.MirrlyTwoTapDangerButton
import app.velamirel.client.ui.mirrly.velaFocusBorder
import app.velamirel.client.vpn.PhysicalNetworkTracker
import app.velamirel.client.vpn.VelaVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

@Composable
private fun currentEvidence(state: AutopilotUiState, vpnActive: Boolean): AutopilotStatusSnapshot {
    val liveKey = if (vpnActive) {
        VelaVpnService.currentNetworkContext().second
    } else {
        // Standalone SOCKS has no VPN tracker. Resolve once per session/link, off the UI thread.
        val context = LocalContext.current.applicationContext
        key(state.sessionId, PhysicalNetworkTracker.currentGeneration()) {
            val standaloneKey by produceState<String?>(null) {
                value = withContext(Dispatchers.IO) {
                    runCatching { NetworkModeProbe.physical(context)?.second?.networkKey }.getOrNull()
                }
            }
            standaloneKey
        }
    }
    return state.forNetworkOwner(liveKey, vpnActive).snapshot
}

private val AutopilotDecision.messageId: Int
    get() = when (this) {
        AutopilotDecision.ADJUSTED_HANDSHAKES -> R.string.ap_adjusted_handshakes
        AutopilotDecision.ADJUSTED_DATA -> R.string.ap_adjusted_data
        AutopilotDecision.RESTORED -> R.string.ap_restored
        AutopilotDecision.CONFIRMED -> R.string.ap_confirmed
        AutopilotDecision.KEPT -> R.string.ap_kept
        AutopilotDecision.RECOVERED -> R.string.ap_recovered
        AutopilotDecision.SELECTED -> R.string.ap_selected
    }

private val AutopilotHealth.messageId: Int
    get() = when (this) {
        AutopilotHealth.DATA_OK -> R.string.ap_health_data_ok
        AutopilotHealth.CONNECT_TIMEOUT -> R.string.ap_health_connect_timeout
        AutopilotHealth.HANDSHAKE_ERRORS -> R.string.ap_health_handshake_errors
        AutopilotHealth.DATA_STALLS -> R.string.ap_health_data_stalls
        AutopilotHealth.MIXED -> R.string.ap_health_mixed
        AutopilotHealth.INSUFFICIENT -> R.string.ap_health_insufficient
    }

@Composable
internal fun VideoTcpEvidence(snapshot: AutopilotStatusSnapshot) {
    val sample = snapshot.videoObservation
    var expired by remember(sample) { mutableStateOf(false) }
    val remaining = sample?.remainingMs(SystemClock.elapsedRealtime()) ?: 0L
    if (sample != null && !expired && remaining > 0) {
        LaunchedEffect(sample) {
            delay(sample.remainingMs(SystemClock.elapsedRealtime()))
            expired = true
        }
    }
    val text = when {
        !snapshot.videoTcpSeen -> stringResource(R.string.diag_video_pending)
        sample == null || expired || remaining == 0L -> stringResource(R.string.diag_video_seen)
        else -> {
            val volume = when {
                sample.bytes >= 1_048_576 -> stringResource(R.string.diag_video_mib, sample.bytes / 1_048_576.0)
                sample.bytes >= 1024 -> stringResource(R.string.diag_video_kib, sample.bytes / 1024.0)
                else -> stringResource(R.string.diag_video_bytes, sample.bytes)
            }
            val summary = stringResource(R.string.diag_video_window, volume, sample.activeSeconds, sample.ageMs)
            val gap = if (sample.gapSeconds > 0) stringResource(R.string.diag_video_gap, sample.gapSeconds) else null
            listOfNotNull(summary, gap, stringResource(R.string.diag_video_unverified)).joinToString("\n")
        }
    }
    Text(text, color = LocalVelaPalette.current.textMuted, fontSize = 14.sp, lineHeight = 20.sp)
}

@OptIn(ExperimentalLayoutApi::class)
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
    onSwitchToAutomatic: () -> Unit,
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

    val blockReason = rescanBlockReason(
        vpnActive = vpnActive,
        engineActive = engineActive,
        mode = currentMode,
        manualStrategyActive = manualStrategyActive,
        autopilotEnabled = autopilotState.enabled,
    )
    val blockReasonRes = when (blockReason) {
        RescanBlockReason.FULL_WARP -> R.string.rescan_full_warp
        RescanBlockReason.ENGINE_INACTIVE -> R.string.diag_idle_desc
        RescanBlockReason.MANUAL_STRATEGY -> R.string.rescan_manual_strategy
        RescanBlockReason.AUTOPILOT_DISABLED -> R.string.diag_manual_desc
        null -> null
    }
    LaunchedEffect(blockReason) {
        blockReason?.let(VelaAutopilotController::reportRescanAvailability)
    }
    val offline = if (blockReason == null) {
        VelaAutopilotController.currentOwnerLink(vpnActive)
            ?.offlineStatus(autopilotState.snapshot.cachedTriplets)
    } else null
    val snap = if (blockReason == null) {
        offline ?: currentEvidence(autopilotState, vpnActive)
    } else {
        autopilotState.forNetworkOwner(null, vpnActive).snapshot
    }
    val showRescue = blockReason == null &&
        autopilotWarpFallback &&
        vpnActive &&
        snap.state == "warp_recommended" &&
        snap.recommendWarp
    val decision = snap.takeIf { it.state == "active" }?.decision
    val runtimeHealth = snap.takeIf { it.state == "active" || it.state == "warp_recommended" }?.health

    val (diagTitle, diagDetail, diagTint) = resolveHumanDiagnosis(
        blockReason, snap.state, snap.diagnosis, palette.primary, palette.warning, palette.danger, palette.textMuted,
    )
    val explanation = blockReasonRes?.let { stringResource(it) }
        ?: decision?.let { stringResource(it.messageId) } ?: diagDetail
    val canRescan = blockReason == null && offline == null
    val showVideo = blockReason == null && vpnActive && snap.state == "active"
    val hasQuality = snap.hasActiveHistory || runtimeHealth != null || showVideo
    val hasStrategy = snap.hasCurrentStrategy(blockReason)
    val showEvidence = hasStrategy || hasQuality ||
        blockReason == RescanBlockReason.MANUAL_STRATEGY ||
        (blockReason == null && snap.state == "warp_recommended" && snap.tspuProfile.isNotBlank())

    val status: @Composable ColumnScope.() -> Unit = {

        MirrlyGroupCard(Modifier.padding(horizontal = 16.dp).padding(top = 16.dp)) {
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
            Column(
                Modifier.fillMaxWidth().padding(start = 12.dp, end = 12.dp, bottom = 12.dp)
                    .background(diagTint.copy(alpha = .08f), RoundedCornerShape(16.dp))
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(9.dp).background(diagTint, CircleShape))
                    Spacer(Modifier.width(9.dp))
                    Text(diagTitle, color = palette.textPrimary, fontSize = 19.sp,
                        lineHeight = 24.sp, fontWeight = FontWeight.SemiBold)
                }
                if (explanation != null) {
                    Text(explanation, color = palette.textMuted, fontSize = 14.sp, lineHeight = 20.sp)
                }
                if (blockReason == null && snap.state == "probing") {
                    LinearProgressIndicator(
                        color = palette.primary, trackColor = palette.border,
                        modifier = Modifier.fillMaxWidth().height(4.dp),
                    )
                }
                FlowRow(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_rescan_autopilot),
                        active = canRescan, enabled = canRescan, maxLines = 2,
                        modifier = Modifier.heightIn(min = 48.dp),
                        onClick = onRescanNow,
                    )
                    if (blockReason == RescanBlockReason.MANUAL_STRATEGY) {
                        MirrlyOutlinePill(
                            label = stringResource(R.string.action_switch_to_automatic),
                            active = true, maxLines = 3,
                            modifier = Modifier.heightIn(min = 48.dp),
                            onClick = onSwitchToAutomatic,
                        )
                    }
                    if (showRescue) {
                        MirrlyOutlinePill(
                            label = stringResource(R.string.action_switch_to_warp),
                            active = true, accentColor = palette.warning, maxLines = 3,
                            modifier = Modifier.heightIn(min = 48.dp),
                            onClick = onSwitchToWarp,
                        )
                    }
                }
            }
        }
    }
    TideSectionLayout(
        title = stringResource(R.string.autopilot_screen_title),
        secondarySpacing = 16.dp,
        primary = status,
    ) {
        AnimatedVisibility(
            modifier = Modifier.padding(horizontal = 16.dp),
            visible = !autopilotState.enabled,
            enter = expandVertically() + fadeIn(),
            exit = shrinkVertically() + fadeOut(),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                MirrlyGroupHeader(title = stringResource(R.string.section_manual_preset))
                MirrlyGroupCard(Modifier.selectableGroup()) {
                    DpiPreset.entries.forEachIndexed { idx, preset ->
                        if (idx > 0) MirrlyHairlineDivider()
                        val selected = preset == currentManualPreset
                        val rowShape = RoundedCornerShape(15.dp)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .velaFocusBorder(rowShape, Color.Transparent, 0.dp)
                                .heightIn(min = 56.dp)
                                .background(if (selected) palette.primary.copy(alpha = .1f) else Color.Transparent, rowShape)
                                .selectable(selected = selected, role = Role.RadioButton) { onSelectManualPreset(preset) }
                                .padding(horizontal = 14.dp, vertical = 13.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioOutlineIndicator(
                                selected = selected,
                                activeColor = palette.primary,
                                idleColor = palette.textMuted,
                            )
                            Spacer(Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = localizedPresetName(preset.code),
                                    color = if (selected) palette.primary else palette.textPrimary,
                                    fontSize = 16.sp, lineHeight = 21.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                )
                                Text(
                                    text = localizedPresetDesc(preset),
                                    color = palette.textMuted,
                                    fontSize = 14.sp, lineHeight = 19.sp,
                                )
                            }
                        }
                    }
                }
            }
        }

        if (showEvidence) Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
            MirrlyGroupHeader(title = stringResource(R.string.section_diagnosis))
            MirrlyGroupCard {
                if (hasQuality) Column(
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (snap.hasActiveHistory) {
                        Text(
                            text = stringResource(
                                if (snap.historyScope == "provider") R.string.ap_quality_network else R.string.ap_quality_connection,
                                snap.historyRating, snap.historySamples, snap.historyFailures,
                            ),
                            color = palette.textPrimary,
                            fontSize = 14.sp,
                            lineHeight = 20.sp,
                        )
                    }
                    runtimeHealth?.let { health ->
                        Text(
                            text = stringResource(health.messageId),
                            color = palette.textMuted,
                            fontSize = 14.sp,
                            lineHeight = 20.sp,
                        )
                    }
                    if (showVideo) VideoTcpEvidence(snap)
                }
                if (!hasStrategy) {
                    if (blockReason == RescanBlockReason.MANUAL_STRATEGY) {
                        if (hasQuality) MirrlyHairlineDivider()
                        MetricRow(
                            label = stringResource(R.string.metric_strategy_genome),
                            value = manualStrategyName.ifBlank { stringResource(R.string.studio_custom_short) },
                            highlight = true,
                        )
                    } else if (blockReason == null && snap.state == "warp_recommended" && snap.tspuProfile.isNotBlank()) {
                        if (hasQuality) MirrlyHairlineDivider()
                        MetricRow(
                            label = stringResource(R.string.metric_tspu_profile),
                            value = formatHumanTspuProfile(snap.tspuProfile),
                            highlight = false,
                        )
                    }
                    return@MirrlyGroupCard
                }
                if (hasQuality) MirrlyHairlineDivider()
                MetricRow(
                    label = stringResource(R.string.metric_active_profile),
                    value = localizedPresetName(snap.activePresetCode),
                    highlight = snap.state == "active",
                )
                MirrlyHairlineDivider()
                MetricRow(
                    label = stringResource(R.string.metric_strategy_genome),
                    value = mapHumanStrategyLabel(snap.activeLabel),
                    highlight = false,
                )
                MirrlyHairlineDivider()
                MetricRow(
                    label = stringResource(R.string.metric_source),
                    value = stringResource(
                        when {
                            decision == AutopilotDecision.RESTORED -> R.string.ap_source_restored
                            decision == AutopilotDecision.ADJUSTED_HANDSHAKES ||
                                decision == AutopilotDecision.CONFIRMED ||
                                decision == AutopilotDecision.ADJUSTED_DATA -> R.string.ap_source_adjusted
                            snap.fromCache -> R.string.source_cache
                            else -> R.string.source_live
                        },
                    ),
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
                if (snap.synthesizedArgs.isNotBlank()) {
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
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            MirrlyOutlinePill(
                                label = stringResource(R.string.studio_copy),
                                active = false,
                                maxLines = 2,
                                modifier = Modifier.heightIn(min = 48.dp),
                                onClick = {
                                    onCopyText("VelaMirel Autopilot Strategy", snap.synthesizedArgs)
                                },
                            )
                            val synthName = stringResource(R.string.autopilot_synth_name)
                            MirrlyOutlinePill(
                                label = stringResource(R.string.action_edit_in_studio),
                                active = true,
                                maxLines = 3,
                                modifier = Modifier.heightIn(min = 48.dp),
                                onClick = {
                                    onOpenSynthesizedInStudio(synthName, snap.synthesizedArgs)
                                },
                            )
                        }
                    }
                }
            }
        }

        Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
            MirrlyGroupHeader(title = stringResource(R.string.tide_auto_tools))
            MirrlyGroupCard {
                MirrlyActionRow(
                    iconRes = R.drawable.ic_vela_diagnostics,
                    title = stringResource(R.string.network_test_title),
                    valueText = stringResource(R.string.action_network_test),
                    accentValue = true,
                    trailingChevron = true,
                    onClick = onOpenNetworkTest,
                )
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
            }
        }

        MirrlyGroupCard(Modifier.padding(horizontal = 16.dp)) {
            FlowRow(
                Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Column(Modifier.widthIn(max = 232.dp).padding(end = 10.dp)
                    .align(Alignment.CenterVertically).semantics(mergeDescendants = true) {}) {
                    Text(stringResource(R.string.label_cached_strategies),
                        color = palette.textMuted, fontSize = 14.sp, lineHeight = 19.sp)
                    Text(snap.cachedTriplets.toString(), color = palette.textPrimary,
                        fontWeight = FontWeight.Bold, fontSize = 20.sp, lineHeight = 25.sp)
                }
                MirrlyTwoTapDangerButton(
                    idleLabel = stringResource(R.string.action_reset_cache),
                    confirmLabel = stringResource(R.string.action_reset_cache_confirm),
                    modifier = Modifier.heightIn(min = 48.dp).align(Alignment.CenterVertically),
                    onConfirm = onClearCache,
                )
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
    Column(
        modifier = Modifier.fillMaxWidth().semantics(mergeDescendants = true) {}
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(label, color = palette.textMuted, fontSize = 13.sp, lineHeight = 18.sp)
        Text(
            value, color = if (highlight) palette.primary else palette.textPrimary,
            fontSize = 15.sp, lineHeight = 20.sp, fontWeight = FontWeight.Medium,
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
    blockReason: RescanBlockReason?,
    state: String,
    diagnosis: String,
    palettePrimary: Color,
    paletteWarning: Color,
    paletteDanger: Color,
    paletteMuted: Color,
): Triple<String, String?, Color> {
    if (blockReason != null) {
        val title = when (blockReason) {
            RescanBlockReason.MANUAL_STRATEGY, RescanBlockReason.AUTOPILOT_DISABLED -> R.string.diag_manual_title
            RescanBlockReason.FULL_WARP, RescanBlockReason.ENGINE_INACTIVE -> R.string.diag_idle_title
        }
        return Triple(stringResource(title), null, paletteMuted)
    }
    if (state == "idle") {
        return Triple(
            stringResource(R.string.diag_idle_title),
            stringResource(R.string.rescan_ready),
            paletteMuted,
        )
    }
    return when {
        state == "probing" || diagnosis == "probing" -> Triple(
            stringResource(R.string.diag_probing_title),
            stringResource(R.string.diag_probing_desc),
            palettePrimary,
        )
        diagnosis == "dns_failed" -> Triple(
            stringResource(R.string.diag_dns_title),
            stringResource(R.string.diag_dns_desc),
            paletteWarning,
        )
        state == "inconclusive" -> Triple(
            stringResource(R.string.diag_incomplete_title),
            stringResource(R.string.diag_incomplete_desc),
            paletteWarning,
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
        state == "active" -> Triple(
            stringResource(R.string.diag_ok_title),
            stringResource(R.string.diag_ok_desc),
            palettePrimary,
        )
        else -> Triple(
            stringResource(R.string.diag_incomplete_title),
            stringResource(R.string.diag_incomplete_desc),
            paletteMuted,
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
    val noReply = stringResource(R.string.ap_no_reply)
    return raw.split('|')
        .filter { it.isNotBlank() }
        .joinToString(" · ") { tag ->
            when (tag) {
                "pq_ok" -> "PQ-TLS OK"
                "16kb_shaper" -> "16KB"
                "sni_blackhole" -> noReply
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
