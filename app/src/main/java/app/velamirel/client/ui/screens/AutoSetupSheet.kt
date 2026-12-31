package app.velamirel.client.ui.screens

import android.app.Activity
import android.net.VpnService
import android.widget.Toast
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStoreOwner
import app.velamirel.client.R
import app.velamirel.client.core.AutoSetupBackupSnapshot
import app.velamirel.client.core.AutoSetupProbePlan
import app.velamirel.client.core.AwgTrafficState
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.ProbeUnavailable
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaAutoSetupEngine
import app.velamirel.client.core.VelaNative
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.MirrlySwitchRow
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun AutoSetupSheet(
    visible: Boolean,
    tgRunning: Boolean,
    vpnActive: Boolean,
    tgSyncWithVpn: Boolean,
    onRunProbe: suspend () -> AutoSetupProbePlan,
    onApplyPlan: (AutoSetupProbePlan, Boolean) -> AutoSetupBackupSnapshot?,
    onRollback: (AutoSetupBackupSnapshot) -> Unit,
    onConnectTgDirect: () -> Unit,
    onOpenPrivateDnsSettings: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    onOpenAppFilter: () -> Unit,
    onDismiss: () -> Unit,
) {
    if (!visible) return
    val context = LocalContext.current.applicationContext
    val owner = LocalActivity.current as? ViewModelStoreOwner
    val session = remember(owner) {
        if (owner != null) ViewModelProvider(owner)[AutoSetupSession::class.java] else AutoSetupSession()
    }
    val palette = LocalVelaPalette.current
    var runNonce by remember { mutableIntStateOf(0) }
    var running by remember { mutableStateOf(true) }
    var failure by remember { mutableIntStateOf(0) }
    var plan by remember { mutableStateOf<AutoSetupProbePlan?>(null) }
    val applied = session.backup != null
    val proxyLaunch = autoSetupProxyLaunch(tgRunning, vpnActive, tgSyncWithVpn)

    fun dismiss() {
        session.reset()
        onDismiss()
    }

    fun retry() {
        plan = null
        failure = 0
        running = true
        runNonce++
    }

    fun rejectNetwork(stage: String, changed: Boolean) {
        val reason = if (changed) "network_changed" else "offline"
        VelaNative.appendHostLog("auto_setup", "stage=$stage result=$reason")
        session.invalidatePreview()
        failure = if (changed) R.string.net_changed else R.string.net_offline
        plan = null
        running = false
    }

    fun permissionFailed(message: Int) {
        VelaNative.appendHostLog("auto_setup", "stage=apply result=vpn_permission_missing")
        Toast.makeText(context, message, Toast.LENGTH_LONG).show()
    }

    fun applyApproved(ready: AutoSetupProbePlan) {
        if (session.backup != null || ready.recommendedMode == null) return
        try {
            // MainActivity checks the physical link again before its first persistent write.
            val saved = onApplyPlan(ready, proxyLaunch.requestStandalone(session.wantsProxy))
            if (saved != null) session.retain(ready, saved)
            else Toast.makeText(context, R.string.auto_setup_start_rejected, Toast.LENGTH_LONG).show()
        } catch (_: ProbeUnavailable) {
            rejectNetwork("apply", changed = true)
        }
    }

    val vpnPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (!session.waitingForPermission) return@rememberLauncherForActivityResult
        val approved = result.resultCode == Activity.RESULT_OK && runCatching {
            VpnService.prepare(context) == null
        }.getOrDefault(false)
        val ready = session.consumePermission(approved)
        if (ready != null) applyApproved(ready) else permissionFailed(R.string.vpn_permission_cancelled)
    }

    LaunchedEffect(runNonce) {
        try {
            val result = session.previewOrProbe(onRunProbe)
            if (result == null) {
                // This was an applied plan whose network had already changed before recreation.
                failure = R.string.net_changed
                running = false
                return@LaunchedEffect
            }
            VelaAutoSetupEngine.requireCurrent(result, NetworkModeProbe.currentLink(context), applied = session.backup != null)
            plan = result
            running = false
            while (plan === result) {
                delay(1_000)
                val link = NetworkModeProbe.currentLink(context)
                if (plan !== result) return@LaunchedEffect
                VelaAutoSetupEngine.requireCurrent(result, link, applied = session.backup != null)
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (unavailable: ProbeUnavailable) {
            // A handover invalidates the displayed measurements, never the undo action.
            rejectNetwork(if (running) "probe" else "preview", unavailable.changed)
        } catch (_: Exception) {
            VelaNative.appendHostLog("auto_setup", "result=probe_error")
            session.invalidatePreview()
            failure = R.string.net_error
            plan = null
            running = false
        }
    }

    MirrlyBottomSheet(
        visible = visible,
        onDismiss = { dismiss() },
        title = stringResource(R.string.auto_setup_title),
        headerClose = false,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            // Explicit Beta disclaimer
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = palette.warning.copy(alpha = 0.12f),
                border = BorderStroke(1.dp, palette.warning.copy(alpha = 0.35f)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = stringResource(R.string.auto_setup_beta_disclaimer),
                    color = palette.textPrimary,
                    fontSize = 12.sp,
                    lineHeight = 16.5.sp,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                )
            }

            // Network badge + progress spinner
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                val curPlan = plan
                Text(
                    modifier = Modifier.weight(1f),
                    text = stringResource(when {
                        failure == R.string.net_changed && applied -> R.string.auto_setup_applied_stale
                        failure != 0 -> failure
                        curPlan == null -> R.string.auto_setup_scanning
                        curPlan.isMobile -> R.string.net_badge_mobile
                        curPlan.link?.transport == ProbeTransport.ETHERNET -> R.string.net_badge_ethernet
                        curPlan.link?.transport == ProbeTransport.OTHER -> R.string.net_other
                        else -> R.string.net_badge_wifi
                    }),
                    color = if (failure == 0) palette.textMuted else palette.warning,
                    fontSize = 12.sp,
                )
                if (running) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        color = palette.primary,
                        strokeWidth = 2.dp,
                    )
                }
            }

            val curPlan = plan
            // Plan summary / warnings / applied state
            if (!running && curPlan != null) {
                val recMode = curPlan.recommendedMode
                if (recMode == null) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = palette.warning.copy(alpha = 0.14f),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = stringResource(networkVerdict(curPlan.reasonKey) ?: R.string.net_error),
                            color = palette.textPrimary,
                            fontSize = 12.5.sp,
                            lineHeight = 17.sp,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        )
                    }
                } else {
                    val modeLabel = stringResource(autoSetupModeLabelRes(recMode))
                    val txNote = if (recMode == TunnelRoutingMode.FULL_WARP_MASQUE && curPlan.recommendedMasqueTransport == "http2") {
                        " (HTTP/2)"
                    } else if (recMode == TunnelRoutingMode.FULL_WARP_MASQUE) {
                        " (H3 → H2)"
                    } else {
                        ""
                    }
                    val slotLabel = stringResource(
                        if (curPlan.isMobile) R.string.auto_setup_slot_mobile else R.string.auto_setup_slot_wifi,
                    )
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = palette.primary.copy(alpha = 0.10f),
                        border = BorderStroke(1.dp, palette.primary.copy(alpha = 0.32f)),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = if (applied) {
                                    stringResource(R.string.auto_setup_applied_title)
                                } else {
                                    stringResource(
                                        if (curPlan.tentativeAwg) R.string.auto_setup_trial else R.string.auto_setup_plan_title,
                                        slotLabel, "$modeLabel$txNote",
                                    )
                                },
                                color = palette.primary,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            if (!applied && curPlan.tentativeAwg) {
                                Text(
                                    text = stringResource(R.string.auto_setup_unverified),
                                    color = palette.warning, fontSize = 12.sp, lineHeight = 16.sp,
                                )
                            }
                            if (applied || !curPlan.tentativeAwg || curPlan.keepManualDpi) Text(
                                text = stringResource(when {
                                    applied -> R.string.auto_setup_applied_desc
                                    curPlan.keepManualDpi -> R.string.auto_setup_manual
                                    curPlan.reasonKey == "masque_h2_all" &&
                                        curPlan.masqueH2.detail.startsWith("warp_") -> R.string.auto_setup_authenticated_h2
                                    else -> autoSetupReasonDescRes(curPlan.reasonKey)
                                }),
                                color = palette.textMuted,
                                fontSize = 12.sp,
                                lineHeight = 16.5.sp,
                            )
                        }
                    }

                    if (!applied && curPlan.recommendStandaloneTgProxy) {
                        when (proxyLaunch) {
                            AutoSetupProxyLaunch.RUNNING -> Unit
                            AutoSetupProxyLaunch.WITH_VPN -> Text(
                                text = stringResource(R.string.auto_setup_tg_sync),
                                color = palette.textMuted,
                                fontSize = 12.sp,
                                lineHeight = 16.sp,
                            )
                            AutoSetupProxyLaunch.OPTIONAL -> MirrlyGroupCard {
                                MirrlySwitchRow(
                                    iconRes = R.drawable.ic_vela_telegram,
                                    title = stringResource(R.string.auto_setup_start_tg_title),
                                    checked = session.wantsProxy,
                                    onCheckedChange = { session.wantsProxy = it },
                                )
                            }
                        }
                    }
                }
            }

            if (!running && !applied) curPlan?.telegram?.let { TelegramDiagnosticsCard(it) }
            if (failure == 0) MirrlyGroupCard {
                ProbeResultRow("YouTube · DPI", curPlan?.youtubeDpi, running)
                MirrlyHairlineDivider()
                ProbeResultRow("Discord · DPI", curPlan?.discordDpi, running)
                MirrlyHairlineDivider()
                ProbeResultRow("WARP AWG · UDP", curPlan?.awg, running)
                if (!running && curPlan != null) {
                    val traffic = curPlan.awgTraffic
                    val stalled = traffic == AwgTrafficState.STALLED || traffic == AwgTrafficState.NO_RX
                    Text(
                        stringResource(traffic.snapshotLabel()),
                        color = if (stalled) palette.warning else palette.textMuted,
                        fontSize = 12.sp, lineHeight = 16.sp,
                    )
                }
                MirrlyHairlineDivider()
                ProbeResultRow("MASQUE · QUIC", curPlan?.masqueH3, running)
                MirrlyHairlineDivider()
                val h2Title = if (curPlan?.masqueH2?.detail?.startsWith("warp_") == true) {
                    "MASQUE · HTTP/2"
                } else {
                    "MASQUE · TLS"
                }
                ProbeResultRow(h2Title, curPlan?.masqueH2, running)
                MirrlyHairlineDivider()
                ProbeResultRow(stringResource(R.string.auto_setup_tg_direct), curPlan?.telegramDc, running)
            }

            if (!running && curPlan != null) {

                // Environment traps (Private DNS / Battery / Whitelist)
                val hasTraps = !curPlan.strictPrivateDnsHost.isNullOrBlank() ||
                    curPlan.batteryRestricted ||
                    curPlan.whitelistTrapCount > 0
                if (hasTraps) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = palette.warning.copy(alpha = 0.08f),
                        border = BorderStroke(1.dp, palette.warning.copy(alpha = 0.30f)),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 9.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            if (!curPlan.strictPrivateDnsHost.isNullOrBlank()) {
                                Text(
                                    text = stringResource(R.string.auto_setup_warn_private_dns, curPlan.strictPrivateDnsHost),
                                    color = palette.textPrimary,
                                    fontSize = 12.sp,
                                    lineHeight = 16.sp,
                                )
                            }
                            if (curPlan.batteryRestricted) {
                                Text(
                                    text = stringResource(R.string.auto_setup_warn_battery),
                                    color = palette.textPrimary,
                                    fontSize = 12.sp,
                                    lineHeight = 16.sp,
                                )
                            }
                            if (curPlan.whitelistTrapCount > 0) {
                                Text(
                                    text = stringResource(R.string.auto_setup_warn_whitelist, curPlan.whitelistTrapCount),
                                    color = palette.textPrimary,
                                    fontSize = 12.sp,
                                    lineHeight = 16.sp,
                                )
                            }
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                if (!curPlan.strictPrivateDnsHost.isNullOrBlank()) {
                                    MirrlyOutlinePill(
                                        label = stringResource(R.string.auto_setup_open_dns),
                                        active = false,
                                        onClick = onOpenPrivateDnsSettings,
                                    )
                                }
                                if (curPlan.batteryRestricted) {
                                    MirrlyOutlinePill(
                                        label = stringResource(R.string.battery_banner_allow),
                                        active = false,
                                        onClick = onOpenBatterySettings,
                                    )
                                }
                                if (curPlan.whitelistTrapCount > 0) {
                                    MirrlyOutlinePill(
                                        label = stringResource(R.string.diag_action_open_app_filter),
                                        active = false,
                                        onClick = {
                                            session.reset()
                                            onOpenAppFilter()
                                        },
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (!applied) {
                MirrlyOutlinePill(
                    label = stringResource(R.string.action_close),
                    active = false,
                    onClick = { dismiss() },
                )
                MirrlyOutlinePill(
                    label = stringResource(R.string.action_retry),
                    active = false,
                    enabled = !running && !session.waitingForPermission,
                    onClick = { if (!running && !session.waitingForPermission && session.backup == null) retry() },
                )
                MirrlyOutlinePill(
                    label = stringResource(R.string.auto_setup_btn_apply),
                    active = true,
                    enabled = !running && !session.waitingForPermission && plan?.recommendedMode != null,
                    onClick = {
                        val readyPlan = plan ?: return@MirrlyOutlinePill
                        if (running || session.waitingForPermission || session.backup != null ||
                            readyPlan.recommendedMode == null
                        ) return@MirrlyOutlinePill
                        val intent = try {
                            if (vpnActive) null else VpnService.prepare(context)
                        } catch (_: RuntimeException) {
                            permissionFailed(R.string.err_engine_start)
                            return@MirrlyOutlinePill
                        }
                        if (intent == null) {
                            applyApproved(readyPlan)
                        } else if (session.requestPermission(readyPlan)) {
                            try {
                                vpnPermission.launch(intent)
                            } catch (_: RuntimeException) {
                                session.consumePermission(false)
                                permissionFailed(R.string.err_engine_start)
                            }
                        }
                    },
                )
            } else {
                val snap = session.backup
                if (snap != null) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.auto_setup_btn_rollback),
                        active = false,
                        accentColor = palette.warning,
                        onClick = {
                            if (session.backup !== snap) return@MirrlyOutlinePill
                            onRollback(snap)
                            // Rollback restarts the previous VPN asynchronously. A new probe here would
                            // capture the outgoing session and report a spurious network change.
                            dismiss()
                        },
                    )
                }
                if (tgRunning) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_connect_tg_full),
                        active = false,
                        onClick = onConnectTgDirect,
                    )
                }
                MirrlyOutlinePill(
                    label = stringResource(R.string.auto_setup_btn_done),
                    active = true,
                    onClick = { dismiss() },
                )
            }
        }
    }
}

private fun autoSetupModeLabelRes(mode: TunnelRoutingMode): Int = when (mode) {
    TunnelRoutingMode.DPI_ONLY -> R.string.mode_dpi_only
    TunnelRoutingMode.HYBRID_WARP_SPLIT -> R.string.mode_hybrid_warp_split
    TunnelRoutingMode.FULL_WARP_AWG -> R.string.mode_full_warp_awg
    TunnelRoutingMode.FULL_WARP_MASQUE -> R.string.mode_full_warp_masque
}

private fun autoSetupReasonDescRes(reasonKey: String): Int = when (reasonKey) {
    "hybrid_all" -> R.string.auto_setup_reason_hybrid
    "awg_all" -> R.string.auto_setup_reason_awg
    "dpi_yt_discord" -> R.string.auto_setup_reason_dpi_all
    "dpi_discord_only" -> R.string.auto_setup_reason_discord
    "masque_h2_all" -> R.string.auto_setup_reason_masque_h2
    "masque_h3_all" -> R.string.auto_setup_reason_masque_h3
    else -> R.string.auto_setup_reason_dpi
}
