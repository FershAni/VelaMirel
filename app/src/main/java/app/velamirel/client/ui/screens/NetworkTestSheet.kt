package app.velamirel.client.ui.screens

import android.view.KeyEvent
import androidx.compose.foundation.gestures.scrollBy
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.ProbeUnavailable
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.core.AwgTrafficState
import app.velamirel.client.core.NetworkTestReport
import app.velamirel.client.core.ProbeChannelStatus
import app.velamirel.client.core.ProtocolAdvice
import app.velamirel.client.core.ProtocolDiagnostics
import app.velamirel.client.core.ProtocolTrend
import app.velamirel.client.ui.TvFocusHelper
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill

internal fun NetworkTestReport.checkedForDisplay(current: ProbeLink?): NetworkTestReport {
    NetworkModeProbe.requireSameLink(link, current ?: throw ProbeUnavailable(changed = false))
    return this
}

// Results are read-only. Keep focus on the footer while paging through the
// report, leaving OK, Back and horizontal navigation to the platform.
internal fun reportScrollDelta(keyCode: Int, viewport: Int): Int? {
    val step = (viewport / 2).coerceAtLeast(1)
    if (viewport <= 0) return null
    return when (keyCode) {
        KeyEvent.KEYCODE_DPAD_DOWN -> step
        KeyEvent.KEYCODE_DPAD_UP -> -step
        KeyEvent.KEYCODE_PAGE_DOWN -> viewport
        KeyEvent.KEYCODE_PAGE_UP -> -viewport
        else -> null
    }
}

@Composable
fun NetworkTestSheet(
    visible: Boolean,
    onRunTest: suspend () -> NetworkTestReport,
    onDismiss: () -> Unit,
) {
    if (!visible) return
    val context = LocalContext.current.applicationContext
    val palette = LocalVelaPalette.current
    var runNonce by remember { mutableIntStateOf(0) }
    // Give each run its own state before the next effect starts.
    var report by remember(runNonce) { mutableStateOf<NetworkTestReport?>(null) }
    var failure by remember(runNonce) { mutableIntStateOf(0) }
    val running = report == null && failure == 0
    val diagnostics = report?.diagnostics

    LaunchedEffect(runNonce) {
        try {
            val result = onRunTest()
            while (true) {
                NetworkModeProbe.requireFreshDiagnostics(context, result)
                report = result.checkedForDisplay(NetworkModeProbe.currentLink(context))
                delay(1_000)
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (e: ProbeUnavailable) {
            failure = if (e.changed) R.string.net_changed else R.string.net_offline
        } catch (_: Exception) {
            failure = R.string.net_error
        }
        report = null
    }

    MirrlyBottomSheet(
        visible = visible,
        onDismiss = onDismiss,
        title = stringResource(R.string.network_test_title),
        headerClose = false,
    ) {
        val scroll = rememberScrollState()
        val scope = rememberCoroutineScope()
        val closeFocus = remember { FocusRequester() }
        val input = LocalInputModeManager.current
        val remote = remember(context) { TvFocusHelper.isTvOrTouchlessDevice(context) }
        LaunchedEffect(runNonce) {
            // Retry becomes disabled during a run. Move to the remaining action
            // only when opening or restarting, never on a diagnostics refresh.
            if (remote || input.inputMode == InputMode.Keyboard) closeFocus.requestFocus()
            if (runNonce > 0) scroll.scrollTo(0)
        }
        Column(
            modifier = Modifier.fillMaxWidth().weight(1f, fill = false).verticalScroll(scroll),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(Modifier.weight(1f)) {
                    val network = stringResource(when (report?.link?.transport) {
                        ProbeTransport.MOBILE -> R.string.net_badge_mobile
                        ProbeTransport.WIFI -> R.string.net_badge_wifi
                        ProbeTransport.ETHERNET -> R.string.net_badge_ethernet
                        ProbeTransport.OTHER -> R.string.net_other
                        null -> if (failure != 0) failure else R.string.network_test_subtitle
                    })
                    val provider = diagnostics?.providerLabel?.trim().orEmpty()
                    Text(
                        text = if (provider.isEmpty()) network else "$network · $provider",
                        color = if (diagnostics == null) palette.textMuted else palette.textPrimary,
                        fontSize = 13.sp, lineHeight = 18.sp,
                    )
                    if (diagnostics != null) {
                        Text(
                            stringResource(if (diagnostics.persistent) R.string.net_history_local else R.string.net_history_connection),
                            color = palette.textMuted, fontSize = 12.sp, lineHeight = 16.sp,
                        )
                    }
                }
                if (running) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        color = palette.primary,
                        strokeWidth = 2.dp,
                    )
                }
            }

            report?.telegram?.let { TelegramDiagnosticsCard(it) }
            if (failure == 0) MirrlyGroupCard {
                ProbeResultRow(
                    title = "DPI · YouTube",
                    status = report?.dpi,
                    running = running,
                    history = youtubeHistory(diagnostics),
                )
                MirrlyHairlineDivider()
                ProbeResultRow(
                    title = "WARP AWG · UDP",
                    status = report?.awg,
                    running = running,
                    history = trendLabel(diagnostics?.awg, R.string.net_trend_handshakes),
                    awgDiagnostics = diagnostics,
                )
                MirrlyHairlineDivider()
                ProbeResultRow(
                    title = "MASQUE · QUIC",
                    status = report?.quic,
                    running = running,
                    history = trendLabel(diagnostics?.quic, R.string.net_trend_quic),
                )
                MirrlyHairlineDivider()
                ProbeResultRow(
                    title = if (diagnostics?.h2Dns ?: (report?.http2?.detail?.startsWith("warp_") == true)) {
                        "MASQUE · HTTP/2"
                    } else "MASQUE · TLS",
                    status = report?.http2,
                    running = running,
                    history = trendLabel(
                        diagnostics?.http2,
                        if (diagnostics?.h2Dns == true) R.string.net_trend_dns else R.string.net_trend_tls,
                    ),
                )
            }

            val curReport = report
            val verdict = curReport?.reasonKey?.let(::networkVerdict) ?: curReport?.adviceForDisplay()
            if (!running && verdict != null) {
                val isWhitelist = verdict == R.string.network_verdict_whitelist
                val verdictText = stringResource(verdict)
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = if (isWhitelist) palette.warning.copy(alpha = 0.14f) else palette.primary.copy(alpha = 0.10f),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = verdictText,
                        color = palette.textPrimary,
                        fontSize = 12.5.sp,
                        lineHeight = 17.sp,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    )
                }
            }
            if (failure == 0) Text(
                stringResource(R.string.net_scope), color = palette.textMuted, fontSize = 12.sp, lineHeight = 17.sp,
            )
        }

        Spacer(Modifier.height(14.dp))
        Row(
            modifier = Modifier.fillMaxWidth().onPreviewKeyEvent { event ->
                val key = event.nativeKeyEvent
                val delta = reportScrollDelta(key.keyCode, scroll.viewportSize)
                    ?: return@onPreviewKeyEvent false
                if (key.action == KeyEvent.ACTION_DOWN) {
                    scope.launch { scroll.scrollBy(delta.toFloat()) }
                }
                true
            },
            horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.End),
        ) {
            MirrlyOutlinePill(
                label = stringResource(R.string.action_close),
                active = false,
                modifier = Modifier.focusRequester(closeFocus),
                onClick = onDismiss,
            )
            MirrlyOutlinePill(
                label = stringResource(R.string.action_retry),
                active = true,
                enabled = !running,
                onClick = { runNonce++ },
            )
        }
    }
}

internal fun networkVerdict(reason: String): Int? = when (reason) {
    "regional_whitelist" -> R.string.network_verdict_whitelist
    "all_blocked" -> R.string.network_verdict_all_blocked
    "awg_stalled" -> R.string.net_awg_unanswered
    "live_awg" -> R.string.net_advice_live_awg
    "partial" -> R.string.auto_setup_partial
    "telegram_only" -> R.string.auto_setup_telegram_only
    "warp_pin_mismatch" -> R.string.net_warp_identity_mismatch
    "warp_auth_failed" -> R.string.net_warp_auth_failed
    "no_profile" -> R.string.net_profile
    "no_identity" -> R.string.network_probe_no_key
    else -> null
}

internal fun NetworkTestReport.adviceForDisplay(): Int? {
    val d = diagnostics ?: return null
    val dnsConfirmed = d.h2Dns && http2.ok && http2.detail == "warp_dns_reply"
    val hasTcpData = d.awgTraffic == AwgTrafficState.TCP_DATA || d.awgTraffic == AwgTrafficState.DATA_AFTER_STALL
    val handshakeFailed = awg.awgHandshakeResult == false
    if (hasTcpData && handshakeFailed && d.advice != ProtocolAdvice.NONE) return R.string.net_advice_live_awg
    return when (d.advice) {
        ProtocolAdvice.NONE -> null
        ProtocolAdvice.REPEAT -> R.string.net_advice_repeat
        ProtocolAdvice.CHECK_AWG -> R.string.net_advice_awg
        ProtocolAdvice.TRY_H2 -> if (dnsConfirmed && (handshakeFailed || d.awgTraffic.recentIssue)) {
            R.string.net_advice_try_h2
        } else null
        ProtocolAdvice.H2_STEADY -> if (dnsConfirmed && d.http2.passed >= 2) R.string.net_advice_h2_steady else null
    }
}

private val AwgTrafficState.recentIssue: Boolean
    get() = this == AwgTrafficState.STALLED || this == AwgTrafficState.NO_RX

internal fun AwgTrafficState.snapshotLabel(): Int = when (this) {
    AwgTrafficState.NOT_ACTIVE -> R.string.net_awg_inactive
    AwgTrafficState.NO_DATA -> R.string.net_awg_no_data
    AwgTrafficState.NO_RX -> R.string.net_awg_no_rx
    AwgTrafficState.TCP_DATA -> R.string.net_awg_data
    AwgTrafficState.STALLED -> R.string.net_awg_stalled
    AwgTrafficState.DATA_AFTER_STALL -> R.string.net_awg_recovered
}

@Composable
private fun trendLabel(trend: ProtocolTrend?, label: Int): String? =
    if (trend != null && trend.total > 0) stringResource(label, trend.passed, trend.total) else null

@Composable
private fun youtubeHistory(diagnostics: ProtocolDiagnostics?): String? {
    val d = diagnostics ?: return null
    val services = listOfNotNull(
        trendLabel(d.youtubeSite, R.string.net_history_youtube_site),
        trendLabel(d.youtubePreviews, R.string.net_history_youtube_previews),
        trendLabel(d.youtubeVideo, R.string.net_history_youtube_video),
    )
    return if (services.isEmpty()) trendLabel(d.dpi, R.string.net_trend_sites)
    else services.joinToString(" · ")
}

@Composable
private fun AwgSnapshot(diagnostics: ProtocolDiagnostics) {
    val palette = LocalVelaPalette.current
    val profile = stringResource(if (diagnostics.customAwg) R.string.net_awg_custom else R.string.net_awg_builtin)
    val traffic = stringResource(diagnostics.awgTraffic.snapshotLabel())
    Text(
        "$profile · $traffic",
        color = if (diagnostics.awgTraffic.recentIssue) palette.warning else palette.textMuted,
        fontSize = 12.sp, lineHeight = 16.sp,
    )
    val history = trendLabel(diagnostics.awgTrouble, R.string.net_trend_tcp)
    val issues = if (diagnostics.issueCount > 0 && diagnostics.awgTraffic != AwgTrafficState.NOT_ACTIVE) {
        stringResource(R.string.net_awg_issues, diagnostics.issueCount)
    } else null
    if (issues != null || history != null) {
        Text(
            listOfNotNull(issues, history).joinToString(" · "),
            color = palette.textMuted, fontSize = 12.sp, lineHeight = 16.sp,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ProbeResultRow(
    title: String,
    status: ProbeChannelStatus?,
    running: Boolean,
    history: String? = null,
    awgDiagnostics: ProtocolDiagnostics? = null,
) {
    val palette = LocalVelaPalette.current
    Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 9.dp)) {
        if (history == null) {
            Text(title, color = palette.textPrimary, fontSize = 13.5.sp, fontWeight = FontWeight.Medium)
        } else {
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(
                    title, color = palette.textPrimary, fontSize = 13.5.sp,
                    fontWeight = FontWeight.Medium, modifier = Modifier.padding(end = 6.dp),
                )
                Text(history, color = palette.textMuted, fontSize = 12.sp, lineHeight = 17.sp)
            }
        }
        val label = when {
            running || status == null -> stringResource(R.string.status_probing)
            status.youtubeCdn != null && status.domainsPassed != null ->
                stringResource(R.string.net_youtube_domains, status.domainsPassed)
            status.domainsPassed != null -> stringResource(R.string.net_domains, status.domainsPassed)
            status.ok && status.handshakeOnly -> stringResource(R.string.network_probe_handshake_ok)
            status.ok && status.detail == "H3" -> stringResource(R.string.net_quic)
            status.ok && status.detail == "warp_dns_reply" -> stringResource(R.string.net_h2_dns)
            status.ok && status.detail == "warp_connected" -> stringResource(R.string.net_h2_connected)
            status.ok && status.detail == "tg_tcp" -> stringResource(R.string.auto_setup_tg_tcp_ok)
            status.ok -> stringResource(R.string.net_tls)
            else -> stringResource(when (status.detail) {
                "tg_direct_timeout" -> R.string.tg_direct_timeout
                "tg_direct_unreachable" -> R.string.tg_direct_unreachable
                "timeout", "udp_timeout", "udp_no_reply" -> R.string.network_probe_timeout
                "no_identity" -> R.string.network_probe_no_key
                "no_profile" -> R.string.net_profile
                "warp_pin_mismatch" -> R.string.net_warp_identity_mismatch
                "warp_auth_failed" -> R.string.net_warp_auth_failed
                "probe_error" -> R.string.net_error
                else -> R.string.network_probe_fail
            })
        }
        val time = if (!running && status != null && status.rttMs > 0 && (status.ok || status.domainsPassed == 1)) {
            val labelRes = when (status.detail) {
                "dpi_handshake" -> R.string.net_handshake_elapsed
                "dpi_total" -> R.string.net_test_elapsed
                else -> R.string.net_elapsed
            }
            " · " + stringResource(labelRes, status.rttMs)
        } else ""
        val color = when {
            running || status == null || status.detail in listOf("no_identity", "no_profile") -> palette.textMuted
            status.ok -> palette.primary
            else -> palette.warning
        }
        Text(label + time, color = color, fontSize = 13.sp, lineHeight = 17.sp)
        if (!running && status != null && status.h2Attempts > 0) {
            Text(
                stringResource(R.string.net_h2_attempts, status.h2Attempts, status.rejectedPins),
                color = if (status.rejectedPins > 0) palette.warning else palette.textMuted,
                fontSize = 12.sp, lineHeight = 16.sp,
            )
        }
        if (awgDiagnostics != null) AwgSnapshot(awgDiagnostics)
        val cdn = status?.youtubeCdn
        if (!running && cdn != null) {
            Text(
                if (cdn.total == 0) stringResource(R.string.net_youtube_no_cdn)
                else stringResource(R.string.net_youtube_cdn, cdn.passed, cdn.total),
                color = if (cdn.passed < cdn.total) palette.warning else palette.textMuted,
                fontSize = 12.sp, lineHeight = 16.sp,
            )
        }
    }
}
