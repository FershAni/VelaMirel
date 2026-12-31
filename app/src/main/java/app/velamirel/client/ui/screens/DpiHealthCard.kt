package app.velamirel.client.ui.screens

import android.content.Context
import android.os.SystemClock
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.velamirel.client.R
import app.velamirel.client.core.DpiHealth
import app.velamirel.client.core.EchResult
import app.velamirel.client.core.HealthReport
import app.velamirel.client.core.HealthStage
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.TunTelemetrySnapshot
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.vpn.PhysicalNetworkTracker
import app.velamirel.client.vpn.VelaVpnService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private const val FRESH_MS = 90_000L

/** Scoped to one foreground session and physical link. Never restore a measurement from disk. */
internal class HealthCheck(private val context: Context, private val scope: CoroutineScope) {
    var report by mutableStateOf<HealthReport?>(null)
        private set
    var running by mutableStateOf(false)
        private set
    var failure by mutableStateOf(false)
        private set
    private var work: Job? = null
    private var measuredAt = 0L

    fun cancel() {
        work?.cancel()
        work = null
        running = false
    }

    fun start() {
        if (running || work?.isActive == true) return
        running = true
        failure = false
        report = null
        work = scope.launch(start = CoroutineStart.LAZY) {
            try {
                val result = DpiHealth.run(context)
                measuredAt = SystemClock.elapsedRealtime()
                report = result
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                failure = true
            } finally {
                if (work == coroutineContext[Job]) running = false
            }
        }
        work?.start()
    }

    fun expire() {
        report = null
    }

    fun export(save: (String) -> Unit) {
        val result = report ?: return
        if (running) return
        if (work?.isActive == true) return
        work = scope.launch(start = CoroutineStart.LAZY) {
            val current = try {
                NetworkModeProbe.currentLink(context)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                null
            }
            if (report !== result) return@launch
            if (SystemClock.elapsedRealtime() - measuredAt in 0 until FRESH_MS &&
                result.isFresh(current, VelaVpnService.diagnosticSession())
            ) save(result.safeText(VelaVpnService.tunTelemetry.value)) else {
                report = null
                failure = true
            }
        }
        work?.start()
    }
}

@Composable
internal fun rememberHealthCheck(enabled: Boolean, visible: Boolean): HealthCheck? {
    if (!enabled) return null
    val generation by PhysicalNetworkTracker.generationChanges.collectAsStateWithLifecycle()
    val session = VelaVpnService.diagnosticSession()
    val ctx = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val check = remember(generation, session) { HealthCheck(ctx, scope) }
    LifecycleStartEffect(check) {
        onStopOrDispose {
            check.cancel()
            check.expire()
        }
    }
    DisposableEffect(check, visible) { onDispose { check.cancel() } }
    LaunchedEffect(check, check.report) {
        if (check.report != null) {
            delay(FRESH_MS)
            check.expire()
        }
    }
    return check
}

@Composable
internal fun healthSummary(report: HealthReport): String {
    val count = report.rows.count { it.failure == null }
    val network = stringResource(when (report.link.transport) {
        ProbeTransport.WIFI -> R.string.health_wifi
        ProbeTransport.MOBILE -> R.string.health_mobile
        ProbeTransport.ETHERNET -> R.string.health_ethernet
        ProbeTransport.OTHER -> R.string.health_other
    })
    return stringResource(R.string.health_summary, network, count, report.rows.size)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun DpiHealthCard(
    report: HealthReport?,
    running: Boolean,
    failure: Boolean,
    onRun: () -> Unit,
    onExport: () -> Unit,
    traffic: TunTelemetrySnapshot? = null,
) {
    val palette = LocalVelaPalette.current
    MirrlyGroupCard {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
            Text(
                when {
                    running -> stringResource(R.string.health_busy)
                    failure -> stringResource(R.string.health_failed)
                    report != null -> healthSummary(report)
                    else -> stringResource(R.string.health_title)
                },
                Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                color = if (failure || report?.rows?.any { it.failure != null } == true) palette.warning else palette.primary,
                fontSize = 15.sp, fontWeight = FontWeight.SemiBold,
            )
            if (traffic != null) {
                Text(
                    stringResource(R.string.health_traffic, traffic.dpiFlows, traffic.dpiZeroEof, traffic.dnsQueries),
                    color = palette.textPrimary, fontSize = 13.sp, lineHeight = 18.sp,
                )
            }
            Text(stringResource(R.string.health_scope), color = palette.textMuted, fontSize = 13.sp, lineHeight = 18.sp)
            if (report != null) {
                for (row in report.rows) {
                    val status = when (val error = row.failure) {
                        null -> if (row.tls13) "HTTPS · TLS 1.3" else "HTTPS"
                        HealthStage.UNAVAILABLE -> stringResource(R.string.health_unknown)
                        else -> stringResource(R.string.health_error, error.name)
                    }
                    Text(
                        stringResource(R.string.health_row, row.target.host, status, row.ms),
                        color = if (row.failure == null) palette.textPrimary else palette.warning,
                        fontSize = 13.sp, lineHeight = 18.sp,
                    )
                }
                Text(stringResource(when (report.ech) {
                    EchResult.ACCEPTED -> R.string.health_accepted
                    EchResult.REJECTED -> R.string.health_rejected
                    EchResult.NO_CONFIG -> R.string.health_missing
                    EchResult.UNAVAILABLE -> R.string.health_unavailable
                    EchResult.TIMEOUT -> R.string.health_timeout
                    EchResult.DNS_ERROR -> R.string.health_dns
                    EchResult.TCP_ERROR -> R.string.health_tcp
                    EchResult.TLS_ERROR -> R.string.health_tls
                }), color = palette.textMuted, fontSize = 13.sp, lineHeight = 18.sp)
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                MirrlyOutlinePill(
                    label = stringResource(if (report == null && !failure) R.string.health_run else R.string.health_retry),
                    active = !running, onClick = onRun, enabled = !running,
                )
                if (report != null) {
                    MirrlyOutlinePill(stringResource(R.string.health_export), active = false, onClick = onExport, maxLines = 2)
                }
            }
        }
    }
}
