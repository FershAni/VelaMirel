package app.velamirel.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.core.NetworkTestReport
import app.velamirel.client.core.ProbeChannelStatus
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill

@Composable
fun NetworkTestSheet(
    visible: Boolean,
    onRunTest: suspend () -> NetworkTestReport,
    onDismiss: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    var runNonce by remember { mutableIntStateOf(0) }
    var running by remember { mutableStateOf(false) }
    var report by remember { mutableStateOf<NetworkTestReport?>(null) }

    LaunchedEffect(visible, runNonce) {
        if (!visible) return@LaunchedEffect
        running = true
        report = null
        val result = runCatching { onRunTest() }.getOrNull()
        report = result
        running = false
    }

    MirrlyBottomSheet(
        visible = visible,
        onDismiss = onDismiss,
        title = stringResource(R.string.network_test_title),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = stringResource(
                        if (report?.isMobile == true) R.string.net_badge_mobile
                        else if (report != null) R.string.net_badge_wifi
                        else R.string.network_test_subtitle
                    ),
                    color = palette.textMuted,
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

            MirrlyGroupCard {
                ProbeResultRow(
                    title = "DPI · YouTube",
                    status = report?.dpi,
                    running = running,
                )
                MirrlyHairlineDivider()
                ProbeResultRow(
                    title = "WARP AWG · UDP",
                    status = report?.awg,
                    running = running,
                )
                MirrlyHairlineDivider()
                ProbeResultRow(
                    title = "MASQUE · H3/H2",
                    status = report?.masque,
                    running = running,
                )
            }

            val curReport = report
            if (!running && curReport != null &&
                (curReport.reasonKey == "regional_whitelist" || curReport.reasonKey == "all_blocked")
            ) {
                val isWhitelist = curReport.reasonKey == "regional_whitelist"
                val verdictText = stringResource(
                    if (isWhitelist) R.string.network_verdict_whitelist
                    else R.string.network_verdict_all_blocked,
                )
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
        }

        Spacer(Modifier.height(14.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.End),
        ) {
            MirrlyOutlinePill(
                label = stringResource(R.string.action_close),
                active = false,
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

@Composable
private fun ProbeResultRow(
    title: String,
    status: ProbeChannelStatus?,
    running: Boolean,
) {
    val palette = LocalVelaPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = title,
            color = palette.textPrimary,
            fontSize = 13.5.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Spacer(Modifier.width(8.dp))
        when {
            running || status == null -> Text(
                text = stringResource(R.string.status_probing),
                color = palette.textMuted,
                fontSize = 12.sp,
            )
            status.ok -> {
                val label = when {
                    status.detail == "H3" || status.detail == "H2" ->
                        if (status.rttMs > 0) "OK (${status.detail}) · ${status.rttMs} ms" else "OK (${status.detail})"
                    status.rttMs > 0 -> "OK · ${status.rttMs} ms"
                    else -> "OK"
                }
                Text(
                    text = label,
                    color = palette.primary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                )
            }
            else -> {
                val failLabel = when (status.detail.trim().lowercase()) {
                    "timeout", "udp_timeout", "udp_no_reply" -> stringResource(R.string.network_probe_timeout)
                    "no_identity" -> stringResource(R.string.network_probe_no_key)
                    else -> stringResource(R.string.network_probe_fail)
                }
                Text(
                    text = failLabel,
                    color = palette.warning,
                    fontSize = 12.sp,
                    maxLines = 1,
                )
            }
        }
    }
}
