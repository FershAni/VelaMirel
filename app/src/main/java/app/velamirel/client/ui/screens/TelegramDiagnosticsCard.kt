package app.velamirel.client.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.core.CallRoute
import app.velamirel.client.core.MtState
import app.velamirel.client.core.TelegramDiagnostics
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider

@Composable
internal fun TelegramDiagnosticsCard(report: TelegramDiagnostics) {
    val colors = LocalVelaPalette.current
    val mt = when (report.mtState) {
        MtState.OFF -> stringResource(R.string.tg_test_off)
        MtState.UNKNOWN -> stringResource(R.string.tg_test_unknown)
        MtState.LISTENING -> stringResource(R.string.tg_test_ready, report.port)
        MtState.CONNECTED -> stringResource(R.string.tg_test_active, report.port, report.active)
        MtState.TRAFFIC -> stringResource(R.string.tg_test_traffic, report.port, report.active)
    }
    val calls = when (report.callRoute) {
        CallRoute.OFF -> R.string.tg_call_off
        CallRoute.SPLIT_OFF -> R.string.tg_call_split_off
        CallRoute.EXCLUDED -> R.string.tg_call_excluded
        CallRoute.WAITING -> R.string.tg_call_waiting
        CallRoute.MASQUE -> R.string.tg_call_masque
        CallRoute.HYBRID -> R.string.tg_call_hybrid
        CallRoute.AWG -> R.string.tg_call_awg
        CallRoute.UDP_QUEUED -> R.string.tg_call_udp
        CallRoute.UDP_UNKNOWN -> R.string.tg_call_udp_unknown
    }
    MirrlyGroupCard {
        Column(Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
            Text("Telegram · MTProto", color = colors.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
            Text(mt, color = if (report.mtState == MtState.UNKNOWN) colors.warning else colors.textMuted,
                fontSize = 13.sp, lineHeight = 18.sp)
        }
        MirrlyHairlineDivider()
        Column(Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
            Text(stringResource(R.string.tg_call_title), color = colors.textPrimary,
                fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
            Text(stringResource(calls), color = when (report.callRoute) {
                CallRoute.EXCLUDED, CallRoute.WAITING, CallRoute.SPLIT_OFF, CallRoute.UDP_UNKNOWN -> colors.warning
                else -> colors.textMuted
            }, fontSize = 13.sp, lineHeight = 18.sp)
        }
    }
}
