package app.velamirel.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.tg.telegramMtprotoCandidates
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill

@Composable
internal fun TelegramBackupPortsSheet(
    visible: Boolean,
    activePort: Int,
    onAddPort: (Int) -> Unit,
    onDismiss: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    MirrlyBottomSheet(
        visible = visible,
        onDismiss = onDismiss,
        title = stringResource(R.string.tg_backup_ports_title),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = stringResource(R.string.tg_backup_ports_instructions),
                color = palette.textMuted,
                fontSize = 13.sp,
                lineHeight = 18.sp,
            )
            for (port in telegramMtprotoCandidates(activePort)) {
                MirrlyOutlinePill(
                    label = stringResource(
                        if (port == activePort) R.string.tg_current_port_add else R.string.tg_backup_port_add,
                        port,
                    ),
                    active = true,
                    onClick = { onAddPort(port) },
                )
            }
        }
    }
}
