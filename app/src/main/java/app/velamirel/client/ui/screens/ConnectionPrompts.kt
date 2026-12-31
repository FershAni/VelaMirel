package app.velamirel.client.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.velamirel.client.R
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyActionRow
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill

@Composable
internal fun EntryActions(
    notice: VpnEntryNotice?,
    event: Int,
    background: Boolean,
    request: () -> Unit,
    onOpenSetup: () -> Unit,
) {
    if (notice == null && !background) return
    val location = remember { BringIntoViewRequester() }
    LaunchedEffect(event, notice) {
        if (notice != null) {
            withFrameNanos { }
            location.bringIntoView()
        }
    }
    MirrlyGroupCard(Modifier.padding(top = 8.dp).bringIntoViewRequester(location)) {
        if (notice != null) {
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_dpi,
                title = stringResource(notice.action),
                subtitle = stringResource(notice.message),
                onClick = request,
                trailingChevron = true,
            )
        }
        if (background) {
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_notification,
                title = stringResource(R.string.entry_background),
                onClick = onOpenSetup,
                trailingChevron = true,
            )
        }
    }
}

@Composable
internal fun ModeSwitchSheet(
    current: Int,
    next: ModeChoice,
    stop: Boolean,
    dismiss: () -> Unit,
    confirm: () -> Unit,
) {
    val now = stringResource(current)
    val selected = stringResource(next.label)
    MirrlyBottomSheet(true, dismiss, stringResource(R.string.entry_switch_title)) {
        Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
            Text(
                stringResource(if (stop) R.string.entry_switch_stop else R.string.entry_switch_live, now, selected),
                color = LocalVelaPalette.current.textPrimary,
                modifier = Modifier.padding(vertical = 12.dp),
            )
            MirrlyOutlinePill(
                label = if (stop) stringResource(R.string.entry_stop_to_select, now, selected)
                    else stringResource(R.string.entry_switch_to, selected),
                active = true,
                onClick = confirm,
                maxLines = Int.MAX_VALUE,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            )
            MirrlyOutlinePill(
                label = stringResource(android.R.string.cancel),
                active = false,
                onClick = dismiss,
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp).heightIn(min = 48.dp),
            )
        }
    }
}
