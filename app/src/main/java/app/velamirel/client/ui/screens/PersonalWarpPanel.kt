package app.velamirel.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.velamirel.client.R
import app.velamirel.client.core.PersonalWarp
import app.velamirel.client.core.PersonalWarpState
import app.velamirel.client.core.WarpAction
import app.velamirel.client.core.WarpBlock
import app.velamirel.client.core.WarpMessage
import app.velamirel.client.core.WarpSample
import app.velamirel.client.core.WarpSlot
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyActionRow
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.velaFocusBorder

@Composable
internal fun PersonalWarpEntry(onClick: () -> Unit) {
    MirrlyGroupCard {
        MirrlyActionRow(
            iconRes = R.drawable.ic_vela_warp,
            title = stringResource(R.string.personal_warp_title),
            subtitle = stringResource(R.string.personal_warp_subtitle),
            trailingChevron = true,
            onClick = onClick,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun PersonalWarpPanel(
    state: PersonalWarpState,
    onPick: (WarpSample) -> Unit,
    onAction: (WarpAction) -> Unit,
) {
    val palette = LocalVelaPalette.current
    val largeText = LocalDensity.current.fontScale > 1.4f
    val canClose = !state.busy || state.fileBusy
    val active = state.active?.takeIf { it.slot == state.slot }
    val editable = state.slot != null && state.block == WarpBlock.NONE
    val candidate = state.candidate?.takeIf { editable && !state.running && it.slot == state.slot }
    MirrlyBottomSheet(
        visible = true,
        title = stringResource(R.string.personal_warp_title),
        headerClose = !largeText && canClose,
        onDismiss = { if (canClose) onAction(WarpAction.CLOSE) },
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().weight(1f, fill = false).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Surface(shape = RoundedCornerShape(18.dp), color = MaterialTheme.colorScheme.surfaceVariant) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(painterResource(R.drawable.ic_vela_warp), null, Modifier.size(24.dp), tint = palette.primary)
                        Text(
                            stringResource(when (state.slot) {
                                WarpSlot.WIFI -> R.string.personal_warp_wifi
                                WarpSlot.MOBILE -> R.string.personal_warp_mobile
                                null -> R.string.personal_warp_offline
                            }),
                            color = palette.textPrimary, style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    if (state.slot != null) {
                        FlowRow(
                            Modifier.fillMaxWidth().semantics(mergeDescendants = true) {},
                            horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.Start),
                        ) {
                            Note(stringResource(R.string.personal_warp_preference))
                            Text(
                                active?.endpoint ?: stringResource(R.string.value_auto), color = palette.textPrimary,
                                style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                    if (state.liveData) Note(stringResource(R.string.personal_warp_live))
                }
            }

            val hint = when (state.block) {
                WarpBlock.OFFLINE -> R.string.personal_warp_need_network
                WarpBlock.VPN -> R.string.personal_warp_need_disconnect
                WarpBlock.MANUAL -> R.string.personal_warp_need_auto
                WarpBlock.NO_IDENTITY -> R.string.personal_warp_need_key
                WarpBlock.NONE -> R.string.personal_warp_explain
            }
            val canPick = PersonalWarp.canChoose(state)
            if (editable && !state.running && state.samples.isNotEmpty()) {
                val confirmed = state.samples.count { it.confirmed }
                Text(
                    stringResource(R.string.personal_warp_summary, confirmed, state.samples.size),
                    Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    color = palette.textPrimary, style = MaterialTheme.typography.titleMedium,
                )
                if (confirmed == 0 && canPick && candidate == null) {
                    Note(stringResource(R.string.personal_warp_unconfirmed))
                }
            } else {
                Note(stringResource(hint))
            }
            state.message?.let { message ->
                Text(
                    stringResource(message.label()), Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    color = palette.textPrimary, style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            when {
                state.busy -> LinearProgressIndicator(Modifier.fillMaxWidth())
                state.running -> {
                    val total = state.check.endpoints.size
                    Text(
                        stringResource(R.string.personal_warp_progress, state.samples.size, total),
                        Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                        color = palette.textPrimary,
                    )
                    LinearProgressIndicator(
                        progress = { state.samples.size.toFloat() / total }, modifier = Modifier.fillMaxWidth(),
                    )
                    MainAction(R.string.personal_warp_cancel, WarpAction.CANCEL, onAction)
                }
            }
            if (editable && state.samples.isNotEmpty()) {
                val best = candidate?.let { PersonalWarp.best(it.slot, state.samples, state.check) }
                Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    // Bring the recommendation to the top once, without moving rows on manual selection.
                    val rows = if (best != null) state.samples.sortedBy { it.endpoint != best.endpoint }
                        else state.samples
                    for (sample in rows) {
                        key(sample) {
                            EndpointRow(
                                sample = sample,
                                selected = candidate?.endpoint == sample.endpoint,
                                recommended = best?.endpoint == sample.endpoint,
                                canPick = canPick,
                                onPick = onPick,
                            )
                        }
                    }
                }
                if (canPick && candidate != null && state.samples.count { (it.rttMs ?: 0) > 0 } > 1) {
                    Note(stringResource(R.string.personal_warp_pick_another))
                }
            }
            if (!state.busy && !state.running) {
                if (candidate != null) {
                    if (state.samples.none { it.endpoint == candidate.endpoint }) {
                        Text(candidate.endpoint, color = palette.textPrimary, fontWeight = FontWeight.SemiBold)
                    }
                    Note(stringResource(R.string.personal_warp_next))
                    MainAction(R.string.personal_warp_apply, WarpAction.APPLY, onAction)
                } else if (editable) {
                    if (active != null) Note(stringResource(R.string.personal_warp_next))
                    MainAction(R.string.personal_warp_start, WarpAction.START, onAction)
                }
                if (editable) {
                    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                        if (candidate != null) SecondaryAction(R.string.personal_warp_start, WarpAction.START, onAction)
                        SecondaryAction(R.string.personal_warp_full, WarpAction.START_FULL, onAction)
                        if (active != null) SecondaryAction(R.string.personal_warp_undo, WarpAction.UNDO, onAction)
                    }
                }
                if (editable || active != null) {
                    HorizontalDivider(color = palette.border)
                    Note(stringResource(R.string.personal_warp_file))
                    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                        if (editable) SecondaryAction(R.string.personal_warp_import, WarpAction.IMPORT, onAction)
                        if (active != null) SecondaryAction(R.string.personal_warp_export, WarpAction.EXPORT, onAction)
                    }
                }
            }
            if (largeText && canClose) SecondaryAction(R.string.action_close, WarpAction.CLOSE, onAction)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun EndpointRow(
    sample: WarpSample,
    selected: Boolean,
    recommended: Boolean,
    canPick: Boolean,
    onPick: (WarpSample) -> Unit,
) {
    val palette = LocalVelaPalette.current
    val shape = RoundedCornerShape(14.dp)
    val time = sample.rttMs?.takeIf { it > 0 }
    val totalMs = sample.totalMs
    val interactive = canPick && time != null
    val choice = if (interactive) {
        Modifier.velaFocusBorder(shape, Color.Transparent, 0.dp)
            .selectable(selected, role = Role.RadioButton, onClick = { onPick(sample) })
    } else Modifier
    Surface(
        shape = shape,
        color = if (selected) MaterialTheme.colorScheme.primaryContainer else Color.Transparent,
    ) {
        Row(
            Modifier.fillMaxWidth().then(choice).heightIn(min = 48.dp).padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (interactive) RadioButton(selected = selected, onClick = null)
            Column(Modifier.weight(1f)) {
                if (selected) Text(
                    stringResource(if (recommended) R.string.personal_warp_recommended else R.string.personal_warp_chosen),
                    color = palette.primary, style = MaterialTheme.typography.labelLarge,
                )
                FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(
                        sample.endpoint, Modifier.padding(end = 8.dp), color = palette.textPrimary,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        when {
                            time == null -> stringResource(R.string.personal_warp_missed)
                            totalMs != null -> stringResource(R.string.personal_warp_https, totalMs)
                            (sample.httpMs ?: 0) > 0 -> stringResource(R.string.personal_warp_dns_unverified)
                            else -> stringResource(R.string.personal_warp_handshake, time)
                        },
                        color = if (selected) palette.primary else palette.textMuted,
                        style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}

@Composable
private fun Note(text: String) {
    Text(text, color = LocalVelaPalette.current.textMuted, style = MaterialTheme.typography.bodyMedium)
}

@Composable
private fun MainAction(label: Int, action: WarpAction, onAction: (WarpAction) -> Unit) {
    val shape = RoundedCornerShape(16.dp)
    // A held cancel press must never commit a result that arrived mid-gesture.
    key(action) {
        Button(
            onClick = { onAction(action) }, shape = shape,
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).velaFocusBorder(shape, Color.Transparent, 0.dp),
        ) {
            Text(stringResource(label), textAlign = TextAlign.Center, style = MaterialTheme.typography.titleMedium)
        }
    }
}

@Composable
private fun SecondaryAction(label: Int, action: WarpAction, onAction: (WarpAction) -> Unit) {
    TextButton(
        onClick = { onAction(action) },
        modifier = Modifier.heightIn(min = 48.dp).velaFocusBorder(RoundedCornerShape(16.dp), Color.Transparent, 0.dp),
    ) {
        Text(stringResource(label), textAlign = TextAlign.Center)
    }
}

private fun WarpMessage.label(): Int = when (this) {
    WarpMessage.NO_REPLY -> R.string.personal_warp_no_reply
    WarpMessage.CHANGED -> R.string.personal_warp_changed
    WarpMessage.ERROR -> R.string.personal_warp_error
    WarpMessage.SAVED -> R.string.personal_warp_saved
    WarpMessage.RESTORED -> R.string.personal_warp_restored
    WarpMessage.IMPORTED -> R.string.personal_warp_imported
    WarpMessage.INVALID_FILE -> R.string.personal_warp_invalid_file
    WarpMessage.EXPORTED -> R.string.personal_warp_exported
    WarpMessage.CANCELLED -> R.string.personal_warp_cancelled
}
