package app.velamirel.client.ui.screens

import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import app.velamirel.client.R
import app.velamirel.client.ui.HomeShortcutState
import app.velamirel.client.ui.changeLauncherIcon
import app.velamirel.client.ui.currentLauncherClassic
import app.velamirel.client.ui.homeShortcutState
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyActionRow
import app.velamirel.client.ui.requestHomeShortcut
import app.velamirel.client.ui.updatePinnedHomeIcon
import kotlinx.coroutines.launch

@Composable
private fun iconName(classic: Boolean) =
    stringResource(if (classic) R.string.launcher_classic else R.string.launcher_modern)

@Composable
internal fun LauncherAppearanceRow() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var active by remember(context) { mutableStateOf(currentLauncherClassic(context)) }
    var selected by remember { mutableStateOf<Boolean?>(null) }
    var busy by remember { mutableStateOf(false) }
    MirrlyActionRow(
        iconRes = R.drawable.ic_vela_sail,
        title = stringResource(R.string.launcher_title),
        valueText = active?.let { iconName(it) },
        trailingChevron = true,
        onClick = {
            active = currentLauncherClassic(context)
            selected = active ?: false
        },
    )
    val choice = selected ?: return
    var shortcut by remember { mutableStateOf(HomeShortcutState.UNAVAILABLE) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        scope.launch { shortcut = homeShortcutState(context) }
    }

    fun applyChoice(shortcutOnly: Boolean) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                val ok = when {
                    !shortcutOnly -> changeLauncherIcon(context, choice)
                    shortcut == HomeShortcutState.PINNED -> updatePinnedHomeIcon(context, choice)
                    else -> requestHomeShortcut(context, choice)
                }
                active = currentLauncherClassic(context)
                if (ok) selected = null else {
                    shortcut = homeShortcutState(context)
                    Toast.makeText(context, R.string.launcher_failed, Toast.LENGTH_SHORT).show()
                }
            } finally {
                busy = false
            }
        }
    }

    val palette = LocalVelaPalette.current
    AlertDialog(
        onDismissRequest = { if (!busy) selected = null },
        title = { Text(stringResource(R.string.launcher_title)) },
        containerColor = palette.bg,
        textContentColor = palette.textPrimary,
        text = {
            Column(
                Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(Modifier.fillMaxWidth().selectableGroup(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    for (classic in listOf(false, true)) {
                        val icon = remember(context, classic) {
                            val res = if (classic) R.mipmap.ic_classic_launcher else R.mipmap.ic_launcher
                            requireNotNull(context.getDrawable(res)).toBitmap(192, 192).asImageBitmap()
                        }
                        val chosen = classic == choice
                        val shape = RoundedCornerShape(16.dp)
                        Column(
                            modifier = Modifier.weight(1f).clip(shape)
                                .background(if (chosen) palette.primary.copy(alpha = .1f) else palette.sheetSurface)
                                .border(if (chosen) 2.dp else 1.dp, if (chosen) palette.primary else palette.border, shape)
                                .selectable(chosen, enabled = !busy, role = Role.RadioButton) { selected = classic }
                                .padding(horizontal = 4.dp, vertical = 12.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Image(icon, null, Modifier.size(56.dp))
                            Text(iconName(classic), textAlign = TextAlign.Center)
                        }
                    }
                }
                if (choice != active) Text(stringResource(R.string.launcher_warning), color = palette.warning)
                Button(onClick = { applyChoice(false) }, enabled = !busy && choice != active, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.launcher_change), textAlign = TextAlign.Center)
                }
                if (shortcut != HomeShortcutState.UNAVAILABLE) {
                    Text(stringResource(R.string.launcher_pin_hint), color = palette.textMuted)
                    OutlinedButton(onClick = { applyChoice(true) }, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                        val label = if (shortcut == HomeShortcutState.PINNED) R.string.launcher_update_pin else R.string.launcher_pin
                        Text(stringResource(label), textAlign = TextAlign.Center)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { selected = null }, enabled = !busy) {
                Text(stringResource(R.string.action_close))
            }
        },
    )
}
