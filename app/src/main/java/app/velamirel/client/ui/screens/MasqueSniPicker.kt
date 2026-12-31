package app.velamirel.client.ui.screens

import android.view.KeyEvent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.error
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import app.velamirel.client.R
import app.velamirel.client.core.MasqueSni
import app.velamirel.client.ui.mirrly.velaFocusBorder

@Composable
internal fun MasqueSniPicker(value: String, onSave: (String) -> Unit) {
    var open by remember(value) { mutableStateOf(false) }
    val title = stringResource(R.string.title_masque_sni)
    val auto = stringResource(R.string.value_auto)
    val colors = MaterialTheme.colorScheme
    Row(
        Modifier.fillMaxWidth().testTag("sni-picker")
            .velaFocusBorder(MaterialTheme.shapes.medium, Color.Transparent, 0.dp)
            .clickable(role = Role.Button) { open = true }
            .heightIn(min = 56.dp).padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(painterResource(R.drawable.ic_vela_warp), null, Modifier.size(22.dp), tint = colors.primary)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = colors.onSurface)
            Text(value.ifBlank { auto }, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
        }
        Icon(painterResource(R.drawable.ic_vela_chevron), null, Modifier.size(16.dp).rotate(-90f),
            tint = colors.onSurfaceVariant)
    }
    if (open) {
        val state = rememberSniPickerState(value, onSave) { open = false }
        SniDialog(state) { open = false }
    }
}

@Composable
private fun SniDialog(state: SniPickerState, dismiss: () -> Unit) {
    val editable = state.ready && !state.busy && !state.running
    Dialog(
        onDismissRequest = {
            if (state.running) state.stop() else if (!state.busy) dismiss()
        },
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        val focus = LocalFocusManager.current
        val input = LocalInputModeManager.current
        val saveFocus = remember { FocusRequester() }
        val colors = MaterialTheme.colorScheme
        Surface(
            modifier = Modifier.safeDrawingPadding().padding(12.dp).widthIn(max = 480.dp).fillMaxWidth(),
            shape = MaterialTheme.shapes.extraLarge,
        ) {
            Column {
                Column(
                    Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(stringResource(R.string.title_masque_sni), Modifier.semantics { heading() },
                        style = MaterialTheme.typography.titleLarge)
                    Text(stringResource(R.string.sni_help), color = colors.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium)
                    Column(Modifier.selectableGroup()) {
                        SniOption(stringResource(R.string.value_auto), "sni-auto", state.choice == "", editable) {
                            if (input.inputMode == InputMode.Touch) focus.clearFocus()
                            state.choose("")
                        }
                        SniOption(stringResource(R.string.sni_custom), "sni-custom", state.choice == null, editable) {
                            if (input.inputMode == InputMode.Touch) focus.clearFocus()
                            state.choose(null)
                        }
                    }
                    if (state.choice == null) SniInput(state, editable, saveFocus)
                    SniCheck(state, editable)
                    HorizontalDivider(color = colors.outlineVariant)
                    SniCatalog(state)
                }
                HorizontalDivider(color = colors.outlineVariant)
                SniActions(state, editable, saveFocus, dismiss)
            }
        }
    }
}

@Composable
private fun SniInput(state: SniPickerState, editable: Boolean, saveFocus: FocusRequester) {
    val invalid = state.raw.isNotEmpty() && MasqueSni.normalizeCustom(state.raw) == null
    val message = stringResource(R.string.sni_invalid)
    val keyboard = LocalSoftwareKeyboardController.current
    fun finishInput() {
        keyboard?.hide()
        if (state.canSave) saveFocus.requestFocus()
    }
    OutlinedTextField(
        value = state.raw, onValueChange = { state.edit(it) }, enabled = editable,
        modifier = Modifier.fillMaxWidth().testTag("sni-input")
            .onPreviewKeyEvent { event ->
                val key = event.nativeKeyEvent
                if (key.action != KeyEvent.ACTION_DOWN || key.keyCode != KeyEvent.KEYCODE_DPAD_DOWN ||
                    !key.hasNoModifiers() || !state.canSave) return@onPreviewKeyEvent false
                finishInput()
                true
            }
            .semantics { if (invalid) error(message) },
        label = { Text(stringResource(R.string.sni_domain)) },
        singleLine = true, isError = invalid,
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.Uri, autoCorrectEnabled = false, imeAction = ImeAction.Done,
        ),
        keyboardActions = KeyboardActions(onDone = { finishInput() }),
    )
    if (invalid) Text(message, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
}

@Composable
private fun SniCheck(state: SniPickerState, editable: Boolean) {
    val colors = MaterialTheme.colorScheme
    val action = Modifier.fillMaxWidth().heightIn(min = 48.dp)
    if (state.choice == "") {
        if (state.saved.isNotEmpty()) {
            Text(stringResource(R.string.sni_saved, state.network, state.saved), Modifier.testTag("sni-saved"),
                style = MaterialTheme.typography.bodyLarge)
            TextButton(onClick = { state.clearResult() }, enabled = editable, modifier = action.testTag("sni-reset")) {
                Text(stringResource(R.string.sni_reset), textAlign = TextAlign.Center)
            }
        } else if (state.network.isNotEmpty()) {
            Text(state.network, color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
        }
        if (state.running) {
            OutlinedButton(onClick = { state.stop() }, modifier = action.testTag("sni-stop")) {
                Text(stringResource(R.string.sni_stop), textAlign = TextAlign.Center)
            }
            LinearProgressIndicator(Modifier.fillMaxWidth().testTag("sni-progress"))
        } else {
            val focus = LocalFocusManager.current
            OutlinedButton(
                onClick = { focus.clearFocus(); state.search() },
                enabled = editable, modifier = action.testTag("sni-check"),
            ) {
                Text(stringResource(R.string.sni_check), textAlign = TextAlign.Center)
            }
        }
    } else {
        Text(stringResource(R.string.sni_check_auto), color = colors.onSurfaceVariant,
            style = MaterialTheme.typography.bodyMedium)
    }
    if (state.status.isNotBlank()) {
        Text(state.status, Modifier.testTag("sni-result").semantics {
            if (!state.running) liveRegion = LiveRegionMode.Polite
        }, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun SniActions(state: SniPickerState, editable: Boolean, saveFocus: FocusRequester, dismiss: () -> Unit) {
    // A TV dialog can still be in touch mode when the software keyboard returns control.
    val remote = !tideOnPhone()
    val save: @Composable (Modifier) -> Unit = { modifier ->
        val enabled = editable && state.canSave
        Button(
            onClick = { state.save() }, enabled = enabled,
            modifier = modifier.heightIn(min = 48.dp).testTag("sni-save")
                .focusRequester(saveFocus).focusProperties { if (remote) canFocus = enabled }
                .velaFocusBorder(CircleShape, Color.Transparent, 0.dp),
        ) {
            Text(stringResource(R.string.action_save), textAlign = TextAlign.Center)
        }
    }
    val cancel: @Composable (Modifier) -> Unit = { modifier ->
        val enabled = !state.busy && !state.running
        TextButton(
            onClick = dismiss, enabled = enabled,
            modifier = modifier.heightIn(min = 48.dp).testTag("sni-cancel")
                .focusProperties { if (remote) canFocus = enabled }
                .velaFocusBorder(CircleShape, Color.Transparent, 0.dp),
        ) {
            Text(stringResource(android.R.string.cancel), textAlign = TextAlign.Center)
        }
    }
    val footer = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)
    if (LocalDensity.current.fontScale > 1.3f) {
        Column(footer) {
            save(Modifier.fillMaxWidth())
            cancel(Modifier.fillMaxWidth())
        }
    } else {
        Row(footer, horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            cancel(Modifier.weight(1f))
            save(Modifier.weight(1f))
        }
    }
}

@Composable
private fun SniOption(label: String, tag: String, selected: Boolean, enabled: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().testTag(tag)
            .velaFocusBorder(MaterialTheme.shapes.medium, Color.Transparent, 0.dp)
            .selectable(selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .heightIn(min = 48.dp).padding(8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        RadioButton(selected = selected, enabled = enabled, onClick = null)
        Text(label, style = MaterialTheme.typography.bodyLarge)
    }
}
