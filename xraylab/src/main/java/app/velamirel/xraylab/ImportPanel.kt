package app.velamirel.xraylab

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp

@Composable
internal fun ImportBackButton(back: () -> Unit) {
    val label = stringResource(R.string.xr_back)
    IconButton(onClick = back, modifier = Modifier.semantics { contentDescription = label }) {
        val color = MaterialTheme.colorScheme.onSurface
        Canvas(Modifier.size(24.dp)) {
            val left = Offset(4.dp.toPx(), center.y)
            val stroke = 2.dp.toPx()
            for (end in listOf(Offset(20f, 12f), Offset(11f, 5f), Offset(11f, 19f))) {
                drawLine(color, left, Offset(end.x.dp.toPx(), end.y.dp.toPx()), stroke, StrokeCap.Round)
            }
        }
    }
}

@Composable
internal fun ImportGroup(content: @Composable ColumnScope.() -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ImportPanel(
    vm: XrayViewModel, editable: Boolean, openDocument: (() -> Unit)?, close: (() -> Unit)?,
    qrImport: QrImportAction? = null,
) {
    val draft = vm.draft
    val focus = LocalFocusManager.current
    var details by rememberSaveable { mutableStateOf(false) }
    ImportGroup {
        Text(stringResource(R.string.xr_new_import), style = MaterialTheme.typography.titleMedium)
        OutlinedTextField(
            value = draft.text, onValueChange = vm::changeDraft, enabled = editable,
            minLines = 1, maxLines = 3, isError = draft.tooLong,
            label = { Text(stringResource(R.string.xr_link)) },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
            visualTransformation = PasswordVisualTransformation(),
            shape = MaterialTheme.shapes.small,
            modifier = Modifier.fillMaxWidth(),
        )
        if (draft.tooLong) {
            Text(stringResource(R.string.xr_paste_limit, MAX_PASTE), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error)
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            val padding = PaddingValues(horizontal = 14.dp, vertical = 10.dp)
            if (draft.canRead) {
                Button(onClick = { focus.clearFocus(); vm.previewDraft() }, enabled = editable, contentPadding = padding) {
                    Text(stringResource(R.string.xr_preview_action))
                }
            }
            if (openDocument != null) OutlinedButton(onClick = { focus.clearFocus(); openDocument() }, enabled = editable, contentPadding = padding) {
                Text(stringResource(R.string.xr_txt))
            }
            if (qrImport != null) OutlinedButton(
                onClick = { focus.clearFocus(); qrImport.pick() },
                enabled = editable && qrImport.available,
                contentPadding = padding,
            ) { Text(stringResource(R.string.xr_qr_image)) }
            if (close != null || draft.text.isNotEmpty() || draft.tooLong) {
                TextButton(onClick = { focus.clearFocus(); if (close != null) close() else vm.changeDraft("") },
                    enabled = editable) {
                    Text(stringResource(if (close != null) R.string.xr_cancel else R.string.xr_empty_input))
                }
            }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Hint(stringResource(R.string.xr_txt_hint))
        TextButton(onClick = { details = !details }, contentPadding = PaddingValues(horizontal = 2.dp)) {
            Text(stringResource(if (details) R.string.xr_import_collapse else R.string.xr_formats))
        }
        if (details) Hint(stringResource(R.string.xr_import_hint, Vless.MAX_PROFILES, MAX_SOURCES))
    }
}
