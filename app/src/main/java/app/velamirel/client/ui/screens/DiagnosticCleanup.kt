package app.velamirel.client.ui.screens

import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.springPress
import app.velamirel.client.ui.mirrly.velaFocusBorder

internal enum class DiagnosticCleanup(val label: Int, val title: Int, val description: Int, val confirm: Int) {
    LOGS(R.string.diag_action_clear_logs, R.string.log_clear_confirm, R.string.diag_log_delete_info, R.string.diag_delete),
    NETWORK(R.string.diag_action_clear_cache, R.string.diag_network_reset_confirm, R.string.diag_network_reset_info, R.string.action_reset_cache),
    UPDATES(R.string.diag_cache_clear_temporary, R.string.diag_files_delete_confirm, R.string.diag_files_delete_info, R.string.diag_delete),
}

@Composable
internal fun DiagnosticCleanupButton(
    target: DiagnosticCleanup,
    enabled: Boolean = true,
    onConfirm: () -> Unit,
) {
    var pending by remember(target, enabled) { mutableStateOf(false) }
    val palette = LocalVelaPalette.current
    // Let long action labels wrap, including the object being deleted.
    Text(
        text = stringResource(target.label),
        fontSize = 13.sp,
        lineHeight = 17.sp,
        textAlign = TextAlign.Center,
        color = if (enabled) palette.textPrimary else palette.textMuted,
        modifier = Modifier
            .velaFocusBorder(RoundedCornerShape(12.dp), palette.border)
            .springPress(enabled) { pending = true }
            .heightIn(min = 48.dp)
            .padding(horizontal = 14.dp, vertical = 14.dp),
    )
    if (pending) {
        CleanupConfirmation(target, onDismiss = { pending = false }, onConfirm = onConfirm)
    }
}

@Composable
internal fun NetworkResetConfirmation(onDismiss: () -> Unit, onConfirm: () -> Unit) {
    CleanupConfirmation(DiagnosticCleanup.NETWORK, onDismiss, onConfirm)
}

@Composable
private fun CleanupConfirmation(target: DiagnosticCleanup, onDismiss: () -> Unit, onConfirm: () -> Unit) {
    val palette = LocalVelaPalette.current
    var submitted by remember(target) { mutableStateOf(false) }
    AlertDialog(
        containerColor = palette.sheetSurface,
        onDismissRequest = onDismiss,
        title = { Text(stringResource(target.title), color = palette.textPrimary) },
        text = {
            Text(
                stringResource(target.description),
                modifier = Modifier.verticalScroll(rememberScrollState()),
                color = palette.textMuted,
            )
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(android.R.string.cancel), color = palette.primary)
            }
        },
        confirmButton = {
            TextButton(onClick = {
                if (!submitted) {
                    submitted = true
                    onDismiss()
                    onConfirm()
                }
            }) {
                Text(stringResource(target.confirm), color = palette.warning)
            }
        },
    )
}
