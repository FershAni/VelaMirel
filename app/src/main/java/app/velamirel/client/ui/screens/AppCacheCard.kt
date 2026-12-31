package app.velamirel.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.core.VelaDiagnosticsFormatter
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.update.AppCacheUsage
import app.velamirel.client.update.CacheMaintenance
import app.velamirel.client.update.VelaAppUpdater
import java.io.IOException

@Composable
internal fun AppCacheCard(onClearNetworkCache: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val palette = LocalVelaPalette.current
    var pending by remember { mutableStateOf<CacheMaintenance?>(CacheMaintenance.MEASURE) }
    var usage by remember { mutableStateOf<AppCacheUsage?>(null) }
    var messageRes by remember { mutableStateOf<Int?>(null) }

    LaunchedEffect(pending) {
        val operation = pending ?: return@LaunchedEffect
        messageRes = try {
            val result = VelaAppUpdater.maintainFileCache(context, operation)
            usage = result
            when {
                operation == CacheMaintenance.MEASURE -> null
                result.cleanupBusy -> R.string.diag_cache_busy
                result.failedFiles > 0 -> R.string.diag_cache_failure
                result.removedBytes > 0 -> R.string.diag_cache_removed
                else -> R.string.diag_cache_no_temporary
            }
        } catch (_: IOException) {
            R.string.diag_cache_failure
        } catch (_: SecurityException) {
            R.string.diag_cache_failure
        }
        pending = null
    }

    MirrlyGroupCard {
        Column(
            modifier = Modifier.fillMaxWidth().padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                stringResource(R.string.diag_cache_title),
                color = palette.textPrimary,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
            )
            val measured = usage
            if (measured != null) {
                Text(
                    stringResource(
                        R.string.diag_cache_usage,
                        VelaDiagnosticsFormatter.formatBytes(measured.diskBytes),
                        VelaDiagnosticsFormatter.formatBytes(measured.temporaryBytes),
                    ),
                    color = palette.textMuted,
                    fontSize = 12.sp,
                )
            }
            val status = messageRes
            if (status != null) {
                val text = if (status == R.string.diag_cache_removed && measured != null) {
                    stringResource(status, VelaDiagnosticsFormatter.formatBytes(measured.removedBytes))
                } else {
                    stringResource(status)
                }
                Text(text, color = palette.textMuted, fontSize = 12.sp)
            }
            DiagnosticCleanupButton(
                target = DiagnosticCleanup.UPDATES,
                enabled = pending == null,
                onConfirm = { pending = CacheMaintenance.REMOVE_TEMPORARY },
            )
        }
    }
    MirrlyGroupCard {
        Column(
            modifier = Modifier.fillMaxWidth().padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                stringResource(R.string.diag_network_reset_info),
                color = palette.textMuted,
                fontSize = 12.sp,
                lineHeight = 16.sp,
            )
            DiagnosticCleanupButton(DiagnosticCleanup.NETWORK, onConfirm = onClearNetworkCache)
        }
    }
}
