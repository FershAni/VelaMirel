package app.velamirel.xraylab

import androidx.compose.foundation.border
import androidx.compose.foundation.focusable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy

private val DocumentKind.titleRes: Int
    get() = when (this) {
        DocumentKind.TEXT -> R.string.xr_doc_text
        DocumentKind.JSON_LINKS -> R.string.xr_doc_json_links
        DocumentKind.BASE64 -> R.string.xr_doc_base64
        DocumentKind.XRAY_JSON -> R.string.xr_doc_xray
        DocumentKind.SING_BOX_JSON -> R.string.xr_doc_sing_json
        DocumentKind.SING_BOX_BPF -> R.string.xr_doc_sing_bpf
        DocumentKind.CLASH -> R.string.xr_doc_clash
        DocumentKind.OPEN_VPN -> R.string.xr_doc_openvpn
        DocumentKind.HAPP -> R.string.xr_doc_happ
        DocumentKind.HAPP_CRYPT -> R.string.xr_doc_crypt
        DocumentKind.UNKNOWN -> R.string.xr_doc_unknown
    }

@Composable
internal fun DocumentConfirmation(
    document: ProfileDocument,
    capacity: ImportCapacity,
    editable: Boolean,
    dismiss: () -> Unit,
    accept: () -> Unit,
) {
    val previewOnly = when (document.kind) {
        DocumentKind.OPEN_VPN, DocumentKind.HAPP_CRYPT, DocumentKind.UNKNOWN -> true
        DocumentKind.SING_BOX_BPF -> document.report == null
        else -> false
    }
    val canAdd = !previewOnly && (capacity.localAdd > 0 || capacity.newSources > 0)
    AlertDialog(
        onDismissRequest = dismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        containerColor = MaterialTheme.colorScheme.surface,
        shape = MaterialTheme.shapes.medium,
        title = { Text(stringResource(document.kind.titleRes), style = MaterialTheme.typography.titleLarge) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                when {
                    document.kind == DocumentKind.OPEN_VPN -> OpenVpnDetails(document.openVpn)
                    document.kind == DocumentKind.HAPP_CRYPT -> {
                        if (document.batch.happ > 1) {
                            PreviewLine(stringResource(R.string.xr_txt_happ, document.batch.happ), strong = true)
                        }
                        PreviewLine(stringResource(R.string.xr_happ_external))
                    }
                    document.kind == DocumentKind.UNKNOWN -> PreviewLine(stringResource(R.string.xr_doc_unsupported))
                    previewOnly -> PreviewLine(stringResource(R.string.xr_doc_no_config))
                    else -> ImportDetails(document, capacity)
                }
                ProviderNotices(document.batch.notices)
                if (previewOnly && document.batch.skipped > 0) {
                    PreviewLine(stringResource(R.string.xr_txt_skipped, document.batch.skipped))
                }
                for ((reason, count) in document.textReasons) {
                    val label = stringResource(reason.labelRes(json = false))
                    PreviewLine(stringResource(R.string.xr_import_reason_count, label, count))
                }
            }
        },
        confirmButton = {
            if (canAdd) {
                Button(onClick = accept, enabled = editable) { Text(stringResource(R.string.xr_import)) }
            } else {
                TextButton(onClick = dismiss) { Text(stringResource(R.string.xr_close_preview)) }
            }
        },
        dismissButton = {
            if (canAdd) TextButton(onClick = dismiss) { Text(stringResource(R.string.xr_cancel)) }
        },
    )
}

@Composable
private fun ProviderNotices(notices: HappNotices) {
    notices.expiresAtSeconds?.let { expiry ->
        val expired = expiry <= System.currentTimeMillis() / 1000
        PreviewLine(stringResource(if (expired) R.string.xr_feed_expired else R.string.xr_feed_timed), strong = true)
    }
    if (notices.limited > 0) PreviewLine(stringResource(R.string.xr_feed_limited, notices.limited))
    if (notices.unknownVersion > 0) PreviewLine(stringResource(R.string.xr_feed_version, notices.unknownVersion))
    if (notices.malformed > 0) PreviewLine(stringResource(R.string.xr_feed_malformed, notices.malformed))
}

@Composable
private fun OpenVpnDetails(profile: OpenVpnPreview?) {
    if (profile == null) {
        PreviewLine(stringResource(R.string.xr_doc_unsupported))
        return
    }
    PreviewLine(stringResource(R.string.xr_doc_servers, profile.servers), strong = true)
    val protocol = if (profile.transport.isEmpty()) stringResource(R.string.xr_doc_unspecified) else profile.transport
    PreviewLine(stringResource(R.string.xr_doc_protocol, protocol))
    if (profile.needsFiles) PreviewLine(stringResource(R.string.xr_doc_external_files))
    if (profile.credentials) PreviewLine(stringResource(R.string.xr_doc_credentials))
    HorizontalDivider(Modifier.padding(vertical = 4.dp))
    PreviewLine(stringResource(R.string.xr_doc_openvpn_preview))
}

@Composable
private fun ImportDetails(document: ProfileDocument, capacity: ImportCapacity) {
    val batch = document.batch
    val report = document.report
    val protocols = remember(batch) { batch.profiles.protocolSummary() }
    if (protocols.isNotEmpty()) PreviewLine(stringResource(R.string.xa_protocols, protocols))
    if (capacity.localAdd > 0) {
        PreviewLine(stringResource(R.string.xr_doc_local, capacity.localAdd), strong = true)
    }
    if (capacity.newSources > 0) {
        PreviewLine(stringResource(R.string.xr_doc_requests, capacity.newSources), strong = true)
    }
    if (batch.sources.isEmpty() && batch.profiles.isEmpty()) {
        PreviewLine(stringResource(R.string.xr_doc_no_profiles), strong = true)
    }
    if (batch.duplicates > 0) PreviewLine(stringResource(R.string.xr_doc_duplicates, batch.duplicates))
    if (capacity.alreadyKnown > 0) PreviewLine(stringResource(R.string.xr_doc_known, capacity.alreadyKnown))
    if (capacity.full > 0) PreviewLine(stringResource(R.string.xr_doc_full, capacity.full))
    if (batch.happ > 0) PreviewLine(stringResource(R.string.xr_txt_happ, batch.happ))
    if (batch.skipped > 0) {
        PreviewLine(stringResource(R.string.xr_txt_skipped, batch.skipped))
        if (report != null) {
            val reasons = remember(report) {
                report.counts.entries.filter { it.key != ImportReason.DUPLICATE && it.value > 0 }
                    .sortedByDescending { it.value }
            }
            for ((reason, count) in reasons) {
                val label = stringResource(reason.labelRes(report.json && !report.clash))
                PreviewLine(stringResource(R.string.xr_import_reason_count, label, count))
            }
        }
    }
    if ((report?.json == true || report?.clash == true) && capacity.localAdd > 0) {
        PreviewLine(stringResource(R.string.xr_doc_profiles_only))
    }
    if (capacity.newSources > 0) {
        // Only a validated host is suitable for display. Paths and queries may contain credentials.
        val hosts = remember(batch, capacity) {
            capacity.sourceIndices.map { SubscriptionHttp.url(batch.sources[it]).host }.distinct()
        }
        HorizontalDivider(Modifier.padding(vertical = 4.dp))
        PreviewLine(stringResource(R.string.xr_doc_trust))
        for (host in hosts) PreviewLine(host, strong = true)
    }
}

/** Separate focus stops keep long explanations and domain lists reachable from a TV remote. */
@Composable
private fun PreviewLine(text: String, strong: Boolean = false) {
    var focused by remember(text) { mutableStateOf(false) }
    val colors = MaterialTheme.colorScheme
    Text(
        text,
        modifier = Modifier.fillMaxWidth()
            .onFocusChanged { focused = it.isFocused }
            .focusable()
            .border(2.dp, if (focused) colors.primary else Color.Transparent, MaterialTheme.shapes.small)
            .padding(horizontal = 6.dp, vertical = 4.dp),
        style = if (strong) MaterialTheme.typography.titleSmall else MaterialTheme.typography.bodyMedium,
        color = if (strong) colors.onSurface else colors.onSurfaceVariant,
    )
}
