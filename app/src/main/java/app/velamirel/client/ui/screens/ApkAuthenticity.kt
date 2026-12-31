package app.velamirel.client.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyActionRow
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.update.ApkSignerCheck
import app.velamirel.client.update.GitHubSigner
import app.velamirel.client.update.compareGitHub
import app.velamirel.client.update.readSignerReadme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun ApkAuthenticity() {
    var visible by rememberSaveable { mutableStateOf(false) }
    val title = stringResource(R.string.apk_check_title)
    MirrlyActionRow(
        iconRes = R.drawable.ic_vela_diagnostics,
        title = title,
        trailingChevron = true,
        onClick = { visible = true },
    )
    MirrlyBottomSheet(visible = visible, onDismiss = { visible = false }, title = title) {
        val app = LocalContext.current.applicationContext
        val check by produceState<ApkSignerCheck?>(null, app) {
            value = withContext(Dispatchers.IO) { ApkSignerCheck.installed(app) }
        }
        ApkAuthenticityContent(check)
    }
}

@Composable
internal fun ColumnScope.ApkAuthenticityContent(
    check: ApkSignerCheck?,
    readme: suspend () -> String? = ::readSignerReadme,
) {
    val context = LocalContext.current
    val palette = LocalVelaPalette.current
    val fingerprints = check?.fingerprints.orEmpty()
    var checking by remember(check) { mutableStateOf(false) }
    var online by remember(check) { mutableStateOf<GitHubSigner?>(null) }
    if (checking && check != null) {
        LaunchedEffect(check) {
            online = check.compareGitHub(readme())
            checking = false
        }
    }
    val (status, detail) = when {
        check == null -> R.string.apk_check_loading to null
        fingerprints.isEmpty() -> R.string.apk_check_unavailable to R.string.apk_check_unavailable_info
        online == GitHubSigner.MISMATCH && check.matchesOfficial ->
            R.string.apk_check_disagreement to R.string.apk_check_match_info
        check.matchesOfficial -> R.string.apk_check_match to R.string.apk_check_match_info
        else -> R.string.apk_check_mismatch to R.string.apk_check_mismatch_info
    }
    Column(
        Modifier.fillMaxWidth().weight(1f, fill = false).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            stringResource(status), fontWeight = FontWeight.SemiBold, fontSize = 17.sp, lineHeight = 22.sp,
            color = if (status == R.string.apk_check_mismatch || status == R.string.apk_check_disagreement) {
                palette.danger
            } else palette.textPrimary,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
        if (detail != null) Text(stringResource(detail), color = palette.textPrimary, fontSize = 14.sp, lineHeight = 20.sp)
        if (fingerprints.isNotEmpty()) {
            MirrlyOutlinePill(
                label = stringResource(if (checking) R.string.apk_check_github_loading else R.string.apk_check_github),
                active = true,
                enabled = !checking,
                maxLines = 3,
                onClick = {
                    online = null
                    checking = true
                },
            )
            online?.let { result ->
                val message = when (result) {
                    GitHubSigner.MATCH -> R.string.apk_check_github_match
                    GitHubSigner.MISMATCH -> R.string.apk_check_github_mismatch
                    GitHubSigner.CONFLICT -> R.string.apk_check_github_conflict
                    GitHubSigner.UNAVAILABLE -> R.string.apk_check_github_unavailable
                }
                val warning = result == GitHubSigner.MISMATCH || result == GitHubSigner.CONFLICT
                Text(
                    stringResource(message), fontSize = 14.sp, lineHeight = 20.sp,
                    color = if (warning) palette.danger else palette.textPrimary,
                    fontWeight = if (warning) FontWeight.Bold else FontWeight.Medium,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
            val label = stringResource(R.string.apk_check_label)
            MirrlyGroupCard(borderColor = palette.primary.copy(alpha = .35f)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(label, color = palette.textMuted, fontSize = 13.sp, lineHeight = 18.sp)
                    for (hash in fingerprints) {
                        Text(
                            hash.chunked(16).joinToString("\n"),
                            fontFamily = FontFamily.Monospace, fontSize = 16.sp, lineHeight = 22.sp,
                            color = palette.textPrimary,
                            modifier = Modifier.clearAndSetSemantics { contentDescription = hash },
                        )
                    }
                    MirrlyOutlinePill(
                        label = stringResource(if (fingerprints.size == 1) R.string.apk_check_copy else R.string.apk_check_copy_all),
                        active = true,
                        maxLines = 3,
                        onClick = { copyFingerprints(context, label, fingerprints) },
                    )
                }
            }
            Text(stringResource(R.string.apk_check_note), color = palette.textMuted, fontSize = 13.sp, lineHeight = 18.sp)
        }
    }
}

private fun copyFingerprints(context: Context, label: String, fingerprints: List<String>) {
    val copied = try {
        val clipboard = context.getSystemService(ClipboardManager::class.java)
        clipboard?.setPrimaryClip(ClipData.newPlainText(label, fingerprints.joinToString("\n")))
        clipboard != null
    } catch (_: RuntimeException) {
        false
    }
    if (!copied || Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
        val message = if (copied) R.string.copied_to_clipboard else R.string.clipboard_unavailable
        Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
    }
}
