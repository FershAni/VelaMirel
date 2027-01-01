package app.velamirel.client.ui.screens

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.BuildConfig
import app.velamirel.client.R
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.update.AppUpdateState
import app.velamirel.client.update.UpdateKind
import app.velamirel.client.update.UpdateReleaseInfo
import java.io.File
import java.util.Locale

@StringRes
internal fun UpdateKind.titleRes(): Int = when (this) {
    UpdateKind.MAIN -> R.string.update_kind_main
    UpdateKind.FIX -> R.string.update_kind_fix
    UpdateKind.HOTFIX -> R.string.update_kind_hotfix
}

@StringRes
private fun updateErrorText(code: String): Int = when (code) {
    "signature_failed" -> R.string.update_err_signature
    "invalid_apk" -> R.string.update_err_invalid_apk
    "wrong_package" -> R.string.update_err_wrong_package
    "wrong_version" -> R.string.update_err_wrong_version
    "sha256_mismatch" -> R.string.update_err_sha256
    "checksum_failed" -> R.string.update_err_checksum
    "download_failed" -> R.string.update_err_download
    "no_apk" -> R.string.update_err_no_apk
    else -> R.string.update_err_check
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AppUpdateSheet(
    visible: Boolean,
    state: AppUpdateState,
    onDismiss: () -> Unit,
    onCheckAgain: () -> Unit,
    onDownload: (UpdateReleaseInfo) -> Unit,
    onInstall: (File) -> Unit,
    onOpenGitHub: (String) -> Unit,
) {
    val palette = LocalVelaPalette.current
    val release = when (state) {
        is AppUpdateState.Available -> state.info
        is AppUpdateState.Downloading -> state.info
        is AppUpdateState.ReadyToInstall -> state.info
        is AppUpdateState.Error -> state.info
        else -> null
    }
    MirrlyBottomSheet(
        visible = visible,
        onDismiss = onDismiss,
        title = stringResource(release?.kind?.titleRes() ?: R.string.update_sheet_title),
    ) {
        val scroll = key(release?.tagName, state::class, (state as? AppUpdateState.ReadyToInstall)?.verifying) {
            rememberScrollState()
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(scroll),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            val publishedVersion = when (state) {
                is AppUpdateState.NoUpdate -> state.publishedVersion
                is AppUpdateState.Error -> state.publishedVersion
                else -> release?.version
            }
            if (publishedVersion != null) {
                Text(
                    text = stringResource(R.string.update_versions, BuildConfig.VERSION_NAME, publishedVersion),
                    color = palette.textPrimary,
                    fontSize = 14.sp,
                    lineHeight = 20.sp,
                )
            }
            when (state) {
                is AppUpdateState.Idle, is AppUpdateState.Checking -> {
                    MirrlyGroupCard {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.update_checking),
                                color = palette.textPrimary,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Medium,
                            )
                            LinearProgressIndicator(
                                modifier = Modifier.fillMaxWidth(),
                                color = palette.primary,
                                trackColor = palette.border,
                            )
                        }
                    }
                }
                is AppUpdateState.NoUpdate -> {
                    MirrlyGroupCard {
                        Text(
                            text = stringResource(
                                if (state.installedIsNewer) R.string.update_installed_newer else R.string.update_up_to_date
                            ),
                            color = palette.primary,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.padding(14.dp),
                        )
                    }
                }
                is AppUpdateState.Available -> {
                    val info = state.info
                    MirrlyGroupCard {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.update_before_install),
                                color = palette.textPrimary,
                                fontSize = 14.sp,
                                lineHeight = 20.sp,
                            )
                            Text(
                                text = "${info.apkAsset.name} · ${formatMb(info.apkAsset.sizeBytes)}",
                                color = palette.textMuted,
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                    }
                }
                is AppUpdateState.Downloading -> {
                    val progress = if (state.totalBytes > 0L) {
                        (state.bytesRead.toFloat() / state.totalBytes.toFloat()).coerceIn(0f, 1f)
                    } else 0f
                    MirrlyGroupCard {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.update_downloading),
                                color = palette.textPrimary,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Medium,
                            )
                            if (state.totalBytes > 0L) {
                                LinearProgressIndicator(
                                    progress = { progress },
                                    modifier = Modifier.fillMaxWidth(),
                                    color = palette.primary,
                                    trackColor = palette.border,
                                )
                                Text(
                                    text = "${formatMb(state.bytesRead)} / ${formatMb(state.totalBytes)} (${(progress * 100f).toInt()}%)",
                                    color = palette.textMuted,
                                    fontSize = 12.sp,
                                    fontFamily = FontFamily.Monospace,
                                )
                            } else {
                                LinearProgressIndicator(
                                    modifier = Modifier.fillMaxWidth(),
                                    color = palette.primary,
                                    trackColor = palette.border,
                                )
                            }
                        }
                    }
                }
                is AppUpdateState.ReadyToInstall -> {
                    MirrlyGroupCard {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = stringResource(
                                    if (state.verifying) R.string.update_verifying else R.string.update_verified
                                ),
                                color = palette.primary,
                                fontSize = 14.sp,
                                lineHeight = 20.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                            )
                            Text(
                                text = stringResource(R.string.update_install_perm_note),
                                color = palette.textMuted,
                                fontSize = 14.sp,
                                lineHeight = 20.sp,
                            )
                        }
                    }
                }
                is AppUpdateState.Error -> {
                    MirrlyGroupCard {
                        Text(
                            text = stringResource(updateErrorText(state.code)),
                            color = palette.warning,
                            fontSize = 14.sp,
                            lineHeight = 20.sp,
                            modifier = Modifier.padding(14.dp).semantics { liveRegion = LiveRegionMode.Polite },
                        )
                    }
                }
            }
            if (state is AppUpdateState.Available || state is AppUpdateState.ReadyToInstall) {
                val notes = remember(release?.releaseNotes) {
                    releaseNotesForDisplay(release?.releaseNotes.orEmpty())
                }
                if (notes.isNotEmpty()) {
                    Text(
                        text = notes,
                        color = palette.textPrimary,
                        fontSize = 14.sp,
                        lineHeight = 20.sp,
                    )
                }
            }
        }

        val hasActions = state is AppUpdateState.Available ||
            state is AppUpdateState.ReadyToInstall || state is AppUpdateState.Error
        FlowRow(
            modifier = Modifier.fillMaxWidth().padding(top = if (hasActions) 12.dp else 0.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            when (state) {
                is AppUpdateState.Available -> {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.update_open_github),
                        active = false,
                        maxLines = 2,
                        onClick = { onOpenGitHub(state.info.htmlUrl) },
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.update_download_btn),
                        active = true,
                        onClick = { onDownload(state.info) },
                    )
                }
                is AppUpdateState.ReadyToInstall -> MirrlyOutlinePill(
                    label = stringResource(R.string.update_install_btn),
                    active = true,
                    enabled = !state.verifying,
                    onClick = { onInstall(state.apkFile) },
                )
                is AppUpdateState.Error -> MirrlyOutlinePill(
                    label = stringResource(R.string.action_retry),
                    active = true,
                    onClick = {
                        if (state.code == "download_failed" && state.info != null) {
                            onDownload(state.info)
                        } else {
                            onCheckAgain()
                        }
                    },
                )
                else -> Unit
            }
        }
    }
}

private fun formatMb(bytes: Long): String {
    val mb = bytes / (1024.0 * 1024.0)
    return String.format(Locale.US, "%.1f MB", mb)
}
