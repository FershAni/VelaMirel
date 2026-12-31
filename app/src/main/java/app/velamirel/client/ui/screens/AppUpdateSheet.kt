package app.velamirel.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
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
import app.velamirel.client.update.UpdateReleaseInfo
import app.velamirel.client.update.VelaAppUpdater
import java.io.File
import java.util.Locale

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
    MirrlyBottomSheet(
        visible = visible,
        onDismiss = onDismiss,
        title = stringResource(R.string.update_sheet_title),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            val publishedVersion = when (state) {
                is AppUpdateState.NoUpdate -> state.publishedVersion
                is AppUpdateState.Available -> state.info.version
                is AppUpdateState.Downloading -> state.info.version
                is AppUpdateState.ReadyToInstall -> state.info.version
                is AppUpdateState.Error -> state.publishedVersion
                else -> null
            }
            if (publishedVersion != null) {
                Text(
                    text = stringResource(R.string.update_versions, BuildConfig.VERSION_NAME, publishedVersion),
                    color = palette.textPrimary,
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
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
                                text = stringResource(R.string.update_available_header),
                                color = palette.primary,
                                fontSize = 14.5.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = "${info.apkAsset.name} · ${formatMb(info.apkAsset.sizeBytes)}",
                                color = palette.textMuted,
                                fontSize = 11.5.sp,
                                fontFamily = FontFamily.Monospace,
                            )
                            if (info.releaseNotes.isNotBlank()) {
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = info.releaseNotes.take(2400),
                                    color = palette.textPrimary,
                                    fontSize = 12.5.sp,
                                    lineHeight = 17.5.sp,
                                )
                            }
                        }
                    }
                }
                is AppUpdateState.Downloading -> {
                    val info = state.info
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
                                text = stringResource(R.string.update_downloading, info.version),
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
                                text = stringResource(R.string.update_ready_title, state.info.version),
                                color = palette.primary,
                                fontSize = 14.5.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = if (state.sha256Verified) {
                                    stringResource(R.string.update_sha256_ok)
                                } else {
                                    stringResource(R.string.update_sha256_skipped)
                                },
                                color = palette.textMuted,
                                fontSize = 12.sp,
                            )
                            Text(
                                text = stringResource(R.string.update_install_perm_note),
                                color = palette.textMuted,
                                fontSize = 11.5.sp,
                                lineHeight = 16.sp,
                            )
                        }
                    }
                }
                is AppUpdateState.Error -> {
                    val errText = when (state.code) {
                        "sha256_mismatch" -> stringResource(R.string.update_err_sha256)
                        "checksum_failed" -> stringResource(R.string.update_err_checksum)
                        "download_failed" -> stringResource(R.string.update_err_download)
                        "no_apk" -> stringResource(R.string.update_err_no_apk)
                        else -> stringResource(R.string.update_err_check)
                    }
                    MirrlyGroupCard {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = errText,
                                color = palette.warning,
                                fontSize = 13.sp,
                                lineHeight = 18.sp,
                            )
                            if (state.detail.isNotBlank()) {
                                Text(
                                    text = state.detail,
                                    color = palette.textMuted,
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace,
                                )
                            }
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            when (state) {
                is AppUpdateState.Available -> {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_later),
                        active = false,
                        onClick = onDismiss,
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.update_open_github),
                        active = false,
                        onClick = { onOpenGitHub(state.info.htmlUrl) },
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.update_download_btn),
                        active = true,
                        onClick = { onDownload(state.info) },
                    )
                }
                is AppUpdateState.ReadyToInstall -> {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_later),
                        active = false,
                        onClick = onDismiss,
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.update_install_btn),
                        active = true,
                        onClick = { onInstall(state.apkFile) },
                    )
                }
                is AppUpdateState.Error -> {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.update_open_github),
                        active = false,
                        onClick = { onOpenGitHub(state.info?.htmlUrl ?: VelaAppUpdater.GITHUB_RELEASES_URL) },
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_retry),
                        active = true,
                        onClick = {
                            if (state.info != null) onDownload(state.info) else onCheckAgain()
                        },
                    )
                }
                else -> {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_close),
                        active = false,
                        onClick = onDismiss,
                    )
                }
            }
        }
    }
}

private fun formatMb(bytes: Long): String {
    val mb = bytes / (1024.0 * 1024.0)
    return String.format(Locale.US, "%.1f MB", mb)
}
