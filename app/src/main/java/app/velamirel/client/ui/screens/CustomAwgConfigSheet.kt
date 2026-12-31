package app.velamirel.client.ui.screens

import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.TextButton
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.MirrlySwitchRow
import app.velamirel.client.warp.CustomAwgSummary

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CustomAwgConfigSheet(
    visible: Boolean,
    draft: AwgConfigDraft,
    tuning: VelaTuningSettings,
    summary: CustomAwgSummary?,
    noticeText: String?,
    noticeIsError: Boolean,
    onDismiss: () -> Unit,
    onPickConfFile: () -> Unit,
    onImportConfText: () -> Unit,
    onToggleEnabled: (Boolean) -> Unit,
    onToggleFallbackCf: (Boolean) -> Unit,
    onDeleteConfig: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    val importing = draft.busy
    var confirmDelete by remember(visible, summary) { mutableStateOf(false) }

    fun updateText(candidate: String) {
        if (!importing && !draft.edit(candidate)) {
            android.widget.Toast.makeText(
                context, R.string.custom_awg_err_size, android.widget.Toast.LENGTH_SHORT,
            ).show()
        }
    }

    if (visible && summary != null && confirmDelete && !importing) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            containerColor = palette.sheetSurface,
            title = { Text(stringResource(R.string.custom_awg_confirm_title), color = palette.textPrimary) },
            text = { Text(stringResource(R.string.custom_awg_confirm_body), color = palette.textMuted) },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) {
                    Text(stringResource(android.R.string.cancel), color = palette.primary)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    if (confirmDelete && !importing) {
                        confirmDelete = false
                        onDeleteConfig()
                    }
                }) {
                    Text(stringResource(R.string.custom_awg_delete), color = palette.warning)
                }
            },
        )
    }

    MirrlyBottomSheet(
        visible = visible,
        onDismiss = { if (draft.requestClose()) onDismiss() },
        title = stringResource(if (draft.confirmDiscard) R.string.site_filter_unsaved else R.string.custom_awg_title),
        headerClose = !draft.confirmDiscard && !draft.writing,
    ) {
        if (draft.confirmDiscard) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                MirrlyOutlinePill(stringResource(R.string.site_filter_keep), true, draft::keepEditing)
                MirrlyOutlinePill(
                    label = stringResource(if (draft.writing) R.string.custom_awg_importing else R.string.site_filter_discard),
                    active = false,
                    enabled = !draft.writing,
                    onClick = { if (draft.discard()) onDismiss() },
                )
            }
            return@MirrlyBottomSheet
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (summary == null && tuning.customAwgConfigEnabled) {
                Text(stringResource(R.string.awg_file_required), color = palette.warning)
                MirrlyOutlinePill(
                    label = stringResource(R.string.awg_choose_builtin),
                    active = false,
                    enabled = !importing,
                    onClick = { onToggleEnabled(false) },
                )
            }
            if (summary != null) {
                MirrlyGroupCard {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = summary.label,
                                color = palette.textPrimary,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f),
                            )
                            val badge = when {
                                summary.hasS3S4 || summary.hasHeaderRanges -> "AWG 2.0"
                                summary.isCloudflareWarp -> "WARP"
                                else -> "AWG"
                            }
                            Text(
                                text = badge,
                                color = palette.primary,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(palette.primary.copy(alpha = 0.14f))
                                    .padding(horizontal = 8.dp, vertical = 2.dp),
                            )
                        }
                        Text(
                            text = summary.endpoint,
                            color = palette.textMuted,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                        val metaParts = buildList {
                            if (summary.jc > 0) add("Jc=${summary.jc} (${summary.jmin}..${summary.jmax})")
                            if (summary.customICount > 0) add("I1..${summary.customICount}")
                            if (summary.s1 > 0 || summary.s2 > 0 || summary.s3 > 0 || summary.s4 > 0) {
                                add("S=${summary.s1}/${summary.s2}/${summary.s3}/${summary.s4}")
                            }
                            if (summary.hasHeaderRanges) add("H-range")
                            if (summary.hasPsk) add("PSK")
                        }
                        if (metaParts.isNotEmpty()) {
                            Text(
                                text = metaParts.joinToString(" · "),
                                color = palette.textMuted,
                                fontSize = 11.5.sp,
                            )
                        }
                    }
                    MirrlyHairlineDivider()
                    MirrlySwitchRow(
                        iconRes = R.drawable.ic_vela_warp,
                        title = stringResource(R.string.custom_awg_use_toggle),
                        checked = tuning.customAwgConfigEnabled,
                        enabled = !importing,
                        onCheckedChange = onToggleEnabled,
                    )
                    if (summary.isCloudflareWarp) {
                        MirrlyHairlineDivider()
                        MirrlySwitchRow(
                            iconRes = R.drawable.ic_vela_warp,
                            title = stringResource(R.string.custom_awg_fallback_cf),
                            checked = tuning.customAwgFallbackCfEndpoints,
                            enabled = !importing,
                            onCheckedChange = onToggleFallbackCf,
                        )
                    }
                }
            }

            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                MirrlyOutlinePill(
                    label = stringResource(R.string.custom_awg_pick_file),
                    active = true,
                    enabled = !importing,
                    onClick = onPickConfFile,
                )
                MirrlyOutlinePill(
                    label = stringResource(R.string.custom_awg_paste),
                    active = false,
                    enabled = !importing,
                    onClick = {
                        context.pasteEditorText()?.let(::updateText)
                    },
                )
                if (summary != null) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.custom_awg_delete),
                        active = false,
                        enabled = !importing,
                        onClick = { confirmDelete = true },
                    )
                }
            }

            OutlinedTextField(
                value = draft.text,
                readOnly = importing,
                onValueChange = ::updateText,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(140.dp),
                placeholder = {
                    Text(
                        text = stringResource(R.string.custom_awg_hint),
                        color = palette.textMuted.copy(alpha = 0.65f),
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                },
                textStyle = androidx.compose.ui.text.TextStyle(
                    color = palette.textPrimary,
                    fontSize = 11.5.sp,
                    fontFamily = FontFamily.Monospace,
                ),
                shape = RoundedCornerShape(12.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedTextColor = palette.textPrimary,
                    unfocusedTextColor = palette.textPrimary,
                    focusedBorderColor = palette.primary,
                    unfocusedBorderColor = palette.border,
                    focusedContainerColor = Color.Transparent,
                    unfocusedContainerColor = Color.Transparent,
                    cursorColor = palette.primary,
                ),
            )

            if (!noticeText.isNullOrBlank()) {
                Text(
                    text = noticeText,
                    color = if (noticeIsError) palette.warning else palette.primary,
                    fontSize = 12.sp,
                )
            }

            Text(
                text = stringResource(R.string.custom_awg_note),
                color = palette.textMuted,
                fontSize = 11.5.sp,
                lineHeight = 15.sp,
            )
        }

        Spacer(Modifier.height(12.dp))
        MirrlyOutlinePill(
            label = stringResource(if (importing) R.string.custom_awg_importing else R.string.custom_awg_import_btn),
            modifier = Modifier.align(Alignment.End),
            active = true,
            enabled = draft.text.isNotBlank() && !importing,
            onClick = onImportConfText,
        )
    }
}
