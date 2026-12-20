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
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.platform.LocalClipboardManager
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
    tuning: VelaTuningSettings,
    summary: CustomAwgSummary?,
    noticeText: String?,
    noticeIsError: Boolean,
    onDismiss: () -> Unit,
    onPickConfFile: () -> Unit,
    onImportConfText: (String) -> Unit,
    onToggleEnabled: (Boolean) -> Unit,
    onToggleFallbackCf: (Boolean) -> Unit,
    onDeleteConfig: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    val clipboard = LocalClipboardManager.current
    var draftText by remember(visible) { mutableStateOf("") }

    MirrlyBottomSheet(
        visible = visible,
        onDismiss = onDismiss,
        title = stringResource(R.string.custom_awg_title),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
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
                            val badge = if (summary.isCloudflareWarp) "WARP" else "AWG"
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
                            if (summary.s1 > 0 || summary.s2 > 0) add("S=${summary.s1}/${summary.s2}")
                            if (summary.hasPsk) add("PSK")
                        }
                        if (metaParts.isNotEmpty()) {
                            Text(
                                text = metaParts.joinToString(" · "),
                                color = palette.textMuted,
                                fontSize = 11.5.sp,
                            )
                        }
                        if (summary.hasS3S4) {
                            Text(
                                text = stringResource(R.string.custom_awg_warn_s3s4),
                                color = palette.warning,
                                fontSize = 11.5.sp,
                            )
                        }
                    }
                    MirrlyHairlineDivider()
                    MirrlySwitchRow(
                        iconRes = R.drawable.ic_vela_warp,
                        title = stringResource(R.string.custom_awg_use_toggle),
                        checked = tuning.customAwgConfigEnabled,
                        onCheckedChange = onToggleEnabled,
                    )
                    if (summary.isCloudflareWarp) {
                        MirrlyHairlineDivider()
                        MirrlySwitchRow(
                            iconRes = R.drawable.ic_vela_warp,
                            title = stringResource(R.string.custom_awg_fallback_cf),
                            checked = tuning.customAwgFallbackCfEndpoints,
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
                    onClick = onPickConfFile,
                )
                MirrlyOutlinePill(
                    label = stringResource(R.string.custom_awg_paste),
                    active = false,
                    onClick = {
                        val pasted = clipboard.getText()?.text.orEmpty()
                        if (pasted.isNotBlank()) {
                            draftText = pasted
                        }
                    },
                )
                if (summary != null) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.custom_awg_delete),
                        active = false,
                        onClick = onDeleteConfig,
                    )
                }
            }

            OutlinedTextField(
                value = draftText,
                onValueChange = { draftText = it },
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
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
        ) {
            MirrlyOutlinePill(
                label = stringResource(R.string.action_done),
                active = false,
                onClick = onDismiss,
            )
            MirrlyOutlinePill(
                label = stringResource(R.string.custom_awg_import_btn),
                active = true,
                enabled = draftText.isNotBlank(),
                onClick = {
                    onImportConfText(draftText)
                    draftText = ""
                },
            )
        }
    }
}
