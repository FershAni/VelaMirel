package app.velamirel.client.ui.screens

import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.BuildConfig
import app.velamirel.client.R
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.MirrlySwitchRow

private data class WhatsNewEntry(
    @param:DrawableRes val iconRes: Int,
    @param:StringRes val titleRes: Int,
    @param:StringRes val descRes: Int,
    val section: SettingsSection? = null,
)

@Composable
internal fun WhatsNewSheet(
    visible: Boolean,
    showOnUpdate: Boolean,
    onToggleShowOnUpdate: (Boolean) -> Unit,
    onOpenSection: (SettingsSection) -> Unit,
    onDismiss: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    val items = listOf(
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_autopilot,
            titleRes = R.string.whats_new_video_title,
            descRes = R.string.whats_new_video_desc,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_settings,
            titleRes = R.string.whats_new_restore_title,
            descRes = R.string.whats_new_restore_desc,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_telegram,
            titleRes = R.string.whats_new_status_title,
            descRes = R.string.whats_new_status_desc,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_warp,
            titleRes = R.string.whats_new_vpn_title,
            descRes = R.string.whats_new_vpn_desc,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_tide_sail,
            titleRes = R.string.whats_new_details_title,
            descRes = R.string.whats_new_details_desc,
            section = SettingsSection.ABOUT,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_warp,
            titleRes = R.string.whats_new_hybrid_title,
            descRes = R.string.whats_new_hybrid_desc,
        ),
    )

    MirrlyBottomSheet(
        visible = visible,
        onDismiss = onDismiss,
        title = stringResource(R.string.whats_new_title, BuildConfig.VERSION_NAME),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = stringResource(R.string.whats_new_subtitle),
                color = palette.textMuted,
                fontSize = 12.5.sp,
                lineHeight = 17.sp,
            )

            MirrlyGroupCard {
                items.forEachIndexed { idx, item ->
                    if (idx > 0) MirrlyHairlineDivider()
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                painter = painterResource(item.iconRes),
                                contentDescription = null,
                                tint = palette.primary,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = stringResource(item.titleRes),
                                color = palette.textPrimary,
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        Text(
                            text = stringResource(item.descRes),
                            color = palette.textMuted,
                            fontSize = 12.sp,
                            lineHeight = 16.5.sp,
                        )
                        item.section?.let { section ->
                            MirrlyOutlinePill(
                                label = "${stringResource(section.titleRes)} ›",
                                active = false,
                                onClick = { onOpenSection(section) },
                                modifier = Modifier.align(Alignment.End),
                                maxLines = 3,
                            )
                        }
                    }
                }
            }

            MirrlyGroupCard {
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_notification,
                    title = stringResource(R.string.tuning_show_whats_new),
                    checked = showOnUpdate,
                    onCheckedChange = onToggleShowOnUpdate,
                )
            }
        }

        Spacer(Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
        ) {
            MirrlyOutlinePill(
                label = stringResource(R.string.whats_new_got_it),
                active = true,
                onClick = onDismiss,
            )
        }
    }
}
