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
            iconRes = R.drawable.ic_vela_notification,
            titleRes = R.string.whats_new_updates_title,
            descRes = R.string.whats_new_updates_desc,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_backup,
            titleRes = R.string.whats_new_downloads_title,
            descRes = R.string.whats_new_downloads_desc,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_diagnostics,
            titleRes = R.string.apk_check_title,
            descRes = R.string.whats_new_apk_check_desc,
            section = SettingsSection.ABOUT,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_servers,
            titleRes = R.string.whats_new_xray_title,
            descRes = R.string.whats_new_xray_desc,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_theme,
            titleRes = R.string.whats_new_appearance_title,
            descRes = R.string.whats_new_appearance_desc,
            section = SettingsSection.SYSTEM_APPEARANCE,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_home,
            titleRes = R.string.whats_new_tablet_title,
            descRes = R.string.whats_new_tablet_desc,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_dpi,
            titleRes = R.string.whats_new_discord_title,
            descRes = R.string.whats_new_discord_desc,
        ),
        WhatsNewEntry(
            iconRes = R.drawable.ic_vela_settings,
            titleRes = R.string.whats_new_interface_title,
            descRes = R.string.whats_new_interface_desc,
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
