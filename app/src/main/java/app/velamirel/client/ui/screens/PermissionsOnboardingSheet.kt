package app.velamirel.client.ui.screens

import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.MirrlySwitchRow
import app.velamirel.client.vpn.BackgroundAccess
import app.velamirel.client.vpn.OemBackgroundHelper
import app.velamirel.client.vpn.OemFamily

@Composable
fun PermissionsOnboardingSheet(
    visible: Boolean,
    notificationsGranted: Boolean,
    batteryUnrestricted: Boolean,
    autostartReviewed: Boolean,
    onRequestNotifications: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    onOpenAutostartSettings: () -> Unit,
    onSetAutostartReviewed: (Boolean) -> Unit,
    backgroundAccess: BackgroundAccess,
    onOpenOemBackgroundSettings: () -> Unit,
    onSetBatteryReviewed: (Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    val oemProfile = OemBackgroundHelper.currentProfile()
    val hyperOs = oemProfile.family == OemFamily.XIAOMI_HYPEROS
    val context = LocalContext.current
    val reviewed = (!oemProfile.aggressiveBgKiller || autostartReviewed) &&
        (!hyperOs || backgroundAccess.batteryReviewed)
    val ready = notificationsGranted && batteryUnrestricted && !backgroundAccess.confirmingBattery && reviewed &&
        backgroundAccess.restricted != true && !backgroundAccess.restrictionUnavailable

    MirrlyBottomSheet(
        visible = visible,
        onDismiss = onDismiss,
        title = stringResource(R.string.onboarding_perm_title),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            MirrlyGroupCard {
                PermissionStepRow(
                    iconRes = R.drawable.ic_vela_notification,
                    title = stringResource(R.string.onboarding_perm_notif_title),
                    description = stringResource(
                        when {
                            backgroundAccess.notificationsUnavailable -> R.string.power211_unavailable
                            backgroundAccess.notificationsChanged -> R.string.power211_notifications_changed
                            else -> R.string.onboarding_perm_notif_desc
                        },
                    ),
                    granted = notificationsGranted,
                    grantedLabel = stringResource(R.string.onboarding_perm_granted_badge),
                    actionLabel = stringResource(R.string.onboarding_perm_grant_btn),
                    onAction = onRequestNotifications,
                )
                MirrlyHairlineDivider()
                PermissionStepRow(
                    iconRes = R.drawable.ic_vela_settings,
                    title = stringResource(R.string.onboarding_perm_battery_title),
                    description = stringResource(
                        when {
                            backgroundAccess.batteryUnavailable -> R.string.power211_unavailable
                            backgroundAccess.confirmingBattery -> R.string.power211_confirming
                            hyperOs && backgroundAccess.batteryChanged -> R.string.power211_hyper_changed
                            hyperOs && !batteryUnrestricted -> R.string.power211_hyper_status
                            backgroundAccess.batteryChanged -> R.string.power211_battery_changed
                            batteryUnrestricted -> R.string.onboarding_perm_battery_desc
                            else -> R.string.onboarding_perm_battery_unconfirmed
                        },
                    ),
                    granted = batteryUnrestricted,
                    grantedLabel = stringResource(
                        if (backgroundAccess.confirmingBattery) R.string.power211_checking
                        else R.string.onboarding_perm_battery_confirmed,
                    ),
                    actionLabel = stringResource(R.string.onboarding_perm_open_settings),
                    onAction = onOpenBatterySettings,
                )
                if (backgroundAccess.restricted != null || backgroundAccess.restrictionUnavailable) {
                    MirrlyHairlineDivider()
                    PermissionStepRow(
                        iconRes = R.drawable.ic_vela_settings,
                        title = stringResource(R.string.power211_background),
                        description = stringResource(
                            when {
                                backgroundAccess.restrictionUnavailable -> R.string.power211_unavailable
                                backgroundAccess.backgroundChanged -> R.string.power211_background_changed
                                backgroundAccess.restricted == true -> R.string.power211_background_blocked
                                else -> R.string.power211_background_ok
                            },
                        ),
                        granted = backgroundAccess.restricted == false,
                        grantedLabel = stringResource(R.string.power211_clear),
                        actionLabel = stringResource(R.string.onboarding_perm_open_settings),
                        onAction = { OemBackgroundHelper.openAppDetails(context) },
                    )
                }
            }
            if (oemProfile.aggressiveBgKiller) {
                Text(
                    text = stringResource(R.string.power211_review_note),
                    color = palette.textMuted,
                    fontSize = 13.sp,
                    lineHeight = 18.sp,
                )
                MirrlyGroupCard {
                    if (hyperOs) {
                        PermissionStepRow(
                            iconRes = R.drawable.ic_vela_settings,
                            title = stringResource(R.string.power211_oem_title, oemProfile.displayName),
                            description = stringResource(R.string.power211_oem_desc),
                            granted = false,
                            grantedLabel = stringResource(R.string.onboarding_perm_granted_badge),
                            actionLabel = stringResource(R.string.onboarding_perm_open_settings),
                            onAction = onOpenOemBackgroundSettings,
                        )
                        MirrlySwitchRow(
                            iconRes = R.drawable.ic_vela_settings,
                            title = stringResource(R.string.power211_review_battery),
                            checked = backgroundAccess.batteryReviewed,
                            onCheckedChange = onSetBatteryReviewed,
                        )
                        MirrlyHairlineDivider()
                    }
                    PermissionStepRow(
                        iconRes = R.drawable.ic_vela_autopilot,
                        title = stringResource(
                            if (hyperOs) R.string.power211_autostart else R.string.onboarding_perm_autostart_title,
                            oemProfile.displayName,
                        ),
                        description = stringResource(
                            if (autostartReviewed) R.string.onboarding_perm_autostart_reviewed_desc
                            else R.string.onboarding_perm_autostart_desc
                        ),
                        granted = false,
                        grantedLabel = stringResource(R.string.onboarding_perm_granted_badge),
                        actionLabel = stringResource(R.string.onboarding_perm_open_settings),
                        onAction = onOpenAutostartSettings,
                    )
                    MirrlyHairlineDivider()
                    MirrlySwitchRow(
                        iconRes = R.drawable.ic_vela_autopilot,
                        title = stringResource(R.string.onboarding_perm_autostart_reviewed),
                        checked = autostartReviewed,
                        onCheckedChange = onSetAutostartReviewed,
                    )
                }
            }

        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 14.dp),
            horizontalArrangement = Arrangement.End,
        ) {
            MirrlyOutlinePill(
                label = stringResource(if (ready) R.string.action_done else R.string.entry_skip_setup),
                maxLines = Int.MAX_VALUE,
                active = true,
                onClick = onDismiss,
            )
        }
    }
}

@Composable
private fun PermissionStepRow(
    @DrawableRes iconRes: Int,
    title: String,
    description: String,
    granted: Boolean,
    grantedLabel: String,
    actionLabel: String,
    onAction: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Icon(
            painter = painterResource(iconRes),
            contentDescription = null,
            tint = palette.primary,
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(12.dp))
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = title,
                color = palette.textPrimary,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.Medium,
            )
            Text(
                text = description,
                color = palette.textMuted,
                fontSize = 13.sp,
                lineHeight = 18.sp,
            )
            if (granted) {
                Text(
                    text = grantedLabel,
                    color = palette.primary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            } else {
                MirrlyOutlinePill(
                    label = actionLabel,
                    active = true,
                    onClick = onAction,
                    maxLines = Int.MAX_VALUE,
                )
            }
        }
    }
}
