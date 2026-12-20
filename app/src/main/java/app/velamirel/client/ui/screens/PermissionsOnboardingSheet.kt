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
import app.velamirel.client.vpn.OemBackgroundHelper

@Composable
fun PermissionsOnboardingSheet(
    visible: Boolean,
    notificationsGranted: Boolean,
    batteryUnrestricted: Boolean,
    batteryBannerDismissed: Boolean,
    autostartConfirmed: Boolean,
    onRequestNotifications: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    onOpenAutostartSettings: () -> Unit,
    onDismiss: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    val oemProfile = OemBackgroundHelper.currentProfile()
    val batteryReady = batteryUnrestricted || batteryBannerDismissed
    val allReady = notificationsGranted && batteryReady && autostartConfirmed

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
            Text(
                text = stringResource(R.string.onboarding_perm_subtitle),
                color = palette.textMuted,
                fontSize = 12.5.sp,
                lineHeight = 17.sp,
            )

            MirrlyGroupCard {
                PermissionStepRow(
                    iconRes = R.drawable.ic_vela_notification,
                    title = stringResource(R.string.onboarding_perm_notif_title),
                    description = stringResource(R.string.onboarding_perm_notif_desc),
                    granted = notificationsGranted,
                    grantedLabel = stringResource(R.string.onboarding_perm_granted_badge),
                    actionLabel = stringResource(R.string.onboarding_perm_grant_btn),
                    onAction = onRequestNotifications,
                )
                MirrlyHairlineDivider()
                PermissionStepRow(
                    iconRes = R.drawable.ic_vela_settings,
                    title = stringResource(R.string.onboarding_perm_battery_title),
                    description = stringResource(R.string.onboarding_perm_battery_desc),
                    granted = batteryReady,
                    grantedLabel = stringResource(R.string.onboarding_perm_granted_badge),
                    actionLabel = stringResource(R.string.onboarding_perm_grant_btn),
                    onAction = onOpenBatterySettings,
                )
                MirrlyHairlineDivider()
                PermissionStepRow(
                    iconRes = R.drawable.ic_vela_autopilot,
                    title = stringResource(R.string.onboarding_perm_autostart_title, oemProfile.displayName),
                    description = stringResource(R.string.onboarding_perm_autostart_desc),
                    granted = autostartConfirmed,
                    grantedLabel = stringResource(R.string.onboarding_perm_configured_badge),
                    actionLabel = stringResource(R.string.onboarding_perm_setup_btn),
                    onAction = onOpenAutostartSettings,
                )
            }

            Text(
                text = stringResource(R.string.onboarding_perm_saved_note),
                color = palette.textMuted,
                fontSize = 11.5.sp,
                lineHeight = 16.sp,
            )
        }

        if (allReady) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 14.dp),
                horizontalArrangement = Arrangement.End,
            ) {
                MirrlyOutlinePill(
                    label = stringResource(R.string.action_done),
                    active = true,
                    onClick = onDismiss,
                )
            }
        } else {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 14.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.End),
            ) {
                MirrlyOutlinePill(
                    label = stringResource(R.string.action_later),
                    active = false,
                    onClick = onDismiss,
                )
                MirrlyOutlinePill(
                    label = stringResource(R.string.onboarding_perm_grant_next),
                    active = true,
                    onClick = {
                        when {
                            !notificationsGranted -> onRequestNotifications()
                            !batteryReady -> onOpenBatterySettings()
                            else -> onOpenAutostartSettings()
                        }
                    },
                )
            }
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
        verticalAlignment = Alignment.CenterVertically,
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
                fontSize = 11.5.sp,
                lineHeight = 15.sp,
            )
        }
        Spacer(Modifier.width(10.dp))
        if (granted) {
            Text(
                text = grantedLabel,
                color = palette.primary,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
            )
        } else {
            MirrlyOutlinePill(
                label = actionLabel,
                active = true,
                onClick = onAction,
            )
        }
    }
}
