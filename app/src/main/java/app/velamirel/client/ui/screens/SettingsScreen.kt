package app.velamirel.client.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.BuildConfig
import app.velamirel.client.R
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyActionRow
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyExpandableEditorRow
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyGroupHeader
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyInfoRow
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.MirrlySwitchRow
import app.velamirel.client.ui.mirrly.MirrlyTwoTapDangerButton
import app.velamirel.client.ui.mirrly.adaptiveMaxWidth
import app.velamirel.client.ui.mirrly.fadingEdges
import app.velamirel.client.ui.mirrly.springPress
import app.velamirel.client.ui.mirrly.velaFocusBorder
import app.velamirel.client.vpn.OemBackgroundHelper
import app.velamirel.client.warp.WarpUiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private enum class SettingsSection(
    @param:StringRes val titleRes: Int,
    @param:DrawableRes val iconRes: Int,
) {
    MODE_QUICK(R.string.cat_mode_quick, R.drawable.ic_vela_home),
    DPI_STRATEGIES(R.string.cat_dpi_strategies, R.drawable.ic_vela_dpi),
    WARP_TUNNELS(R.string.cat_warp_tunnels, R.drawable.ic_vela_warp),
    TELEGRAM_MIRRLY(R.string.cat_telegram_mirrly, R.drawable.ic_vela_telegram),
    DNS_APPS(R.string.cat_dns_apps, R.drawable.ic_vela_dns),
    SYSTEM_APPEARANCE(R.string.cat_system_appearance, R.drawable.ic_vela_theme),
    BACKUP_LOGS(R.string.cat_backup_logs, R.drawable.ic_vela_backup),
    ABOUT(R.string.cat_about, R.drawable.ic_vela_settings),
}

private val CACHE_SHORTCUT_APPS = listOf(
    "com.google.android.apps.bard" to "Gemini",
    "com.openai.chatgpt" to "ChatGPT",
    "com.anthropic.claude" to "Claude",
    "ai.x.grok" to "Grok",
    "ai.perplexity.app.android" to "Perplexity",
    "com.google.android.youtube" to "YouTube",
    "app.revanced.android.youtube" to "ReVanced",
    "app.rvx.android.youtube" to "RVX YouTube",
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    tuning: VelaTuningSettings,
    warpState: WarpUiState,
    backupNotice: String?,
    batteryUnrestricted: Boolean = true,
    batteryBannerDismissed: Boolean = false,
    notificationsGranted: Boolean = true,
    autostartConfirmed: Boolean = false,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onSelectTheme: (SurfaceTheme) -> Unit,
    onSelectAccent: (VelaAccentPreset) -> Unit,
    onToggleAnimations: (Boolean) -> Unit,
    onRefreshWarpKey: () -> Unit,
    onBindWarpLicense: (String, (Boolean, String?) -> Unit) -> Unit,
    onUnbindWarpLicense: ((Boolean, String?) -> Unit) -> Unit,
    onRotateTgSecret: () -> Unit,
    onCopyTgLink: () -> Unit,
    onResetWarpOverrides: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    onOpenOemBackgroundSettings: () -> Unit = {},
    onOpenPermissionsWizard: () -> Unit = {},
    onAddQuickTile: () -> Unit,
    onOpenAutopilot: () -> Unit,
    onOpenStrategyStudio: () -> Unit,
    onOpenExcludedAppsPicker: () -> Unit,
    onOpenSiteFilter: () -> Unit = {},
    onOpenCustomAwgConfig: () -> Unit = {},
    onClearVelaCaches: () -> Unit,
    onOpenAppInfo: (String) -> Unit,
    onImportBackup: () -> Unit,
    onExportBackup: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onSaveLogFile: () -> Unit,
    onOpenExternalUrl: (String, String) -> Unit,
) {
    val palette = LocalVelaPalette.current
    var activeSection by rememberSaveable { mutableStateOf<SettingsSection?>(null) }
    var advExpanded by rememberSaveable { mutableStateOf(false) }
    var expandedInfoKey by rememberSaveable { mutableStateOf<String?>(null) }
    var licenseNotice by rememberSaveable { mutableStateOf<String?>(null) }

    val toggleInfo: (String) -> Unit = { key ->
        expandedInfoKey = if (expandedInfoKey == key) null else key
    }

    BackHandler(enabled = activeSection != null) {
        activeSection = null
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .adaptiveMaxWidth()
            .fadingEdges(topFadeHeight = 10.dp, bottomFadeHeight = 28.dp)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        val currentSec = activeSection
        if (currentSec == null) {
            SettingsHubContent(
                tuning = tuning,
                warpState = warpState,
                backupNotice = backupNotice,
                onSaveTuning = onSaveTuning,
                onOpenSection = { sec ->
                    advExpanded = tuning.expertMode
                    activeSection = sec
                },
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = toggleInfo,
            )
        } else {
            SettingsBackHeader(
                title = stringResource(currentSec.titleRes),
                onBack = { activeSection = null },
            )

            val showAdv = tuning.expertMode || advExpanded
            when (currentSec) {
                SettingsSection.MODE_QUICK -> SectionModeQuick(
                    tuning = tuning,
                    showAdv = showAdv,
                    onToggleAdv = { advExpanded = !advExpanded },
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = toggleInfo,
                    onSaveTuning = onSaveTuning,
                )
                SettingsSection.DPI_STRATEGIES -> SectionDpiStrategies(
                    tuning = tuning,
                    showAdv = showAdv,
                    onToggleAdv = { advExpanded = !advExpanded },
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = toggleInfo,
                    onSaveTuning = onSaveTuning,
                    onOpenAutopilot = onOpenAutopilot,
                    onOpenStrategyStudio = onOpenStrategyStudio,
                )
                SettingsSection.WARP_TUNNELS -> SectionWarpTunnels(
                    tuning = tuning,
                    warpState = warpState,
                    showAdv = showAdv,
                    onToggleAdv = { advExpanded = !advExpanded },
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = toggleInfo,
                    licenseNotice = licenseNotice,
                    onSetLicenseNotice = { licenseNotice = it },
                    onSaveTuning = onSaveTuning,
                    onRefreshWarpKey = onRefreshWarpKey,
                    onBindWarpLicense = onBindWarpLicense,
                    onUnbindWarpLicense = onUnbindWarpLicense,
                    onResetWarpOverrides = onResetWarpOverrides,
                    onOpenCustomAwgConfig = onOpenCustomAwgConfig,
                )
                SettingsSection.TELEGRAM_MIRRLY -> SectionTelegramMirrly(
                    tuning = tuning,
                    batteryUnrestricted = batteryUnrestricted,
                    batteryBannerDismissed = batteryBannerDismissed,
                    showAdv = showAdv,
                    onToggleAdv = { advExpanded = !advExpanded },
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = toggleInfo,
                    onSaveTuning = onSaveTuning,
                    onRotateTgSecret = onRotateTgSecret,
                    onCopyTgLink = onCopyTgLink,
                    onOpenBatterySettings = onOpenBatterySettings,
                    onOpenOemBackgroundSettings = onOpenOemBackgroundSettings,
                )
                SettingsSection.DNS_APPS -> SectionDnsApps(
                    tuning = tuning,
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = toggleInfo,
                    onSaveTuning = onSaveTuning,
                    onOpenExcludedAppsPicker = onOpenExcludedAppsPicker,
                    onOpenSiteFilter = onOpenSiteFilter,
                    onClearVelaCaches = onClearVelaCaches,
                    onOpenAppInfo = onOpenAppInfo,
                )
                SettingsSection.SYSTEM_APPEARANCE -> SectionSystemAppearance(
                    tuning = tuning,
                    batteryUnrestricted = batteryUnrestricted,
                    batteryBannerDismissed = batteryBannerDismissed,
                    notificationsGranted = notificationsGranted,
                    autostartConfirmed = autostartConfirmed,
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = toggleInfo,
                    onSaveTuning = onSaveTuning,
                    onSelectTheme = onSelectTheme,
                    onSelectAccent = onSelectAccent,
                    onToggleAnimations = onToggleAnimations,
                    onOpenBatterySettings = onOpenBatterySettings,
                    onOpenOemBackgroundSettings = onOpenOemBackgroundSettings,
                    onOpenPermissionsWizard = onOpenPermissionsWizard,
                    onAddQuickTile = onAddQuickTile,
                )
                SettingsSection.BACKUP_LOGS -> SectionBackupLogs(
                    backupNotice = backupNotice,
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = toggleInfo,
                    onImportBackup = onImportBackup,
                    onExportBackup = onExportBackup,
                    onOpenDiagnostics = onOpenDiagnostics,
                    onSaveLogFile = onSaveLogFile,
                )
                SettingsSection.ABOUT -> SectionAbout(
                    onOpenExternalUrl = onOpenExternalUrl,
                )
            }
        }
    }
}

@Composable
private fun SettingsHubContent(
    tuning: VelaTuningSettings,
    warpState: WarpUiState,
    backupNotice: String?,
    expandedInfoKey: String?,
    onToggleInfo: (String) -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onOpenSection: (SettingsSection) -> Unit,
) {
    val palette = LocalVelaPalette.current
    Text(
        text = stringResource(R.string.nav_settings),
        color = palette.textPrimary,
        fontSize = 20.sp,
        fontWeight = FontWeight.Bold,
    )

    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.settings_comfort_header))
        MirrlyGroupCard {
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_settings,
                title = stringResource(R.string.ui_expert_mode_title),
                checked = tuning.expertMode,
                onCheckedChange = { onSaveTuning(tuning.copy(expertMode = it)) },
                infoKey = "s_expert",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_expert_mode),
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_theme,
                title = stringResource(R.string.ui_large_font_title),
                checked = tuning.largeFont,
                onCheckedChange = { onSaveTuning(tuning.copy(largeFont = it)) },
                infoKey = "s_large_font",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_large_font),
            )
        }
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.settings_sections_header))
        MirrlyGroupCard {
            SettingsSection.entries.forEachIndexed { idx, sec ->
                if (idx > 0) MirrlyHairlineDivider()
                val summary = sectionSummary(sec, tuning, warpState)
                MirrlyActionRow(
                    iconRes = sec.iconRes,
                    title = stringResource(sec.titleRes),
                    valueText = summary,
                    accentValue = sec == SettingsSection.WARP_TUNNELS && (warpState.awgEnrolled || warpState.masqueEnrolled),
                    trailingChevron = true,
                    onClick = { onOpenSection(sec) },
                )
            }
        }
    }

    if (!backupNotice.isNullOrBlank()) {
        MirrlyGroupCard {
            Text(
                text = backupNotice,
                color = palette.primary,
                fontSize = 12.5.sp,
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            )
        }
    }
}

@Composable
private fun sectionSummary(
    sec: SettingsSection,
    tuning: VelaTuningSettings,
    warpState: WarpUiState,
): String = when (sec) {
    SettingsSection.MODE_QUICK -> if (tuning.vpnMode == "proxy") {
        stringResource(R.string.vpn_mode_proxy)
    } else {
        stringResource(R.string.vpn_mode_vpn)
    }
    SettingsSection.DPI_STRATEGIES -> when (tuning.dpiDesyncMethod) {
        "multisplit" -> stringResource(R.string.dpi_method_multisplit)
        "hostfakesplit" -> stringResource(R.string.dpi_method_hostfake)
        "disorder" -> stringResource(R.string.dpi_method_disorder)
        "oob" -> stringResource(R.string.dpi_method_oob)
        else -> stringResource(R.string.value_auto)
    }
    SettingsSection.WARP_TUNNELS -> when {
        warpState.enrolling -> stringResource(R.string.state_enrolling)
        warpState.awgEnrolled || warpState.masqueEnrolled -> stringResource(R.string.state_key_ready)
        else -> stringResource(R.string.value_auto)
    }
    SettingsSection.TELEGRAM_MIRRLY -> if (tuning.tgHttp80Enabled) "HTTP 80" else "TLS 443"
    SettingsSection.DNS_APPS -> if (tuning.excludedPackages.isEmpty()) {
        tuning.dnsProvider.uppercase()
    } else {
        stringResource(R.string.summary_apps_count, tuning.excludedPackages.size)
    }
    SettingsSection.SYSTEM_APPEARANCE -> localizedThemeName(tuning.surfaceTheme)
    SettingsSection.BACKUP_LOGS -> "JSON · .TXT"
    SettingsSection.ABOUT -> BuildConfig.VERSION_NAME
}

@Composable
private fun SettingsBackHeader(title: String, onBack: () -> Unit) {
    val palette = LocalVelaPalette.current
    val shape = RoundedCornerShape(12.dp)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .velaFocusBorder(shape, Color.Transparent, 0.dp)
            .springPress(onClick = onBack)
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            painter = painterResource(R.drawable.ic_vela_chevron),
            contentDescription = stringResource(R.string.action_back_sections),
            tint = palette.primary,
            modifier = Modifier
                .size(20.dp)
                .graphicsLayer { rotationZ = 90f },
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = title,
            color = palette.textPrimary,
            fontSize = 18.sp,
            fontWeight = FontWeight.Bold,
        )
    }
}

@Composable
private fun SectionModeQuick(
    tuning: VelaTuningSettings,
    showAdv: Boolean,
    onToggleAdv: () -> Unit,
    expandedInfoKey: String?,
    onToggleInfo: (String) -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.settings_cat_main))
        MirrlyGroupCard {
            PillSelectorBlock(
                iconRes = R.drawable.ic_vela_home,
                title = stringResource(R.string.title_vpn_mode),
                selectedKey = tuning.vpnMode,
                options = listOf("vpn" to R.string.vpn_mode_vpn, "proxy" to R.string.vpn_mode_proxy),
                onSelect = { onSaveTuning(tuning.copy(vpnMode = it)) },
            )
            MirrlyHairlineDivider()
            PillSelectorBlock(
                iconRes = R.drawable.ic_vela_dpi,
                title = stringResource(R.string.title_ip_stack_mode),
                selectedKey = tuning.ipStackMode,
                options = listOf(
                    "auto" to R.string.ip_stack_auto,
                    "ipv4_only" to R.string.ip_stack_v4_only,
                    "dual_stack" to R.string.ip_stack_dual,
                ),
                onSelect = { onSaveTuning(tuning.copy(ipStackMode = it, warpIpv4Only = it == "ipv4_only")) },
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_autopilot,
                title = stringResource(R.string.title_mode_split_by_network),
                checked = tuning.modeSplitByNetwork,
                onCheckedChange = { enabled ->
                    onSaveTuning(
                        tuning.copy(
                            modeSplitByNetwork = enabled,
                            wifiRoutingMode = tuning.wifiRoutingMode.ifBlank { "hybrid_split" },
                            mobileRoutingMode = tuning.mobileRoutingMode.ifBlank { "hybrid_split" },
                        )
                    )
                },
                infoKey = "s_mode_split",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_mode_split_by_network),
            )
            if (tuning.modeSplitByNetwork) {
                val modeOptions = listOf(
                    "dpi_only" to R.string.mode_short_dpi,
                    "hybrid_split" to R.string.mode_short_hybrid,
                    "full_warp_awg" to R.string.mode_short_awg,
                    "full_warp_masque" to R.string.mode_short_masque,
                )
                MirrlyHairlineDivider()
                PillSelectorBlock(
                    iconRes = R.drawable.ic_vela_home,
                    title = stringResource(R.string.title_wifi_routing_mode),
                    selectedKey = tuning.wifiRoutingMode.ifBlank { "hybrid_split" },
                    options = modeOptions,
                    onSelect = { onSaveTuning(tuning.copy(wifiRoutingMode = it)) },
                )
                MirrlyHairlineDivider()
                PillSelectorBlock(
                    iconRes = R.drawable.ic_vela_home,
                    title = stringResource(R.string.title_mobile_routing_mode),
                    selectedKey = tuning.mobileRoutingMode.ifBlank { "hybrid_split" },
                    options = modeOptions,
                    onSelect = { onSaveTuning(tuning.copy(mobileRoutingMode = it)) },
                )
            }
        }
    }

    AdvancedSectionToggle(expanded = showAdv, isExpertForced = tuning.expertMode, onToggle = onToggleAdv)
    AnimatedVisibility(visible = showAdv) {
        Column(modifier = Modifier.fillMaxWidth()) {
            MirrlyGroupHeader(title = stringResource(R.string.settings_cat_advanced))
            MirrlyGroupCard {
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_settings,
                    title = stringResource(R.string.tuning_lan_proxy),
                    checked = tuning.lanProxyEnabled,
                    onCheckedChange = { onSaveTuning(tuning.copy(lanProxyEnabled = it)) },
                    infoKey = "s_lan_proxy",
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = onToggleInfo,
                    helpText = stringResource(R.string.help_lan_proxy),
                )
                MirrlyHairlineDivider()
                MirrlyExpandableEditorRow(
                    iconRes = R.drawable.ic_vela_settings,
                    title = stringResource(R.string.title_proxy_ip),
                    summaryValue = tuning.proxyIp,
                    initialValue = tuning.proxyIp,
                    placeholder = stringResource(R.string.hint_proxy_ip),
                    onSave = { onSaveTuning(tuning.copy(proxyIp = it)) },
                )
                MirrlyHairlineDivider()
                MirrlyExpandableEditorRow(
                    iconRes = R.drawable.ic_vela_settings,
                    title = stringResource(R.string.title_proxy_port),
                    summaryValue = tuning.proxyPort.toString(),
                    initialValue = tuning.proxyPort.toString(),
                    placeholder = stringResource(R.string.hint_proxy_port),
                    onSave = { raw ->
                        raw.trim().toIntOrNull()?.let { p -> onSaveTuning(tuning.copy(proxyPort = p)) }
                    },
                )
            }
        }
    }
}

@Composable
private fun SectionDpiStrategies(
    tuning: VelaTuningSettings,
    showAdv: Boolean,
    onToggleAdv: () -> Unit,
    expandedInfoKey: String?,
    onToggleInfo: (String) -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onOpenAutopilot: () -> Unit,
    onOpenStrategyStudio: () -> Unit,
) {
    val studioContext = LocalContext.current
    val studioIsMobile = if (app.velamirel.client.vpn.VelaVpnService.isRunning.value) {
        app.velamirel.client.vpn.VelaVpnService.currentNetworkContext().first
    } else {
        app.velamirel.client.dpi.VelaDpiProxyController.isCellularActive(studioContext)
    }
    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.settings_cat_main))
        MirrlyGroupCard {
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_autopilot,
                title = stringResource(R.string.action_open_autopilot),
                valueText = stringResource(R.string.value_open),
                accentValue = true,
                trailingChevron = true,
                onClick = onOpenAutopilot,
            )
            MirrlyHairlineDivider()
            val studioActive = app.velamirel.client.dpi.VelaDpiProxyController.isManualCustomStrategyActive(tuning, studioIsMobile)
            val studioValue = if (studioActive) {
                app.velamirel.client.dpi.VelaDpiProxyController.effectiveStrategyName(tuning, studioIsMobile)
                    .ifBlank { stringResource(R.string.studio_custom_short) }
            } else {
                stringResource(R.string.value_auto)
            }
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_dpi,
                title = stringResource(R.string.studio_title),
                valueText = studioValue,
                accentValue = studioActive,
                trailingChevron = true,
                onClick = onOpenStrategyStudio,
            )
        }
    }

    AdvancedSectionToggle(expanded = showAdv, isExpertForced = tuning.expertMode, onToggle = onToggleAdv)
    AnimatedVisibility(visible = showAdv) {
        Column(modifier = Modifier.fillMaxWidth()) {
            MirrlyGroupHeader(title = stringResource(R.string.settings_cat_advanced))
            MirrlyGroupCard {
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_dpi,
                    title = stringResource(R.string.tuning_drop_quic),
                    checked = tuning.dropQuicOn443,
                    onCheckedChange = { onSaveTuning(tuning.copy(dropQuicOn443 = it)) },
                    infoKey = "s_quic",
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = onToggleInfo,
                    helpText = stringResource(R.string.help_drop_quic),
                )
                MirrlyHairlineDivider()
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_dpi,
                    title = stringResource(R.string.tuning_host_autolearn),
                    checked = tuning.hostAutolearnEnabled,
                    onCheckedChange = { onSaveTuning(tuning.copy(hostAutolearnEnabled = it)) },
                )
                MirrlyHairlineDivider()
                PillSelectorBlock(
                    iconRes = R.drawable.ic_vela_dpi,
                    title = stringResource(R.string.title_dpi_desync_method),
                    selectedKey = tuning.dpiDesyncMethod,
                    options = listOf(
                        "auto" to R.string.value_auto,
                        "multisplit" to R.string.dpi_method_multisplit,
                        "hostfakesplit" to R.string.dpi_method_hostfake,
                        "disorder" to R.string.dpi_method_disorder,
                        "oob" to R.string.dpi_method_oob,
                    ),
                    onSelect = { onSaveTuning(tuning.copy(dpiDesyncMethod = it)) },
                )
                MirrlyHairlineDivider()
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_dpi,
                    title = stringResource(R.string.tuning_dpi_tlsrec),
                    checked = tuning.dpiTlsRecEnabled,
                    onCheckedChange = { onSaveTuning(tuning.copy(dpiTlsRecEnabled = it)) },
                )
                MirrlyHairlineDivider()
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_dpi,
                    title = stringResource(R.string.tuning_dpi_anti16kb),
                    checked = tuning.dpiAnti16kbEnabled,
                    onCheckedChange = { onSaveTuning(tuning.copy(dpiAnti16kbEnabled = it)) },
                )
                MirrlyHairlineDivider()
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_dpi,
                    title = stringResource(R.string.tuning_dpi_dropsack),
                    checked = tuning.dpiDropSackEnabled,
                    onCheckedChange = { onSaveTuning(tuning.copy(dpiDropSackEnabled = it)) },
                )
                MirrlyHairlineDivider()
                MirrlyActionRow(
                    iconRes = R.drawable.ic_vela_dpi,
                    title = stringResource(R.string.title_dpi_custom_args),
                    valueText = app.velamirel.client.dpi.VelaDpiProxyController.effectiveCustomArgs(tuning, studioIsMobile)
                        .take(28)
                        .ifBlank { stringResource(R.string.value_none) },
                    trailingChevron = true,
                    onClick = onOpenStrategyStudio,
                )
            }
        }
    }
}

@Composable
private fun SectionWarpTunnels(
    tuning: VelaTuningSettings,
    warpState: WarpUiState,
    showAdv: Boolean,
    onToggleAdv: () -> Unit,
    expandedInfoKey: String?,
    onToggleInfo: (String) -> Unit,
    licenseNotice: String?,
    onSetLicenseNotice: (String?) -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onRefreshWarpKey: () -> Unit,
    onBindWarpLicense: (String, (Boolean, String?) -> Unit) -> Unit,
    onUnbindWarpLicense: ((Boolean, String?) -> Unit) -> Unit,
    onResetWarpOverrides: () -> Unit,
    onOpenCustomAwgConfig: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    val appliedMsg = stringResource(R.string.state_license_applied)
    val unboundMsg = stringResource(R.string.state_license_unbound)
    val licenseErrMsg = stringResource(R.string.state_license_error)

    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.settings_cat_main))
        MirrlyGroupCard {
            val keyStatus = when {
                warpState.enrolling -> stringResource(R.string.state_enrolling)
                warpState.awgEnrolled || warpState.masqueEnrolled -> stringResource(R.string.state_key_ready)
                else -> stringResource(R.string.value_auto)
            }
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_warp,
                title = stringResource(R.string.action_refresh_warp_key),
                valueText = keyStatus,
                accentValue = warpState.awgEnrolled || warpState.masqueEnrolled,
                onClick = onRefreshWarpKey,
            )
            MirrlyHairlineDivider()
            val customAwgSummary = warpState.customAwgSummary
            val customAwgValue = when {
                customAwgSummary != null && tuning.customAwgConfigEnabled ->
                    stringResource(R.string.custom_awg_row_on, customAwgSummary.endpoint)
                customAwgSummary != null ->
                    stringResource(R.string.custom_awg_row_saved_off)
                else -> stringResource(R.string.custom_awg_row_auto)
            }
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_warp,
                title = stringResource(R.string.title_custom_awg_config),
                valueText = customAwgValue,
                accentValue = customAwgSummary != null && tuning.customAwgConfigEnabled,
                onClick = onOpenCustomAwgConfig,
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_warp,
                title = stringResource(R.string.tuning_autopilot_warp_fallback),
                checked = tuning.autopilotWarpFallback,
                onCheckedChange = { onSaveTuning(tuning.copy(autopilotWarpFallback = it)) },
                infoKey = "s_ap_warp",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_autopilot_warp_fallback),
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_warp,
                title = stringResource(R.string.tuning_target_warp_split),
                checked = tuning.targetWarpSplitEnabled,
                onCheckedChange = { onSaveTuning(tuning.copy(targetWarpSplitEnabled = it)) },
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_warp,
                title = stringResource(R.string.tuning_hybrid_youtube_warp),
                checked = tuning.hybridYoutubeAlwaysWarp,
                onCheckedChange = { onSaveTuning(tuning.copy(hybridYoutubeAlwaysWarp = it)) },
                infoKey = "s_yt_warp",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_hybrid_youtube_warp),
            )
            MirrlyHairlineDivider()
            MirrlyExpandableEditorRow(
                iconRes = R.drawable.ic_vela_warp,
                title = stringResource(R.string.title_custom_split_domains),
                summaryValue = tuning.customSplitDomains.ifBlank { stringResource(R.string.value_none) },
                initialValue = tuning.customSplitDomains,
                placeholder = stringResource(R.string.hint_custom_split_domains),
                onSave = { onSaveTuning(tuning.copy(customSplitDomains = it)) },
                infoKey = "s_split",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_split_domains),
            )
        }
    }

    AdvancedSectionToggle(expanded = showAdv, isExpertForced = tuning.expertMode, onToggle = onToggleAdv)
    AnimatedVisibility(visible = showAdv) {
        Column(modifier = Modifier.fillMaxWidth()) {
            MirrlyGroupHeader(title = stringResource(R.string.settings_cat_advanced))
            MirrlyGroupCard {
                PillSelectorBlock(
                    iconRes = R.drawable.ic_vela_warp,
                    title = stringResource(R.string.title_masque_transport),
                    selectedKey = tuning.masqueTransport,
                    options = listOf(
                        "auto" to R.string.value_auto,
                        "http3" to R.string.masque_transport_h3,
                        "http2" to R.string.masque_transport_h2,
                    ),
                    onSelect = { onSaveTuning(tuning.copy(masqueTransport = it)) },
                )
                MirrlyHairlineDivider()
                PillSelectorStringBlock(
                    iconRes = R.drawable.ic_vela_warp,
                    title = stringResource(R.string.title_warp_endpoint_preset),
                    selectedKey = tuning.warpEndpointPreset,
                    options = listOf(
                        "auto" to stringResource(R.string.value_auto),
                        "162.159.192.2:1014" to "192.2:1014",
                        "162.159.192.2:854" to "192.2:854",
                        "188.114.96.2:859" to "96.2:859",
                        "162.159.192.1:500" to "192.1:500",
                        "162.159.192.1:4500" to "192.1:4500",
                        "162.159.198.1:443" to "H3:443",
                        "custom" to stringResource(R.string.dns_provider_custom),
                    ),
                    onSelect = { preset ->
                        onSaveTuning(
                            tuning.copy(
                                warpEndpointPreset = preset,
                                customWarpEndpoint = if (preset == "custom") tuning.customWarpEndpoint else "",
                            )
                        )
                    },
                )
                if (tuning.warpEndpointPreset == "custom" || tuning.customWarpEndpoint.isNotBlank()) {
                    MirrlyHairlineDivider()
                    MirrlyExpandableEditorRow(
                        iconRes = R.drawable.ic_vela_warp,
                        title = stringResource(R.string.title_custom_warp_endpoint),
                        summaryValue = tuning.customWarpEndpoint.ifBlank { stringResource(R.string.value_auto) },
                        initialValue = tuning.customWarpEndpoint,
                        placeholder = stringResource(R.string.hint_custom_warp_endpoint),
                        onSave = { onSaveTuning(tuning.copy(customWarpEndpoint = it)) },
                        infoKey = "s_ep",
                        expandedInfoKey = expandedInfoKey,
                        onToggleInfo = onToggleInfo,
                        helpText = stringResource(R.string.help_warp_endpoint),
                    )
                }
                MirrlyHairlineDivider()
                MirrlyExpandableEditorRow(
                    iconRes = R.drawable.ic_vela_warp,
                    title = stringResource(R.string.title_masque_sni),
                    summaryValue = tuning.masqueSni.ifBlank { stringResource(R.string.value_auto) },
                    initialValue = tuning.masqueSni,
                    placeholder = stringResource(R.string.hint_masque_sni),
                    onSave = { onSaveTuning(tuning.copy(masqueSni = it)) },
                    infoKey = "s_masque_sni",
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = onToggleInfo,
                    helpText = stringResource(R.string.help_masque_sni),
                )
                MirrlyHairlineDivider()
                PillSelectorBlock(
                    iconRes = R.drawable.ic_vela_warp,
                    title = stringResource(R.string.title_awg_junk_preset),
                    selectedKey = tuning.awgJunkPreset,
                    options = listOf(
                        "auto" to R.string.value_auto,
                        "jc4_40_70" to R.string.awg_junk_light,
                        "jc5_100_200" to R.string.awg_junk_medium,
                        "jc6_50_220" to R.string.awg_junk_strong,
                        "jc8_24_88" to R.string.awg_junk_aggressive,
                        "off" to R.string.state_off,
                    ),
                    onSelect = { onSaveTuning(tuning.copy(awgJunkPreset = it)) },
                )
                MirrlyHairlineDivider()
                PillSelectorBlock(
                    iconRes = R.drawable.ic_vela_warp,
                    title = stringResource(R.string.title_awg_i1_preset),
                    selectedKey = tuning.awgI1Preset,
                    options = listOf(
                        "auto" to R.string.value_auto,
                        "v1_full_quic" to R.string.awg_i1_v1,
                        "v2_compact_quic" to R.string.awg_i1_v2,
                        "v3_dynamic_quic" to R.string.awg_i1_v3,
                        "v4_dual_dns_stun" to R.string.awg_i1_v4,
                        "v5_dual_stun_quic" to R.string.awg_i1_v5,
                        "off" to R.string.state_off,
                    ),
                    onSelect = { onSaveTuning(tuning.copy(awgI1Preset = it)) },
                )
                MirrlyHairlineDivider()
                MirrlyExpandableEditorRow(
                    iconRes = R.drawable.ic_vela_warp,
                    title = stringResource(R.string.title_warp_license),
                    summaryValue = licenseNotice ?: stringResource(R.string.value_auto),
                    initialValue = "",
                    placeholder = stringResource(R.string.hint_warp_license),
                    onSave = { key ->
                        if (key.isNotBlank()) {
                            onBindWarpLicense(key) { ok, err ->
                                onSetLicenseNotice(
                                    if (ok) appliedMsg else (err?.takeIf { it.isNotBlank() } ?: licenseErrMsg)
                                )
                            }
                        }
                    },
                    infoKey = "s_warp_lic",
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = onToggleInfo,
                    helpText = stringResource(R.string.help_warp_license),
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 14.dp, end = 14.dp, bottom = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = licenseNotice.orEmpty(),
                        color = palette.textMuted,
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.weight(1f),
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_unbind_license),
                        active = false,
                        onClick = {
                            onUnbindWarpLicense { ok, err ->
                                onSetLicenseNotice(
                                    if (ok) unboundMsg else (err?.takeIf { it.isNotBlank() } ?: licenseErrMsg)
                                )
                            }
                        },
                    )
                    MirrlyTwoTapDangerButton(
                        idleLabel = stringResource(R.string.action_reset_warp),
                        confirmLabel = stringResource(R.string.action_reset_warp_confirm),
                        onConfirm = onResetWarpOverrides,
                    )
                }
            }
        }
    }
}

@Composable
private fun SectionTelegramMirrly(
    tuning: VelaTuningSettings,
    batteryUnrestricted: Boolean,
    batteryBannerDismissed: Boolean,
    showAdv: Boolean,
    onToggleAdv: () -> Unit,
    expandedInfoKey: String?,
    onToggleInfo: (String) -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onRotateTgSecret: () -> Unit,
    onCopyTgLink: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    onOpenOemBackgroundSettings: () -> Unit,
) {
    val oemProfile = OemBackgroundHelper.currentProfile()
    val oemConfigured = !batteryUnrestricted && batteryBannerDismissed && oemProfile.aggressiveBgKiller
    val batteryValue = stringResource(
        when {
            batteryUnrestricted -> R.string.battery_unrestricted_short
            oemConfigured -> R.string.battery_oem_configured_short
            else -> R.string.battery_restricted_short
        }
    )
    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.settings_cat_main))
        MirrlyGroupCard {
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_telegram,
                title = stringResource(R.string.tuning_tg_smart),
                checked = tuning.telegramSmartRouting,
                onCheckedChange = { onSaveTuning(tuning.copy(telegramSmartRouting = it)) },
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_telegram,
                title = stringResource(R.string.tuning_tg_sync_vpn),
                checked = tuning.tgSyncWithVpn,
                onCheckedChange = { onSaveTuning(tuning.copy(tgSyncWithVpn = it)) },
                infoKey = "s_tg_sync",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_tg_sync_vpn),
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_telegram,
                title = stringResource(R.string.tuning_tg_http80),
                checked = tuning.tgHttp80Enabled,
                onCheckedChange = { onSaveTuning(tuning.copy(tgHttp80Enabled = it)) },
                infoKey = "s_tg_http",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_tg_http80),
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_telegram,
                title = stringResource(R.string.tuning_tg_cf),
                checked = tuning.tgCfEnabled,
                onCheckedChange = { onSaveTuning(tuning.copy(tgCfEnabled = it)) },
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_telegram,
                title = stringResource(R.string.tuning_tg_autostart),
                checked = tuning.tgAutostart,
                onCheckedChange = { onSaveTuning(tuning.copy(tgAutostart = it)) },
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_settings,
                title = stringResource(R.string.tg_background_keepalive_row),
                valueText = batteryValue,
                accentValue = !batteryUnrestricted && !oemConfigured,
                trailingChevron = true,
                onClick = onOpenBatterySettings,
            )
            if (oemProfile.aggressiveBgKiller) {
                MirrlyHairlineDivider()
                MirrlyActionRow(
                    iconRes = R.drawable.ic_vela_settings,
                    title = stringResource(R.string.action_oem_autostart, oemProfile.displayName),
                    trailingChevron = true,
                    onClick = onOpenOemBackgroundSettings,
                )
            }
        }
    }

    AdvancedSectionToggle(expanded = showAdv, isExpertForced = tuning.expertMode, onToggle = onToggleAdv)
    AnimatedVisibility(visible = showAdv) {
        Column(modifier = Modifier.fillMaxWidth()) {
            MirrlyGroupHeader(title = stringResource(R.string.settings_cat_advanced))
            MirrlyGroupCard {
                MirrlyExpandableEditorRow(
                    iconRes = R.drawable.ic_vela_telegram,
                    title = stringResource(R.string.title_tg_pool_size),
                    summaryValue = tuning.tgPoolSize.toString(),
                    initialValue = tuning.tgPoolSize.toString(),
                    placeholder = "4",
                    onSave = { raw ->
                        raw.trim().toIntOrNull()?.let { v -> onSaveTuning(tuning.copy(tgPoolSize = v)) }
                    },
                )
                MirrlyHairlineDivider()
                MirrlyExpandableEditorRow(
                    iconRes = R.drawable.ic_vela_telegram,
                    title = stringResource(R.string.title_tg_buffer_kb),
                    summaryValue = tuning.tgBufferKb.toString(),
                    initialValue = tuning.tgBufferKb.toString(),
                    placeholder = "256",
                    onSave = { raw ->
                        raw.trim().toIntOrNull()?.let { v -> onSaveTuning(tuning.copy(tgBufferKb = v)) }
                    },
                )
                MirrlyHairlineDivider()
                MirrlyExpandableEditorRow(
                    iconRes = R.drawable.ic_vela_telegram,
                    title = stringResource(R.string.title_tg_cf_domain),
                    summaryValue = tuning.tgCfDomain.ifBlank { stringResource(R.string.value_auto) },
                    initialValue = tuning.tgCfDomain,
                    placeholder = stringResource(R.string.hint_tg_cf_domain),
                    onSave = { onSaveTuning(tuning.copy(tgCfDomain = it)) },
                    infoKey = "s_tg_cf",
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = onToggleInfo,
                    helpText = stringResource(R.string.help_tg_cf),
                )
                MirrlyHairlineDivider()
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_telegram,
                    title = stringResource(R.string.tuning_tg_tls_split),
                    checked = tuning.tgTlsSplit,
                    onCheckedChange = { onSaveTuning(tuning.copy(tgTlsSplit = it)) },
                )
                MirrlyHairlineDivider()
                MirrlyActionRow(
                    iconRes = R.drawable.ic_vela_telegram,
                    title = stringResource(R.string.action_copy_tg_link),
                    trailingChevron = true,
                    onClick = onCopyTgLink,
                )
                MirrlyHairlineDivider()
                MirrlyActionRow(
                    iconRes = R.drawable.ic_vela_telegram,
                    title = stringResource(R.string.action_rotate_tg_secret),
                    onClick = onRotateTgSecret,
                )
                MirrlyHairlineDivider()
                MirrlySwitchRow(
                    iconRes = R.drawable.ic_vela_diagnostics,
                    title = stringResource(R.string.tuning_tg_verbose),
                    checked = tuning.tgVerbose,
                    onCheckedChange = { onSaveTuning(tuning.copy(tgVerbose = it)) },
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SectionDnsApps(
    tuning: VelaTuningSettings,
    expandedInfoKey: String?,
    onToggleInfo: (String) -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onOpenExcludedAppsPicker: () -> Unit,
    onOpenSiteFilter: () -> Unit,
    onClearVelaCaches: () -> Unit,
    onOpenAppInfo: (String) -> Unit,
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    var installedCacheApps by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
    LaunchedEffect(context) {
        installedCacheApps = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            CACHE_SHORTCUT_APPS.filter { (pkg, _) ->
                runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getPackageInfo(pkg, 0)
                    }
                }.isSuccess
            }
        }
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.section_network_dns))
        MirrlyGroupCard {
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_dns,
                title = stringResource(R.string.tuning_doh_enabled),
                checked = tuning.dohEnabled,
                onCheckedChange = { onSaveTuning(tuning.copy(dohEnabled = it)) },
            )
            MirrlyHairlineDivider()
            PillSelectorBlock(
                iconRes = R.drawable.ic_vela_dns,
                title = stringResource(R.string.title_dns_provider),
                selectedKey = tuning.dnsProvider,
                options = listOf(
                    "auto" to R.string.value_auto,
                    "adguard" to R.string.dns_provider_adguard,
                    "yandex" to R.string.dns_provider_yandex,
                    "comss" to R.string.dns_provider_comss,
                    "cloudflare" to R.string.dns_provider_cloudflare,
                    "quad9" to R.string.dns_provider_quad9,
                    "google" to R.string.dns_provider_google,
                    "malw" to R.string.dns_provider_malw,
                    "xbox" to R.string.dns_provider_xbox,
                    "astracat" to R.string.dns_provider_astracat,
                    "custom" to R.string.dns_provider_custom,
                ),
                onSelect = { onSaveTuning(tuning.copy(dnsProvider = it, warpDnsPreset = "auto")) },
            )
            AnimatedVisibility(
                visible = tuning.dnsProvider == "custom",
                enter = expandVertically() + fadeIn(),
                exit = shrinkVertically() + fadeOut(),
            ) {
                Column {
                    MirrlyHairlineDivider()
                    MirrlyExpandableEditorRow(
                        iconRes = R.drawable.ic_vela_dns,
                        title = stringResource(R.string.title_custom_doh_url),
                        summaryValue = tuning.customDohUrl.ifBlank { stringResource(R.string.value_none) },
                        initialValue = tuning.customDohUrl,
                        placeholder = stringResource(R.string.hint_custom_doh_url),
                        onSave = { onSaveTuning(tuning.copy(customDohUrl = it)) },
                        infoKey = "s_custom_doh",
                        expandedInfoKey = expandedInfoKey,
                        onToggleInfo = onToggleInfo,
                        helpText = stringResource(R.string.help_custom_doh_url),
                    )
                }
            }
            MirrlyHairlineDivider()
            MirrlyExpandableEditorRow(
                iconRes = R.drawable.ic_vela_dns,
                title = stringResource(R.string.title_dns_fallback_ip),
                summaryValue = tuning.dnsFallbackIp,
                initialValue = tuning.dnsFallbackIp,
                placeholder = "1.1.1.1",
                onSave = { onSaveTuning(tuning.copy(dnsFallbackIp = it)) },
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_dns,
                title = stringResource(R.string.tuning_yt_eu_doh),
                checked = tuning.youtubeEuDoh,
                onCheckedChange = { onSaveTuning(tuning.copy(youtubeEuDoh = it)) },
                infoKey = "s_yt_doh",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_yt_doh),
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_dns,
                title = stringResource(R.string.tuning_ai_split),
                checked = tuning.aiSplitEnabled,
                onCheckedChange = { onSaveTuning(tuning.copy(aiSplitEnabled = it)) },
                infoKey = "s_ai_dns",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_ai_dns),
            )
            AnimatedVisibility(visible = tuning.aiSplitEnabled) {
                Column {
                    MirrlyHairlineDivider()
                    MirrlyExpandableEditorRow(
                        iconRes = R.drawable.ic_vela_dns,
                        title = stringResource(R.string.title_ai_dot_sni),
                        summaryValue = tuning.aiDotSni,
                        initialValue = tuning.aiDotSni,
                        placeholder = stringResource(R.string.hint_ai_dot_sni),
                        onSave = { onSaveTuning(tuning.copy(aiDotSni = it)) },
                        infoKey = "s_ai_sni",
                        expandedInfoKey = expandedInfoKey,
                        onToggleInfo = onToggleInfo,
                        helpText = stringResource(R.string.help_ai_sni),
                    )
                }
            }
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_dns,
                title = stringResource(R.string.tuning_game_dns),
                checked = tuning.gameDnsEnabled,
                onCheckedChange = { onSaveTuning(tuning.copy(gameDnsEnabled = it)) },
                infoKey = "s_game_dns",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_game_dns),
            )
            MirrlyHairlineDivider()
            val filterSummary = when {
                tuning.appListType == "whitelist" ->
                    stringResource(R.string.app_filter_summary_only, tuning.excludedPackages.size)
                tuning.appListType == "blacklist" && tuning.excludedPackages.isNotEmpty() ->
                    stringResource(R.string.app_filter_summary_except, tuning.excludedPackages.size)
                tuning.bypassRuApps -> stringResource(R.string.app_filter_summary_all_ru)
                else -> stringResource(R.string.app_filter_summary_all)
            }
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_settings,
                title = stringResource(R.string.title_app_filter),
                valueText = filterSummary,
                accentValue = tuning.appListType != "disable" || tuning.bypassRuApps,
                trailingChevron = true,
                onClick = onOpenExcludedAppsPicker,
            )
            MirrlyHairlineDivider()
            val warpSitesCount = tuning.customSplitDomains.split(',').count { it.isNotBlank() }
            val bypassSitesCount = tuning.customBypassDomains.split(',').count { it.isNotBlank() }
            val siteSummary = when {
                warpSitesCount > 0 && bypassSitesCount > 0 ->
                    stringResource(R.string.site_filter_summary_both, warpSitesCount, bypassSitesCount)
                warpSitesCount > 0 ->
                    stringResource(R.string.site_filter_summary_warp, warpSitesCount)
                bypassSitesCount > 0 ->
                    stringResource(R.string.site_filter_summary_bypass, bypassSitesCount)
                else -> stringResource(R.string.site_filter_summary_off)
            }
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_dns,
                title = stringResource(R.string.title_site_filter),
                valueText = siteSummary,
                accentValue = warpSitesCount > 0 || bypassSitesCount > 0,
                trailingChevron = true,
                onClick = onOpenSiteFilter,
            )
        }
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.section_cache_cleanup))
        MirrlyGroupCard {
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_dns,
                title = stringResource(R.string.action_clear_vela_cache),
                valueText = "DNS · DPI",
                accentValue = true,
                onClick = onClearVelaCaches,
                infoKey = "s_clear_cache",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_clear_vela_cache),
            )
            MirrlyHairlineDivider()
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = stringResource(R.string.title_app_cache_shortcuts),
                    color = palette.textPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                )
                Text(
                    text = stringResource(R.string.help_app_cache_shortcuts),
                    color = palette.textMuted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                if (installedCacheApps.isEmpty()) {
                    Text(
                        text = stringResource(R.string.empty_target_apps_installed),
                        color = palette.textMuted,
                        fontSize = 12.sp,
                    )
                } else {
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        installedCacheApps.forEach { (pkg, label) ->
                            MirrlyOutlinePill(
                                label = label,
                                active = false,
                                onClick = { onOpenAppInfo(pkg) },
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SectionSystemAppearance(
    tuning: VelaTuningSettings,
    expandedInfoKey: String?,
    onToggleInfo: (String) -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onSelectTheme: (SurfaceTheme) -> Unit,
    onSelectAccent: (VelaAccentPreset) -> Unit,
    onToggleAnimations: (Boolean) -> Unit,
    onOpenBatterySettings: () -> Unit,
    onOpenOemBackgroundSettings: () -> Unit,
    onOpenPermissionsWizard: () -> Unit,
    onAddQuickTile: () -> Unit,
    batteryUnrestricted: Boolean,
    batteryBannerDismissed: Boolean,
    notificationsGranted: Boolean,
    autostartConfirmed: Boolean,
) {
    val palette = LocalVelaPalette.current
    val oemProfile = OemBackgroundHelper.currentProfile()
    val oemConfigured = !batteryUnrestricted && batteryBannerDismissed && oemProfile.aggressiveBgKiller
    val allPermissionsReady = notificationsGranted && (batteryUnrestricted || batteryBannerDismissed) && autostartConfirmed
    val batteryValue = stringResource(
        when {
            batteryUnrestricted -> R.string.battery_unrestricted_short
            oemConfigured -> R.string.battery_oem_configured_short
            else -> R.string.battery_restricted_short
        }
    )
    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.section_appearance))
        MirrlyGroupCard {
            PillSelectorBlock(
                iconRes = R.drawable.ic_vela_theme,
                title = stringResource(R.string.title_surface_theme),
                selectedKey = tuning.surfaceTheme.key,
                options = listOf(
                    SurfaceTheme.OCEAN.key to R.string.theme_ocean,
                    SurfaceTheme.AMOLED.key to R.string.theme_amoled,
                    SurfaceTheme.OBSIDIAN.key to R.string.theme_obsidian,
                    SurfaceTheme.DAYLIGHT.key to R.string.theme_daylight,
                ),
                onSelect = { key -> onSelectTheme(SurfaceTheme.fromKey(key)) },
            )
            MirrlyHairlineDivider()
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = stringResource(R.string.title_accent_color),
                    color = palette.textPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                )
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    for (preset in VelaAccentPreset.entries) {
                        val active = tuning.accentPreset == preset
                        val chipShape = RoundedCornerShape(12.dp)
                        val dotColor = Color(preset.primaryArgb)
                        Surface(
                            shape = chipShape,
                            color = if (active) dotColor.copy(alpha = 0.14f) else Color.Transparent,
                            modifier = Modifier
                                .velaFocusBorder(chipShape, if (active) dotColor else palette.border)
                                .springPress { onSelectAccent(preset) },
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(10.dp)
                                        .clip(CircleShape)
                                        .background(dotColor),
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = localizedAccentName(preset),
                                    color = if (active) palette.textPrimary else palette.textMuted,
                                    fontSize = 12.5.sp,
                                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                                )
                            }
                        }
                    }
                }
            }
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_diagnostics,
                title = stringResource(R.string.title_animations_particles),
                checked = tuning.animationsEnabled,
                onCheckedChange = onToggleAnimations,
                infoKey = "s_anim",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_animations),
            )
            MirrlyHairlineDivider()
            PillSelectorBlock(
                iconRes = R.drawable.ic_vela_settings,
                title = stringResource(R.string.title_app_language),
                selectedKey = tuning.appLanguage,
                options = listOf(
                    "system" to R.string.lang_system,
                    "ru" to R.string.lang_russian,
                    "en" to R.string.lang_english,
                ),
                onSelect = { onSaveTuning(tuning.copy(appLanguage = it)) },
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_home,
                title = stringResource(R.string.tuning_auto_connect),
                checked = tuning.autoConnect,
                onCheckedChange = { onSaveTuning(tuning.copy(autoConnect = it)) },
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_home,
                title = stringResource(R.string.tuning_autostart_boot),
                checked = tuning.autostartOnBoot,
                onCheckedChange = { onSaveTuning(tuning.copy(autostartOnBoot = it)) },
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_settings,
                title = stringResource(R.string.action_battery_settings),
                valueText = batteryValue,
                accentValue = !batteryUnrestricted && !oemConfigured,
                trailingChevron = true,
                onClick = onOpenBatterySettings,
            )
            if (oemProfile.aggressiveBgKiller) {
                MirrlyHairlineDivider()
                MirrlyActionRow(
                    iconRes = R.drawable.ic_vela_settings,
                    title = stringResource(R.string.action_oem_autostart, oemProfile.displayName),
                    trailingChevron = true,
                    onClick = onOpenOemBackgroundSettings,
                )
            }
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_notification,
                title = stringResource(R.string.action_permissions_wizard),
                valueText = stringResource(
                    if (allPermissionsReady) R.string.onboarding_perm_configured_badge else R.string.onboarding_perm_needed
                ),
                accentValue = !allPermissionsReady,
                trailingChevron = true,
                onClick = onOpenPermissionsWizard,
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_home,
                title = stringResource(R.string.action_add_quick_tile),
                trailingChevron = true,
                onClick = onAddQuickTile,
            )
        }
    }
}

@Composable
private fun SectionBackupLogs(
    backupNotice: String?,
    expandedInfoKey: String?,
    onToggleInfo: (String) -> Unit,
    onImportBackup: () -> Unit,
    onExportBackup: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onSaveLogFile: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.backup_section_title))
        MirrlyGroupCard {
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_backup,
                title = stringResource(R.string.action_import_backup),
                valueText = "JSON",
                accentValue = false,
                onClick = onImportBackup,
                infoKey = "s_backup",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.help_backup_import),
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_backup,
                title = stringResource(R.string.action_export_backup),
                valueText = "JSON",
                accentValue = false,
                onClick = onExportBackup,
            )
            if (!backupNotice.isNullOrBlank()) {
                MirrlyHairlineDivider()
                Text(
                    text = backupNotice,
                    color = palette.primary,
                    fontSize = 12.5.sp,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                )
            }
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_diagnostics,
                title = stringResource(R.string.diagnostics_title),
                trailingChevron = true,
                onClick = onOpenDiagnostics,
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_backup,
                title = stringResource(R.string.action_save_log_file),
                valueText = ".TXT",
                accentValue = true,
                onClick = onSaveLogFile,
            )
        }
    }
}

private data class CommunityLinkCardSpec(
    @param:DrawableRes val iconRes: Int,
    @param:StringRes val titleRes: Int,
    val handleOrHost: String,
    @param:StringRes val descRes: Int,
    @param:StringRes val ctaRes: Int,
    val url: String,
    val label: String,
    val accent: Boolean = false,
)

@Composable
private fun SectionAbout(
    onOpenExternalUrl: (String, String) -> Unit,
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    var activeLinkCard by remember { mutableStateOf<CommunityLinkCardSpec?>(null) }

    val channelCard = CommunityLinkCardSpec(
        iconRes = R.drawable.ic_vela_telegram,
        titleRes = R.string.action_about_tg_channel,
        handleOrHost = "@velamirel_news",
        descRes = R.string.about_card_tg_channel_desc,
        ctaRes = R.string.about_card_tg_channel_cta,
        url = "https://t.me/velamirel_news",
        label = "Telegram Channel",
    )
    val chatCard = CommunityLinkCardSpec(
        iconRes = R.drawable.ic_vela_telegram,
        titleRes = R.string.action_about_tg_chat,
        handleOrHost = "@velamirel",
        descRes = R.string.about_card_tg_chat_desc,
        ctaRes = R.string.about_card_tg_chat_cta,
        url = "https://t.me/velamirel",
        label = "Telegram Chat",
    )
    val githubCard = CommunityLinkCardSpec(
        iconRes = R.drawable.ic_vela_settings,
        titleRes = R.string.action_about_github,
        handleOrHost = "github.com/FershAni/VelaMirel",
        descRes = R.string.about_card_github_desc,
        ctaRes = R.string.about_card_github_cta,
        url = "https://github.com/FershAni/VelaMirel",
        label = "GitHub",
    )
    val supportCard = CommunityLinkCardSpec(
        iconRes = R.drawable.ic_vela_home,
        titleRes = R.string.action_support_cloudtips,
        handleOrHost = "pay.cloudtips.ru",
        descRes = R.string.about_card_cloudtips_desc,
        ctaRes = R.string.about_card_cloudtips_cta,
        url = "https://pay.cloudtips.ru/p/dbcd455b",
        label = "CloudTips",
        accent = true,
    )

    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.about_section_title))
        MirrlyGroupCard {
            MirrlyInfoRow(
                iconRes = R.drawable.ic_vela_settings,
                title = stringResource(R.string.title_app_version),
                valueText = BuildConfig.VERSION_NAME,
            )
            MirrlyHairlineDivider()
            MirrlyInfoRow(
                iconRes = R.drawable.ic_vela_dpi,
                title = stringResource(R.string.title_core_version),
                valueText = stringResource(R.string.value_core_engines),
            )
            MirrlyHairlineDivider()
            MirrlyInfoRow(
                iconRes = R.drawable.ic_vela_home,
                title = stringResource(R.string.title_about_stack),
                valueText = stringResource(R.string.value_about_stack),
            )
        }
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.about_links_header))
        MirrlyGroupCard {
            MirrlyActionRow(
                iconRes = channelCard.iconRes,
                title = stringResource(channelCard.titleRes),
                subtitle = channelCard.handleOrHost,
                trailingChevron = true,
                onClick = { activeLinkCard = channelCard },
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = chatCard.iconRes,
                title = stringResource(chatCard.titleRes),
                subtitle = chatCard.handleOrHost,
                trailingChevron = true,
                onClick = { activeLinkCard = chatCard },
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = githubCard.iconRes,
                title = stringResource(githubCard.titleRes),
                subtitle = "GitHub",
                trailingChevron = true,
                onClick = { activeLinkCard = githubCard },
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = supportCard.iconRes,
                title = stringResource(supportCard.titleRes),
                subtitle = "CloudTips",
                accentValue = true,
                trailingChevron = true,
                onClick = { activeLinkCard = supportCard },
            )
        }
    }

    val spec = activeLinkCard
    MirrlyBottomSheet(
        visible = spec != null,
        onDismiss = { activeLinkCard = null },
        title = spec?.let { stringResource(it.titleRes) }.orEmpty(),
    ) {
        if (spec != null) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = Color(palette.surfaceTheme.elevatedArgb),
                border = BorderStroke(
                    1.dp,
                    if (spec.accent) palette.primary.copy(alpha = 0.45f) else palette.border,
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = palette.primary.copy(alpha = 0.14f),
                            border = BorderStroke(1.dp, palette.primary.copy(alpha = 0.45f)),
                            modifier = Modifier.size(44.dp),
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    painter = painterResource(spec.iconRes),
                                    contentDescription = null,
                                    tint = palette.primary,
                                    modifier = Modifier.size(22.dp),
                                )
                            }
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = stringResource(spec.titleRes),
                                color = palette.textPrimary,
                                fontSize = 15.5.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = spec.handleOrHost,
                                color = palette.primary,
                                fontSize = 12.5.sp,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                    }
                    Text(
                        text = stringResource(spec.descRes),
                        color = palette.textMuted,
                        fontSize = 13.sp,
                        lineHeight = 18.sp,
                    )
                }
            }

            Spacer(Modifier.height(14.dp))

            val primaryBtnShape = RoundedCornerShape(14.dp)
            Surface(
                shape = primaryBtnShape,
                color = palette.primary,
                modifier = Modifier
                    .fillMaxWidth()
                    .velaFocusBorder(primaryBtnShape, palette.onPrimary)
                    .springPress {
                        activeLinkCard = null
                        onOpenExternalUrl(spec.label, spec.url)
                    },
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier.padding(vertical = 13.dp, horizontal = 16.dp),
                ) {
                    Text(
                        text = stringResource(spec.ctaRes),
                        color = palette.onPrimary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }

            Spacer(Modifier.height(8.dp))

            val copyBtnShape = RoundedCornerShape(14.dp)
            Surface(
                shape = copyBtnShape,
                color = Color.Transparent,
                border = BorderStroke(1.dp, palette.border),
                modifier = Modifier
                    .fillMaxWidth()
                    .velaFocusBorder(copyBtnShape, palette.primary)
                    .springPress {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        cm?.setPrimaryClip(ClipData.newPlainText(spec.label, spec.url))
                        Toast.makeText(context, R.string.link_copied_fallback, Toast.LENGTH_SHORT).show()
                        activeLinkCard = null
                    },
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier.padding(vertical = 11.dp, horizontal = 16.dp),
                ) {
                    Text(
                        text = stringResource(R.string.action_copy_link),
                        color = palette.textPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }
    }
}

@Composable
private fun AdvancedSectionToggle(
    expanded: Boolean,
    isExpertForced: Boolean,
    onToggle: () -> Unit,
) {
    if (isExpertForced) return
    MirrlyGroupCard {
        MirrlyActionRow(
            iconRes = R.drawable.ic_vela_settings,
            title = stringResource(R.string.action_toggle_advanced),
            valueText = if (expanded) stringResource(R.string.state_active_short) else stringResource(R.string.value_open),
            accentValue = expanded,
            trailingChevron = !expanded,
            onClick = onToggle,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PillSelectorBlock(
    @DrawableRes iconRes: Int,
    title: String,
    selectedKey: String,
    options: List<Pair<String, Int>>,
    onSelect: (String) -> Unit,
) {
    val resolved = options.map { (k, res) -> k to stringResource(res) }
    PillSelectorStringBlock(
        iconRes = iconRes,
        title = title,
        selectedKey = selectedKey,
        options = resolved,
        onSelect = onSelect,
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PillSelectorStringBlock(
    @DrawableRes iconRes: Int,
    title: String,
    selectedKey: String,
    options: List<Pair<String, String>>,
    onSelect: (String) -> Unit,
) {
    val palette = LocalVelaPalette.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = null,
                tint = palette.primary,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(12.dp))
            Text(
                text = title,
                color = palette.textPrimary,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
            )
        }
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            for ((key, label) in options) {
                MirrlyOutlinePill(
                    label = label,
                    active = selectedKey == key,
                    onClick = { onSelect(key) },
                )
            }
        }
    }
}

@Composable
private fun localizedThemeName(theme: SurfaceTheme): String = stringResource(
    when (theme) {
        SurfaceTheme.OCEAN -> R.string.theme_ocean
        SurfaceTheme.AMOLED -> R.string.theme_amoled
        SurfaceTheme.OBSIDIAN -> R.string.theme_obsidian
        SurfaceTheme.DAYLIGHT -> R.string.theme_daylight
    }
)

@Composable
private fun localizedAccentName(preset: VelaAccentPreset): String = stringResource(
    when (preset) {
        VelaAccentPreset.CYAN_PRISM -> R.string.accent_cyan_prism
        VelaAccentPreset.WARP_AMBER -> R.string.accent_warp_amber
        VelaAccentPreset.CYBER_RUBY -> R.string.accent_cyber_ruby
        VelaAccentPreset.ACID_LIME -> R.string.accent_acid_lime
        VelaAccentPreset.COBALT_ICE -> R.string.accent_cobalt_ice
        VelaAccentPreset.VIOLET_PULSE -> R.string.accent_violet_pulse
    }
)
