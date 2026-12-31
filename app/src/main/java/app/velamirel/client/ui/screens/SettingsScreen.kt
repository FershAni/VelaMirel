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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.key
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.BuildConfig
import app.velamirel.client.R
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.LocalClassicAppearance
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
import app.velamirel.client.ui.mirrly.buildPalette
import app.velamirel.client.ui.mirrly.springPress
import app.velamirel.client.ui.mirrly.velaFocusBorder
import app.velamirel.client.update.AppUpdateState
import app.velamirel.client.vpn.BackgroundAccess
import app.velamirel.client.vpn.OemBackgroundHelper
import app.velamirel.client.vpn.OemFamily
import app.velamirel.client.vpn.OemSurvivalProfile
import app.velamirel.client.warp.WarpUiState
import app.velamirel.xraylab.xrayImportIntent
import app.velamirel.xraylab.InterfaceScale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal enum class SettingsSection(
    @param:StringRes val titleRes: Int,
    @param:DrawableRes val iconRes: Int,
) {
    MODE_QUICK(R.string.cat_mode_quick, R.drawable.ic_vela_home),
    DPI_STRATEGIES(R.string.cat_dpi_strategies, R.drawable.ic_vela_dpi),
    WARP_TUNNELS(R.string.cat_warp_tunnels, R.drawable.ic_vela_warp),
    TELEGRAM_MIRRLY(R.string.cat_telegram_mirrly, R.drawable.ic_vela_telegram),
    DNS_APPS(R.string.cat_dns_apps, R.drawable.ic_vela_dns),
    APP_SITE_FILTERS(R.string.cat_app_site_filters, R.drawable.ic_vela_settings),
    SYSTEM_APPEARANCE(R.string.cat_system_appearance, R.drawable.ic_vela_theme),
    BACKUP_LOGS(R.string.cat_backup_logs, R.drawable.ic_vela_backup),
    ABOUT(R.string.cat_about, R.drawable.ic_tide_sail),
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
internal fun SettingsScreen(
    tuning: VelaTuningSettings,
    warpState: WarpUiState,
    backupNotice: String?,
    batteryUnrestricted: Boolean = true,
    notificationsGranted: Boolean = true,
    autostartReviewed: Boolean = false,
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
    vpnActive: Boolean = false,
    tideMotion: TideMotionChoice? = null,
    requestedSection: SettingsSection? = null,
    onConsumeRequestedSection: () -> Unit = {},
    updateState: AppUpdateState = AppUpdateState.Idle,
    onCheckUpdates: () -> Unit = {},
    onOpenWhatsNew: () -> Unit = {},
    onOpenAutoSetup: () -> Unit = {},
    xrayActive: Boolean = false,
    socksActive: Boolean = false,
    backgroundAccess: BackgroundAccess = BackgroundAccess(),
    onClassicAppearanceChange: (Boolean) -> Unit = {},
) {
    val palette = LocalVelaPalette.current
    val modeNotice = settingsModeNotice(tuning.vpnMode, vpnActive, xrayActive, socksActive)
    var activeSection by rememberSaveable { mutableStateOf<SettingsSection?>(null) }
    var advExpanded by rememberSaveable { mutableStateOf(false) }
    var expandedInfoKey by rememberSaveable { mutableStateOf<String?>(null) }
    var licenseNotice by rememberSaveable { mutableStateOf<String?>(null) }

    LaunchedEffect(requestedSection) {
        if (requestedSection != null) {
            advExpanded = tuning.expertMode
            activeSection = requestedSection
            onConsumeRequestedSection()
        }
    }

    val toggleInfo: (String) -> Unit = { key ->
        expandedInfoKey = if (expandedInfoKey == key) null else key
    }

    BackHandler(enabled = activeSection != null) {
        activeSection = null
    }

    val menuScroll = rememberScrollState()
    val sectionScroll = key(activeSection) { rememberScrollState() }
    val currentSec = activeSection
    Column(
        Modifier.adaptiveMaxWidth(sectionWidthLimit()).fillMaxSize()
            .verticalScroll(if (currentSec == null) menuScroll else sectionScroll),
    ) {
        TideSectionHeader(
            title = stringResource(currentSec?.titleRes ?: R.string.nav_settings),
            onBack = if (currentSec == null) null else { { activeSection = null } },
        )
        Column(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            if (currentSec == null) {
                SettingsHubContent(
                    tuning = tuning,
                    warpState = warpState,
                    modeNotice = modeNotice,
                    backupNotice = backupNotice,
                    onSaveTuning = onSaveTuning,
                    onOpenExternalUrl = onOpenExternalUrl,
                    onOpenSection = { sec ->
                        advExpanded = tuning.expertMode
                        activeSection = sec
                    },
                    expandedInfoKey = expandedInfoKey,
                    onToggleInfo = toggleInfo,
                )
            } else {
                val showAdv = tuning.expertMode || advExpanded
                when (currentSec) {
                    SettingsSection.MODE_QUICK -> SectionModeQuick(
                        tuning = tuning,
                        modeNotice = modeNotice,
                        showAdv = showAdv,
                        onToggleAdv = { advExpanded = !advExpanded },
                        expandedInfoKey = expandedInfoKey,
                        onToggleInfo = toggleInfo,
                        onSaveTuning = onSaveTuning,
                        onOpenAutoSetup = onOpenAutoSetup,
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
                        onOpenSiteFilter = onOpenSiteFilter,
                    )
                    SettingsSection.TELEGRAM_MIRRLY -> SectionTelegramMirrly(
                        tuning = tuning,
                        warpState = warpState,
                        vpnActive = vpnActive,
                        batteryUnrestricted = batteryUnrestricted,
                        backgroundAccess = backgroundAccess,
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
                        onClearVelaCaches = onClearVelaCaches,
                        onOpenAppInfo = onOpenAppInfo,
                    )
                    SettingsSection.APP_SITE_FILTERS -> SectionAppSiteFilters(
                        tuning = tuning,
                        xrayActive = xrayActive,
                        onOpenExcludedAppsPicker = onOpenExcludedAppsPicker,
                        onOpenSiteFilter = onOpenSiteFilter,
                    )
                    SettingsSection.SYSTEM_APPEARANCE -> SectionSystemAppearance(
                        tuning = tuning,
                        onClassicAppearanceChange = onClassicAppearanceChange,
                        batteryUnrestricted = batteryUnrestricted,
                        backgroundAccess = backgroundAccess,
                        notificationsGranted = notificationsGranted,
                        autostartReviewed = autostartReviewed,
                        expandedInfoKey = expandedInfoKey,
                        onToggleInfo = toggleInfo,
                        onSaveTuning = onSaveTuning,
                        onSelectTheme = onSelectTheme,
                        onSelectAccent = onSelectAccent,
                        onToggleAnimations = onToggleAnimations,
                        tideMotion = tideMotion,
                        onOpenBatterySettings = onOpenBatterySettings,
                        onOpenOemBackgroundSettings = onOpenOemBackgroundSettings,
                        onOpenPermissionsWizard = onOpenPermissionsWizard,
                        onAddQuickTile = onAddQuickTile,
                    )
                    SettingsSection.BACKUP_LOGS -> SectionBackupLogs(
                        hasSavedAddress = tuning.customWarpEndpoint.isNotBlank() || tuning.masqueEndpoint.isNotEmpty(),
                        backupNotice = backupNotice,
                        expandedInfoKey = expandedInfoKey,
                        onToggleInfo = toggleInfo,
                        onImportBackup = onImportBackup,
                        onExportBackup = onExportBackup,
                        onOpenDiagnostics = onOpenDiagnostics,
                        onSaveLogFile = onSaveLogFile,
                    )
                    SettingsSection.ABOUT -> SectionAbout(
                        updateState = updateState,
                        onCheckUpdates = onCheckUpdates,
                        onOpenWhatsNew = onOpenWhatsNew,
                        onOpenExternalUrl = onOpenExternalUrl,
                    )
                }
            }
        }
    }
}

@Composable
internal fun xrayLauncher(largeFont: Boolean, importOnly: Boolean = false): () -> Unit {
    val context = LocalContext.current
    val palette = LocalVelaPalette.current
    val colors = MaterialTheme.colorScheme
    return {
        context.startActivity(xrayImportIntent(context, colors, isLight = palette.isLight, largeFont = largeFont, importOnly = importOnly))
    }
}

@Composable
private fun SettingsHubContent(
    tuning: VelaTuningSettings,
    warpState: WarpUiState,
    modeNotice: SettingsModeNotice?,
    backupNotice: String?,
    expandedInfoKey: String?,
    onToggleInfo: (String) -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onOpenExternalUrl: (String, String) -> Unit,
    onOpenSection: (SettingsSection) -> Unit,
) {
    val palette = LocalVelaPalette.current
    var showThanks by rememberSaveable { mutableStateOf(false) }

    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupCard {
            val appearance = SettingsSection.SYSTEM_APPEARANCE
            MirrlyActionRow(
                iconRes = if (tuning.surfaceTheme.isLight) R.drawable.ic_tide_day else R.drawable.ic_tide_night,
                title = stringResource(appearance.titleRes),
                valueText = sectionSummary(appearance, tuning, warpState, modeNotice),
                accentValue = true,
                trailingChevron = true,
                onClick = { onOpenSection(appearance) },
            )
            MirrlyHairlineDivider()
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
                iconRes = R.drawable.ic_vela_dpi,
                title = stringResource(R.string.home_socks_title),
                infoKey = "s_home_socks",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(R.string.home_socks_hint),
                checked = tuning.showSocks5OnHome,
                onCheckedChange = { onSaveTuning(tuning.copy(showSocks5OnHome = it)) },
            )
            MirrlyHairlineDivider()
            PillSelectorBlock(
                iconRes = R.drawable.ic_vela_theme,
                title = stringResource(R.string.ui_interface_scale),
                selectedKey = tuning.interfaceScale.key,
                options = listOf(
                    InterfaceScale.AUTO.key to R.string.ui_scale_auto,
                    InterfaceScale.COMPACT.key to R.string.ui_scale_compact,
                    InterfaceScale.STANDARD.key to R.string.ui_scale_standard,
                    InterfaceScale.LARGE.key to R.string.ui_scale_large,
                    InterfaceScale.SYSTEM.key to R.string.ui_scale_system,
                ),
                announceSelection = true,
                onSelect = { onSaveTuning(tuning.copy(interfaceScale = InterfaceScale.fromKey(it))) },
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

    for ((label, sections) in settingsGroups) {
        Column(Modifier.fillMaxWidth()) {
            MirrlyGroupHeader(title = stringResource(label))
            MirrlyGroupCard {
                sections.forEachIndexed { index, section ->
                    if (index > 0) MirrlyHairlineDivider()
                    MirrlyActionRow(
                        iconRes = section.iconRes,
                        title = stringResource(section.titleRes),
                        valueText = sectionSummary(section, tuning, warpState, modeNotice),
                        accentValue = section == SettingsSection.WARP_TUNNELS &&
                            (warpState.awgEnrolled || warpState.masqueEnrolled),
                        trailingChevron = true,
                        onClick = { onOpenSection(section) },
                    )
                    if (section == SettingsSection.BACKUP_LOGS) {
                        MirrlyHairlineDivider()
                        MirrlyActionRow(
                            iconRes = thanksCard.iconRes,
                            title = stringResource(thanksCard.titleRes),
                            subtitle = stringResource(R.string.tips211_subtitle, thanksCard.label),
                            accentValue = true,
                            trailingChevron = true,
                            onClick = { showThanks = true },
                        )
                    }
                }
            }
        }
    }
    CommunityLinkSheet(thanksCard.takeIf { showThanks }, { showThanks = false }, onOpenExternalUrl)
}

private val settingsGroups = listOf(
    R.string.tide_settings_connections to listOf(
        SettingsSection.MODE_QUICK, SettingsSection.TELEGRAM_MIRRLY, SettingsSection.APP_SITE_FILTERS,
    ),
    R.string.tide_settings_network to listOf(
        SettingsSection.DPI_STRATEGIES, SettingsSection.WARP_TUNNELS, SettingsSection.DNS_APPS,
    ),
    R.string.tide_settings_app to listOf(SettingsSection.BACKUP_LOGS, SettingsSection.ABOUT),
)

private val dnsProviders = listOf(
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
)

@Composable
private fun dnsProviderLabel(key: String) =
    stringResource(dnsProviders.firstOrNull { it.first == key }?.second ?: R.string.value_auto)

@Composable
private fun sectionSummary(
    sec: SettingsSection,
    tuning: VelaTuningSettings,
    warpState: WarpUiState,
    modeNotice: SettingsModeNotice?,
): String? = when (sec) {
    SettingsSection.MODE_QUICK -> stringResource(
        modeNotice?.summary ?: if (tuning.vpnMode == "proxy") R.string.vpn_mode_proxy else R.string.vpn_mode_vpn,
    )
    SettingsSection.DPI_STRATEGIES -> when (tuning.dpiDesyncMethod) {
        "multisplit" -> stringResource(R.string.dpi_method_multisplit)
        "hostfakesplit" -> stringResource(R.string.dpi_method_hostfake)
        "disorder" -> stringResource(R.string.dpi_method_disorder)
        "oob" -> stringResource(R.string.dpi_method_oob)
        else -> stringResource(R.string.value_auto)
    }
    SettingsSection.WARP_TUNNELS -> when {
        tuning.customAwgConfigEnabled && warpState.customAwgSummary == null -> stringResource(R.string.net_profile)
        warpState.enrolling -> stringResource(R.string.state_enrolling)
        warpState.awgEnrolled || warpState.masqueEnrolled -> stringResource(R.string.state_key_ready)
        else -> stringResource(R.string.value_auto)
    }
    SettingsSection.TELEGRAM_MIRRLY -> if (tuning.tgHttp80Enabled) "HTTP 80" else "TLS 443"
    SettingsSection.DNS_APPS -> if (tuning.dohEnabled) dnsProviderLabel(tuning.dnsProvider) else stringResource(R.string.dns_provider_off)
    SettingsSection.APP_SITE_FILTERS -> null
    SettingsSection.SYSTEM_APPEARANCE -> localizedThemeName(tuning.surfaceTheme)
    SettingsSection.BACKUP_LOGS -> "JSON · .TXT"
    SettingsSection.ABOUT -> BuildConfig.VERSION_NAME
}

@Composable
private fun SectionModeQuick(
    tuning: VelaTuningSettings,
    modeNotice: SettingsModeNotice?,
    showAdv: Boolean,
    onToggleAdv: () -> Unit,
    expandedInfoKey: String?,
    onToggleInfo: (String) -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onOpenAutoSetup: () -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.settings_cat_main))
        MirrlyGroupCard {
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_autopilot,
                title = stringResource(R.string.auto_setup_row_title),
                valueText = stringResource(R.string.badge_beta),
                accentValue = true,
                trailingChevron = true,
                onClick = onOpenAutoSetup,
            )
            MirrlyHairlineDivider()
            PillSelectorBlock(
                iconRes = R.drawable.ic_vela_home,
                title = stringResource(R.string.title_vpn_mode),
                selectedKey = tuning.vpnMode,
                options = listOf("vpn" to R.string.vpn_mode_vpn, "proxy" to R.string.vpn_mode_proxy),
                onSelect = { onSaveTuning(tuning.copy(vpnMode = it)) },
            )
            if (modeNotice != null) {
                Text(
                    stringResource(modeNotice.description),
                    color = LocalVelaPalette.current.textPrimary,
                    fontSize = 14.sp,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                )
            }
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
                val invalidPort = stringResource(R.string.settings_invalid_proxy_port)
                MirrlyExpandableEditorRow(
                    iconRes = R.drawable.ic_vela_settings,
                    title = stringResource(R.string.title_proxy_port),
                    summaryValue = tuning.proxyPort.toString(),
                    initialValue = tuning.proxyPort.toString(),
                    placeholder = stringResource(R.string.hint_proxy_port),
                    validationError = { if (parseProxyPort(it) == null) invalidPort else null },
                    onSave = { raw -> parseProxyPort(raw)?.let { onSaveTuning(tuning.copy(proxyPort = it)) } },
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
    val vpnRunning by app.velamirel.client.vpn.VelaVpnService.isRunning.collectAsStateWithLifecycle()
    val studioIsMobile = if (vpnRunning) {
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

@OptIn(ExperimentalLayoutApi::class)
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
    onOpenSiteFilter: () -> Unit,
) {
    val palette = LocalVelaPalette.current
    val appliedMsg = stringResource(R.string.state_license_applied)
    val unboundMsg = stringResource(R.string.state_license_unbound)
    val licenseErrMsg = stringResource(R.string.state_license_error)

    Column(modifier = Modifier.fillMaxWidth()) {
        PersonalWarpCard()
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
                customAwgSummary == null && tuning.customAwgConfigEnabled -> stringResource(R.string.net_profile)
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
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_warp,
                title = stringResource(R.string.telegram_web_via_awg),
                subtitle = stringResource(R.string.telegram_web_via_awg_hint),
                checked = tuning.telegramWebViaAwg,
                onCheckedChange = { onSaveTuning(tuning.copy(telegramWebViaAwg = it)) },
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_warp,
                title = stringResource(R.string.title_custom_split_domains),
                valueText = stringResource(R.string.site_filter_summary_warp, VelaSettingsStore.normalizeDomainList(tuning.customSplitDomains).size),
                trailingChevron = true,
                onClick = onOpenSiteFilter,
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
            MirrlyGroupHeader(title = stringResource(R.string.mode_short_masque))
            MirrlyGroupCard {
                PillSelectorBlock(
                    iconRes = R.drawable.ic_vela_warp,
                    title = stringResource(R.string.title_masque_transport),
                    announceSelection = true,
                    selectedKey = tuning.masqueTransport,
                    options = listOf(
                        "auto" to R.string.value_auto,
                        "http3" to R.string.masque_transport_h3,
                        "http2" to R.string.masque_transport_h2,
                    ),
                    onSelect = { onSaveTuning(tuning.copy(masqueTransport = it)) },
                )
                MirrlyHairlineDivider()
                MasqueEndpointSettings(tuning.masqueEndpoint) { address ->
                    onSaveTuning(tuning.copy(masqueEndpoint = address))
                }
                MirrlyHairlineDivider()
                MasqueSniPicker(tuning.masqueSni) { name ->
                    if (name != tuning.masqueSni) onSaveTuning(tuning.copy(masqueSni = name))
                }
            }
            MirrlyGroupHeader(title = stringResource(R.string.mode_short_awg))
            MirrlyGroupCard {
                if (tuning.customAwgConfigEnabled) {
                    Text(
                        text = stringResource(R.string.awg_profile_priority),
                        color = palette.textMuted,
                        fontSize = 14.sp,
                        lineHeight = 20.sp,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                    )
                }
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
                        "162.159.198.1:443" to "198.1:443",
                        "custom" to stringResource(R.string.dns_provider_custom),
                    ),
                    onSelect = { preset -> onSaveTuning(tuning.copy(warpEndpointPreset = preset)) },
                )
                if (tuning.warpEndpointPreset == "auto" && !tuning.customAwgConfigEnabled) {
                    Text(
                        text = stringResource(R.string.warp_endpoint_auto_info),
                        color = palette.textMuted,
                        fontSize = 14.sp,
                        lineHeight = 20.sp,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                    )
                }
                if (tuning.warpEndpointPreset == "custom") {
                    MirrlyHairlineDivider()
                    val invalidEndpoint = stringResource(R.string.settings_invalid_warp_address)
                    MirrlyExpandableEditorRow(
                        iconRes = R.drawable.ic_vela_warp,
                        title = stringResource(R.string.title_custom_warp_endpoint),
                        summaryValue = tuning.customWarpEndpoint.ifBlank { stringResource(R.string.value_auto) },
                        initialValue = tuning.customWarpEndpoint,
                        placeholder = stringResource(R.string.hint_custom_warp_endpoint),
                        validationError = { if (VelaSettingsStore.sanitizeEndpoint(it).isBlank()) invalidEndpoint else null },
                        onSave = { onSaveTuning(tuning.copy(customWarpEndpoint = VelaSettingsStore.sanitizeEndpoint(it))) },
                        infoKey = "s_ep",
                        expandedInfoKey = expandedInfoKey,
                        onToggleInfo = onToggleInfo,
                        helpText = stringResource(R.string.help_warp_endpoint),
                    )
                }
                if (tuning.customWarpEndpoint.isNotBlank()) {
                    if (tuning.warpEndpointPreset != "custom") {
                        Text(
                            stringResource(R.string.settings_warp_address_saved),
                            color = palette.textMuted,
                            fontSize = 13.sp,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        )
                    }
                    MirrlyTwoTapDangerButton(
                        idleLabel = stringResource(R.string.settings_forget_warp_address),
                        confirmLabel = stringResource(R.string.settings_forget_warp_confirm),
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        onConfirm = { onSaveTuning(tuning.forgetWarpAddress()) },
                    )
                }
                MirrlyHairlineDivider()
                PillSelectorBlock(
                    iconRes = R.drawable.ic_vela_warp,
                    title = stringResource(R.string.title_awg_junk_preset),
                    announceSelection = true,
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
                    announceSelection = true,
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
            }
            MirrlyGroupHeader(title = stringResource(R.string.warp_account_and_reset))
            MirrlyGroupCard {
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
                FlowRow(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 14.dp, end = 14.dp, bottom = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (!licenseNotice.isNullOrBlank()) {
                        Text(
                            text = licenseNotice,
                            color = palette.textMuted,
                            fontSize = 14.sp,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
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
private fun BatterySettingsRows(
    @StringRes title: Int,
    batteryUnrestricted: Boolean,
    backgroundAccess: BackgroundAccess,
    oem: OemSurvivalProfile,
    onOpenBatterySettings: () -> Unit,
    onOpenOemBackgroundSettings: () -> Unit,
) {
    val status = when {
        backgroundAccess.confirmingBattery -> R.string.power211_checking
        backgroundAccess.batteryUnavailable -> R.string.power211_unknown
        batteryUnrestricted -> R.string.battery_unrestricted_short
        else -> R.string.battery_restricted_short
    }
    MirrlyActionRow(
        iconRes = R.drawable.ic_vela_settings,
        title = stringResource(title),
        valueText = stringResource(status),
        accentValue = !batteryUnrestricted && !backgroundAccess.batteryUnavailable,
        trailingChevron = true,
        onClick = onOpenBatterySettings,
    )
    if (oem.aggressiveBgKiller) {
        val hyperOs = oem.family == OemFamily.XIAOMI_HYPEROS
        MirrlyHairlineDivider()
        MirrlyActionRow(
            iconRes = R.drawable.ic_vela_settings,
            title = stringResource(
                if (hyperOs) R.string.power211_oem_title else R.string.action_oem_autostart,
                oem.displayName,
            ),
            valueText = if (hyperOs && backgroundAccess.batteryReviewed) {
                stringResource(R.string.onboarding_perm_reviewed_badge)
            } else null,
            trailingChevron = true,
            onClick = onOpenOemBackgroundSettings,
        )
    }
}

@Composable
private fun SectionTelegramMirrly(
    tuning: VelaTuningSettings,
    warpState: WarpUiState,
    vpnActive: Boolean,
    batteryUnrestricted: Boolean,
    backgroundAccess: BackgroundAccess,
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
    val palette = LocalVelaPalette.current
    val oemProfile = OemBackgroundHelper.currentProfile()
    val showTgWarpHint = vpnActive &&
        (warpState.mode == TunnelRoutingMode.FULL_WARP_MASQUE ||
            warpState.mode == TunnelRoutingMode.FULL_WARP_AWG)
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
            if (showTgWarpHint) {
                MirrlyHairlineDivider()
                Text(
                    text = stringResource(R.string.tg_warp_bypass_warning),
                    color = palette.warning,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                )
            }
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
                iconRes = R.drawable.ic_vela_telegram,
                title = stringResource(R.string.action_copy_tg_link),
                onClick = onCopyTgLink,
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_telegram,
                title = stringResource(R.string.action_rotate_tg_secret),
                trailingChevron = true,
                onClick = onRotateTgSecret,
            )
            MirrlyHairlineDivider()
            BatterySettingsRows(
                R.string.tg_background_keepalive_row, batteryUnrestricted, backgroundAccess,
                oemProfile, onOpenBatterySettings, onOpenOemBackgroundSettings,
            )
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
    onClearVelaCaches: () -> Unit,
    onOpenAppInfo: (String) -> Unit,
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    var confirmNetworkReset by remember { mutableStateOf(false) }
    if (confirmNetworkReset) {
        NetworkResetConfirmation(onDismiss = { confirmNetworkReset = false }, onConfirm = onClearVelaCaches)
    }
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
            val urls = app.velamirel.client.core.MasqueConfigBuilder.resolveDnsUrls(tuning)
            val tunnelDns = when {
                !tuning.dohEnabled -> stringResource(R.string.dns_tunnel_default)
                urls.warpOverrideUrl != null -> stringResource(R.string.dns_tunnel_legacy, dnsProviderLabel(tuning.warpDnsPreset))
                urls.providerUrl != null -> stringResource(R.string.dns_tunnel_selected, dnsProviderLabel(tuning.dnsProvider))
                else -> stringResource(R.string.dns_tunnel_default)
            }
            Text(
                tunnelDns, color = palette.textMuted, fontSize = 12.sp, lineHeight = 17.sp,
                modifier = Modifier.padding(start = 14.dp, end = 14.dp, bottom = 10.dp),
            )
            MirrlyHairlineDivider()
            PillSelectorBlock(
                iconRes = R.drawable.ic_vela_dns,
                title = stringResource(R.string.title_dns_provider),
                selectedKey = tuning.dnsProvider,
                options = dnsProviders,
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
        }
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.section_cache_cleanup))
        MirrlyGroupCard {
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_dns,
                title = stringResource(R.string.action_clear_vela_cache),
                subtitle = stringResource(R.string.summary_clear_vela_cache),
                onClick = { confirmNetworkReset = true },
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

@Composable
private fun SectionAppSiteFilters(
    tuning: VelaTuningSettings,
    xrayActive: Boolean,
    onOpenExcludedAppsPicker: () -> Unit,
    onOpenSiteFilter: () -> Unit,
) {
    val rules = vpnAppRules(tuning, LocalContext.current.packageName)
    var showDirectApps by rememberSaveable { mutableStateOf(false) }
    if (showDirectApps) DirectAppsSheet(rules, xrayActive) { showDirectApps = false }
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
    MirrlyGroupCard {
        MirrlyActionRow(
            iconRes = R.drawable.ic_vela_settings,
            title = stringResource(R.string.title_app_filter),
            valueText = rules.summary(),
            accentValue = tuning.appListType != "disable" || tuning.bypassRuApps,
            trailingChevron = true,
            onClick = onOpenExcludedAppsPicker,
        )
        MirrlyHairlineDivider()
        MirrlyActionRow(
            iconRes = R.drawable.ic_vela_home,
            title = stringResource(R.string.settings_direct_apps),
            subtitle = stringResource(if (xrayActive) R.string.settings_filter_xray else R.string.settings_filter_scope),
            trailingChevron = true,
            onClick = { showDirectApps = true },
        )
        MirrlyHairlineDivider()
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SectionSystemAppearance(
    tuning: VelaTuningSettings,
    onClassicAppearanceChange: (Boolean) -> Unit,
    expandedInfoKey: String?,
    onToggleInfo: (String) -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onSelectTheme: (SurfaceTheme) -> Unit,
    onSelectAccent: (VelaAccentPreset) -> Unit,
    onToggleAnimations: (Boolean) -> Unit,
    tideMotion: TideMotionChoice?,
    onOpenBatterySettings: () -> Unit,
    onOpenOemBackgroundSettings: () -> Unit,
    onOpenPermissionsWizard: () -> Unit,
    onAddQuickTile: () -> Unit,
    batteryUnrestricted: Boolean,
    backgroundAccess: BackgroundAccess,
    notificationsGranted: Boolean,
    autostartReviewed: Boolean,
) {
    val palette = LocalVelaPalette.current
    val oemProfile = OemBackgroundHelper.currentProfile()
    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.section_appearance))
        MirrlyGroupCard {
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_theme,
                title = stringResource(R.string.classic_appearance),
                subtitle = stringResource(R.string.classic_appearance_hint),
                checked = LocalClassicAppearance.current,
                onCheckedChange = onClassicAppearanceChange,
            )
            MirrlyHairlineDivider()
            LauncherAppearanceRow()
        }
        Spacer(Modifier.height(18.dp))
        MirrlyGroupHeader(title = stringResource(R.string.appearance_colors_motion))
        MirrlyGroupCard {
            MirrlySwitchRow(
                iconRes = R.drawable.ic_tide_sail,
                title = stringResource(if (LocalClassicAppearance.current) R.string.classic_animation else R.string.title_animations_particles),
                checked = tideMotion?.enabled ?: tuning.animationsEnabled,
                onCheckedChange = tideMotion?.onChange ?: onToggleAnimations,
                subtitle = if (tideMotion?.reduced == true) stringResource(R.string.tide_still_system) else null,
                infoKey = "s_anim",
                expandedInfoKey = expandedInfoKey,
                onToggleInfo = onToggleInfo,
                helpText = stringResource(if (LocalClassicAppearance.current) R.string.classic_animation_hint else R.string.help_animations),
            )
            MirrlyHairlineDivider()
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
                        val dotColor = buildPalette(tuning.surfaceTheme, preset, LocalClassicAppearance.current).primary
                        Surface(
                            shape = chipShape,
                            color = if (active) dotColor.copy(alpha = 0.14f) else Color.Transparent,
                            modifier = Modifier
                                .velaFocusBorder(chipShape, if (active) dotColor else palette.border)
                                .semantics { role = Role.RadioButton; selected = active }
                                .springPress { onSelectAccent(preset) },
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.heightIn(min = 48.dp).padding(horizontal = 10.dp, vertical = 7.dp),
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
        }
    }
    Column(Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.tide_settings_system))
        MirrlyGroupCard {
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
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_settings,
                title = stringResource(R.string.tuning_auto_check_updates),
                checked = tuning.autoCheckUpdates,
                onCheckedChange = { onSaveTuning(tuning.copy(autoCheckUpdates = it)) },
            )
            MirrlyHairlineDivider()
            MirrlySwitchRow(
                iconRes = R.drawable.ic_vela_notification,
                title = stringResource(R.string.tuning_show_whats_new),
                checked = tuning.showWhatsNewOnUpdate,
                onCheckedChange = { onSaveTuning(tuning.copy(showWhatsNewOnUpdate = it)) },
            )
        }
    }
    Column(Modifier.fillMaxWidth()) {
        MirrlyGroupHeader(title = stringResource(R.string.tide_settings_permissions))
        MirrlyGroupCard {
            BatterySettingsRows(
                R.string.action_battery_settings, batteryUnrestricted, backgroundAccess,
                oemProfile, onOpenBatterySettings, onOpenOemBackgroundSettings,
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_notification,
                title = stringResource(R.string.action_permissions_wizard),
                valueText = stringResource(
                    permissionsReviewSummary(
                        notificationsGranted = notificationsGranted,
                        batteryUnrestricted = batteryUnrestricted,
                        needsOemReview = oemProfile.aggressiveBgKiller,
                        autostartReviewed = autostartReviewed,
                        backgroundAccess = backgroundAccess,
                        oemBatteryPending = oemProfile.family == OemFamily.XIAOMI_HYPEROS &&
                            !backgroundAccess.batteryReviewed,
                    )
                ),
                accentValue = (!notificationsGranted && !backgroundAccess.notificationsUnavailable) ||
                    backgroundAccess.restricted == true,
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

internal fun permissionsReviewSummary(
    notificationsGranted: Boolean,
    batteryUnrestricted: Boolean,
    needsOemReview: Boolean,
    autostartReviewed: Boolean,
    backgroundAccess: BackgroundAccess = BackgroundAccess(),
    oemBatteryPending: Boolean = false,
): Int = when {
    !notificationsGranted && !backgroundAccess.notificationsUnavailable -> R.string.onboarding_perm_needed
    backgroundAccess.restricted == true -> R.string.power211_restricted
    backgroundAccess.confirmingBattery -> R.string.power211_checking
    backgroundAccess.notificationsUnavailable || backgroundAccess.batteryUnavailable ||
        backgroundAccess.restrictionUnavailable -> R.string.power211_unknown
    needsOemReview && !autostartReviewed -> R.string.onboarding_perm_check_autostart
    !batteryUnrestricted || oemBatteryPending -> R.string.onboarding_perm_battery_status
    needsOemReview -> R.string.onboarding_perm_reviewed_badge
    else -> R.string.onboarding_perm_configured_badge
}

@Composable
private fun SectionBackupLogs(
    hasSavedAddress: Boolean,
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
                subtitle = if (hasSavedAddress) stringResource(R.string.entry_address_in_backup) else null,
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

private val thanksCard = CommunityLinkCardSpec(
    iconRes = R.drawable.ic_vela_home,
    titleRes = R.string.action_support_cloudtips,
    handleOrHost = "pay.cloudtips.ru",
    descRes = R.string.about_card_cloudtips_desc,
    ctaRes = R.string.about_card_cloudtips_cta,
    url = "https://pay.cloudtips.ru/p/dbcd455b",
    label = "CloudTips",
    accent = true,
)

@Composable
private fun SectionAbout(
    updateState: AppUpdateState,
    onCheckUpdates: () -> Unit,
    onOpenWhatsNew: () -> Unit,
    onOpenExternalUrl: (String, String) -> Unit,
) {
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

    Column(modifier = Modifier.fillMaxWidth()) {
        MirrlyGroupCard {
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
            MirrlyHairlineDivider()
            MirrlyInfoRow(
                iconRes = R.drawable.ic_vela_settings,
                title = stringResource(R.string.title_app_version),
                valueText = BuildConfig.VERSION_NAME,
            )
            MirrlyHairlineDivider()
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_notification,
                title = stringResource(R.string.action_open_whats_new, BuildConfig.VERSION_NAME),
                trailingChevron = true,
                onClick = onOpenWhatsNew,
            )
            MirrlyHairlineDivider()
            val updateValueText = when (updateState) {
                is AppUpdateState.Checking -> stringResource(R.string.update_status_checking)
                is AppUpdateState.Available -> "v${updateState.info.version}"
                is AppUpdateState.ReadyToInstall -> "v${updateState.info.version}"
                is AppUpdateState.Downloading -> "${(updateState.bytesRead * 100L / updateState.totalBytes.coerceAtLeast(1L)).coerceIn(0L, 100L)}%"
                is AppUpdateState.NoUpdate -> stringResource(
                    if (updateState.installedIsNewer) R.string.update_status_newer else R.string.update_status_latest
                )
                else -> BuildConfig.VERSION_NAME
            }
            MirrlyActionRow(
                iconRes = R.drawable.ic_vela_backup,
                title = stringResource(R.string.action_check_updates),
                valueText = updateValueText,
                accentValue = updateState is AppUpdateState.Available || updateState is AppUpdateState.ReadyToInstall,
                trailingChevron = true,
                onClick = onCheckUpdates,
            )
            MirrlyHairlineDivider()
            ApkAuthenticity()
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
            OpenSourceLicenses()
        }
    }

    CommunityLinkSheet(activeLinkCard, { activeLinkCard = null }, onOpenExternalUrl)
}

@Composable
private fun CommunityLinkSheet(
    spec: CommunityLinkCardSpec?,
    onDismiss: () -> Unit,
    onOpenExternalUrl: (String, String) -> Unit,
) {
    if (spec == null) return
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    MirrlyBottomSheet(
        visible = true,
        onDismiss = onDismiss,
        title = stringResource(spec.titleRes),
    ) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceVariant,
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
                        onDismiss()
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
                        onDismiss()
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
    announceSelection: Boolean = false,
    onSelect: (String) -> Unit,
) {
    val resolved = options.map { (k, res) -> k to stringResource(res) }
    PillSelectorStringBlock(
        iconRes = iconRes,
        title = title,
        selectedKey = selectedKey,
        options = resolved,
        announceSelection = announceSelection,
        onSelect = onSelect,
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun PillSelectorStringBlock(
    @DrawableRes iconRes: Int,
    title: String,
    selectedKey: String,
    options: List<Pair<String, String>>,
    announceSelection: Boolean = true,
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
                    modifier = if (announceSelection) Modifier.semantics {
                        role = Role.RadioButton
                        selected = selectedKey == key
                    } else Modifier,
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
        VelaAccentPreset.CLASSIC_TEAL -> R.string.accent_classic_teal
        VelaAccentPreset.WARP_AMBER -> R.string.accent_warp_amber
        VelaAccentPreset.CYBER_RUBY -> R.string.accent_cyber_ruby
        VelaAccentPreset.ACID_LIME -> R.string.accent_acid_lime
        VelaAccentPreset.COBALT_ICE -> R.string.accent_cobalt_ice
        VelaAccentPreset.VIOLET_PULSE -> R.string.accent_violet_pulse
    }
)
