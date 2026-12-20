package app.velamirel.client.ui.screens

import android.content.Intent
import android.os.Build
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toBitmap
import app.velamirel.client.BuildConfig
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.CustomStrategyProbeResult
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.TunTelemetrySnapshot
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.NetworkTestReport
import app.velamirel.client.core.VelaDiagnosticsFormatter
import app.velamirel.client.core.VelaNative
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.ui.SurfaceTheme
import app.velamirel.client.ui.VelaAccentPreset
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.MirrlySwitchRow
import app.velamirel.client.ui.mirrly.OrbVisualState
import app.velamirel.client.ui.mirrly.VelaMirelTheme
import app.velamirel.client.ui.mirrly.VelaStarfieldCanvas
import app.velamirel.client.ui.mirrly.adaptiveMaxWidth
import app.velamirel.client.ui.mirrly.rememberDeviceTilt
import app.velamirel.client.ui.mirrly.springPress
import app.velamirel.client.ui.mirrly.velaFocusBorder
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.warp.WarpUiState
import com.mirrly.tgproxy.service.masque.MasqueNativeEngine
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class VelaTab(
    @param:StringRes val labelRes: Int,
    @param:DrawableRes val iconRes: Int,
) {
    HOME(R.string.nav_home, R.drawable.ic_vela_home),
    AUTOPILOT(R.string.nav_autopilot, R.drawable.ic_vela_autopilot),
    SETTINGS(R.string.nav_settings, R.drawable.ic_vela_settings),
}

@Composable
fun VelaMirelRoot(
    tuning: VelaTuningSettings,
    vpnActive: Boolean,
    tunSnap: TunTelemetrySnapshot?,
    warpState: WarpUiState,
    autopilotState: AutopilotUiState,
    dpiState: DpiProxyUiState,
    tgState: TelegramProxyState,
    strictPrivateDnsHost: String? = null,
    batteryUnrestricted: Boolean = true,
    batteryBannerDismissed: Boolean = false,
    notificationsGranted: Boolean = true,
    autostartConfirmed: Boolean = false,
    showPermissionsOnboarding: Boolean = false,
    backupNotice: String?,
    customAwgNotice: String? = null,
    customAwgNoticeIsError: Boolean = false,
    onPickCustomAwgFile: () -> Unit = {},
    onImportCustomAwgText: (String) -> Unit = {},
    onDeleteCustomAwgConfig: () -> Unit = {},
    onClearCustomAwgNotice: () -> Unit = {},
    onCopyText: (String, String) -> Unit,
    onToggleVpn: () -> Unit,
    onSelectMode: (TunnelRoutingMode) -> Unit,
    onOpenPrivateDnsSettings: () -> Unit = {},
    onSwitchToWarpRescue: () -> Unit,
    onDismissWarpRescue: () -> Unit,
    onSetAutopilotEnabled: (Boolean) -> Unit,
    onRescanAutopilot: () -> Unit,
    onClearAutopilotCache: () -> Unit,
    onSelectManualPreset: (DpiPreset) -> Unit,
    onToggleTg: () -> Unit,
    onConnectTgDirect: () -> Unit,
    onCopyTgLink: () -> Unit,
    onToggleSocks5: () -> Unit,
    onSaveTuning: (VelaTuningSettings) -> Unit,
    onAddQuickTile: () -> Unit,
    onSelectTheme: (SurfaceTheme) -> Unit,
    onSelectAccent: (VelaAccentPreset) -> Unit,
    onToggleAnimations: (Boolean) -> Unit,
    onRefreshWarpKey: () -> Unit,
    onBindWarpLicense: (String, (Boolean, String?) -> Unit) -> Unit,
    onUnbindWarpLicense: ((Boolean, String?) -> Unit) -> Unit,
    onRotateTgSecret: () -> Unit,
    onResetWarpOverrides: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    onOpenOemBackgroundSettings: () -> Unit = {},
    onRequestNotifications: () -> Unit = {},
    onOpenAutostartSettings: () -> Unit = {},
    onDismissPermissionsOnboarding: () -> Unit = {},
    onOpenPermissionsWizard: () -> Unit = {},
    onDismissBatteryBanner: () -> Unit = {},
    onClearVelaCaches: () -> Unit,
    onOpenAppInfo: (String) -> Unit,
    onOpenExternalUrl: (String, String) -> Unit,
    onImportBackup: () -> Unit,
    onExportBackup: () -> Unit,
    onSaveLogFile: (String) -> Unit,
    onClearLogs: () -> Unit,
    onTestCustomStrategy: (suspend (String, Int, List<String>) -> CustomStrategyProbeResult?)? = null,
    onRunNetworkTest: (suspend () -> NetworkTestReport)? = null,
) {
    val baseDensity = LocalDensity.current
    val scaledDensity = Density(
        density = baseDensity.density,
        fontScale = baseDensity.fontScale * if (tuning.largeFont) 1.15f else 1f,
    )
    CompositionLocalProvider(LocalDensity provides scaledDensity) {
    VelaMirelTheme(
        surfaceTheme = tuning.surfaceTheme,
        accentPreset = tuning.accentPreset,
    ) {
        val palette = LocalVelaPalette.current
        val scope = rememberCoroutineScope()
        var currentTab by rememberSaveable { mutableStateOf(VelaTab.HOME) }
        var showDiagnosticsSheet by rememberSaveable { mutableStateOf(false) }
        var showExcludedAppsSheet by rememberSaveable { mutableStateOf(false) }
        var showSiteFilterSheet by rememberSaveable { mutableStateOf(false) }
        var showCustomAwgSheet by rememberSaveable { mutableStateOf(false) }
        var showNetworkTestSheet by rememberSaveable { mutableStateOf(false) }
        var showStrategyStudioSheet by rememberSaveable { mutableStateOf(false) }
        var studioPreloadName by rememberSaveable { mutableStateOf<String?>(null) }
        var studioPreloadArgs by rememberSaveable { mutableStateOf<String?>(null) }

        val anySheetOpen = showDiagnosticsSheet ||
            showExcludedAppsSheet ||
            showSiteFilterSheet ||
            showNetworkTestSheet ||
            showStrategyStudioSheet ||
            showPermissionsOnboarding
        val blurModifier = if (anySheetOpen && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            Modifier.blur(16.dp)
        } else {
            Modifier
        }

        val isProxyModeRoot = tuning.vpnMode == "proxy"
        val primaryActiveRoot = if (isProxyModeRoot) dpiState.running else vpnActive
        val isProbingRoot = primaryActiveRoot && autopilotState.enabled && autopilotState.snapshot.state == "probing"
        val isWarningRoot = !isProxyModeRoot &&
            vpnActive &&
            tuning.autopilotWarpFallback &&
            autopilotState.enabled &&
            autopilotState.snapshot.recommendWarp &&
            !autopilotState.bannerDismissed &&
            warpState.mode != TunnelRoutingMode.FULL_WARP_MASQUE &&
            warpState.mode != TunnelRoutingMode.FULL_WARP_AWG
        val rootOrbState = when {
            !primaryActiveRoot -> OrbVisualState.IDLE
            isWarningRoot -> OrbVisualState.WARNING
            isProbingRoot -> OrbVisualState.PROBING
            else -> OrbVisualState.CONNECTED
        }
        val activeIsMobile = if (vpnActive) {
            VelaVpnService.currentNetworkContext().first
        } else {
            VelaDpiProxyController.isCellularActive(LocalContext.current)
        }

        val deviceTilt by rememberDeviceTilt(animationsEnabled = tuning.animationsEnabled)
        Box(modifier = Modifier.fillMaxSize()) {
            VelaStarfieldCanvas(
                animationsEnabled = tuning.animationsEnabled,
                vpnActive = primaryActiveRoot,
                orbState = rootOrbState,
                tiltRollDeg = deviceTilt.rollDeg,
                tiltPitchNorm = deviceTilt.pitchNorm,
            )

            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .then(blurModifier)
                    .statusBarsPadding()
                    .navigationBarsPadding(),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    contentAlignment = Alignment.TopCenter,
                ) {
                    Crossfade(
                        targetState = currentTab,
                        animationSpec = tween(180),
                        label = "tabCrossfade",
                    ) { tab ->
                        when (tab) {
                            VelaTab.HOME -> HomeScreen(
                                vpnActive = vpnActive,
                                tunSnap = tunSnap,
                                warpState = warpState,
                                autopilotState = autopilotState,
                                dpiState = dpiState,
                                tgState = tgState,
                                animationsEnabled = tuning.animationsEnabled,
                                tiltRollDeg = deviceTilt.rollDeg,
                                vpnMode = tuning.vpnMode,
                                autopilotWarpFallback = tuning.autopilotWarpFallback,
                                tgSyncWithVpn = tuning.tgSyncWithVpn,
                                strictPrivateDnsHost = strictPrivateDnsHost,
                                batteryUnrestricted = batteryUnrestricted,
                                batteryBannerDismissed = batteryBannerDismissed,
                                onToggleVpn = onToggleVpn,
                                onSelectMode = onSelectMode,
                                onOpenPrivateDnsSettings = onOpenPrivateDnsSettings,
                                onOpenBatterySettings = onOpenBatterySettings,
                                onOpenOemBackgroundSettings = onOpenOemBackgroundSettings,
                                onDismissBatteryBanner = onDismissBatteryBanner,
                                onOpenAutopilotTab = { currentTab = VelaTab.AUTOPILOT },
                                onSwitchToWarpRescue = onSwitchToWarpRescue,
                                onDismissWarpRescue = onDismissWarpRescue,
                                onToggleTg = onToggleTg,
                                onConnectTgDirect = onConnectTgDirect,
                                onToggleSocks5 = onToggleSocks5,
                                onOpenDiagnostics = { showDiagnosticsSheet = true },
                                onOpenNetworkTest = { showNetworkTestSheet = true },
                            )
                            VelaTab.AUTOPILOT -> AutopilotScreen(
                                autopilotState = autopilotState,
                                currentMode = warpState.mode,
                                currentManualPreset = dpiState.preset,
                                engineActive = vpnActive || dpiState.running,
                                vpnActive = vpnActive,
                                autopilotWarpFallback = tuning.autopilotWarpFallback,
                                manualStrategyActive = VelaDpiProxyController.isManualCustomStrategyActive(tuning, activeIsMobile),
                                manualStrategyName = VelaDpiProxyController.effectiveStrategyName(tuning, activeIsMobile),
                                onOpenStrategyStudio = {
                                    studioPreloadName = null
                                    studioPreloadArgs = null
                                    showStrategyStudioSheet = true
                                },
                                onOpenSynthesizedInStudio = { name, args ->
                                    studioPreloadName = name
                                    studioPreloadArgs = args
                                    showStrategyStudioSheet = true
                                },
                                onCopyText = onCopyText,
                                onSetEnabled = onSetAutopilotEnabled,
                                onRescanNow = onRescanAutopilot,
                                onClearCache = onClearAutopilotCache,
                                onSelectManualPreset = onSelectManualPreset,
                                onSwitchToWarp = onSwitchToWarpRescue,
                                onOpenNetworkTest = { showNetworkTestSheet = true },
                            )
                            VelaTab.SETTINGS -> SettingsScreen(
                                tuning = tuning,
                                warpState = warpState,
                                backupNotice = backupNotice,
                                batteryUnrestricted = batteryUnrestricted,
                                batteryBannerDismissed = batteryBannerDismissed,
                                notificationsGranted = notificationsGranted,
                                autostartConfirmed = autostartConfirmed,
                                onSaveTuning = onSaveTuning,
                                onSelectTheme = onSelectTheme,
                                onSelectAccent = onSelectAccent,
                                onToggleAnimations = onToggleAnimations,
                                onRefreshWarpKey = onRefreshWarpKey,
                                onBindWarpLicense = onBindWarpLicense,
                                onUnbindWarpLicense = onUnbindWarpLicense,
                                onRotateTgSecret = onRotateTgSecret,
                                onCopyTgLink = onCopyTgLink,
                                onResetWarpOverrides = onResetWarpOverrides,
                                onOpenBatterySettings = onOpenBatterySettings,
                                onOpenOemBackgroundSettings = onOpenOemBackgroundSettings,
                                onOpenPermissionsWizard = onOpenPermissionsWizard,
                                onAddQuickTile = onAddQuickTile,
                                onOpenAutopilot = { currentTab = VelaTab.AUTOPILOT },
                                onOpenStrategyStudio = {
                                    studioPreloadName = null
                                    studioPreloadArgs = null
                                    showStrategyStudioSheet = true
                                },
                                onOpenExcludedAppsPicker = { showExcludedAppsSheet = true },
                                onOpenSiteFilter = { showSiteFilterSheet = true },
                                onOpenCustomAwgConfig = {
                                    onClearCustomAwgNotice()
                                    showCustomAwgSheet = true
                                },
                                onClearVelaCaches = onClearVelaCaches,
                                onOpenAppInfo = onOpenAppInfo,
                                onImportBackup = onImportBackup,
                                onExportBackup = onExportBackup,
                                onOpenDiagnostics = { showDiagnosticsSheet = true },
                                onSaveLogFile = {
                                    scope.launch {
                                        val report = withContext(Dispatchers.IO) {
                                            buildDiagnosticsReport(
                                                vpnActive = vpnActive,
                                                tuning = tuning,
                                                tunSnap = tunSnap,
                                                warpState = warpState,
                                                autopilotState = autopilotState,
                                                dpiState = dpiState,
                                                tgState = tgState,
                                                fullLogHistory = true,
                                            )
                                        }
                                        onSaveLogFile(report)
                                    }
                                },
                                onOpenExternalUrl = onOpenExternalUrl,
                            )
                        }
                    }
                }

                // Floating Outline-Only Bottom Navigation Dock (`mirrly-ui`)
                FloatingOutlineNavDock(
                    currentTab = currentTab,
                    onSelectTab = { currentTab = it },
                )
            }

            // Zero-Popup Diagnostics & Log Sheet
            MirrlyBottomSheet(
                visible = showDiagnosticsSheet,
                onDismiss = { showDiagnosticsSheet = false },
                title = stringResource(R.string.diagnostics_title),
            ) {
                var logResetNonce by remember { mutableStateOf(0) }
                var reportPreview by remember { mutableStateOf("") }
                LaunchedEffect(
                    showDiagnosticsSheet,
                    logResetNonce,
                    vpnActive,
                    tuning,
                    tunSnap,
                    warpState,
                    autopilotState,
                    dpiState,
                    tgState,
                ) {
                    if (!showDiagnosticsSheet) return@LaunchedEffect
                    reportPreview = withContext(Dispatchers.IO) {
                        buildDiagnosticsReport(
                            vpnActive = vpnActive,
                            tuning = tuning,
                            tunSnap = tunSnap,
                            warpState = warpState,
                            autopilotState = autopilotState,
                            dpiState = dpiState,
                            tgState = tgState,
                            fullLogHistory = false,
                        )
                    }
                }
                MirrlyGroupCard {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(260.dp)
                            .verticalScroll(rememberScrollState())
                            .padding(14.dp),
                    ) {
                        Text(
                            text = reportPreview,
                            color = palette.textMuted,
                            fontSize = 11.5.sp,
                            fontFamily = FontFamily.Monospace,
                            lineHeight = 16.sp,
                        )
                    }
                }
                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                ) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_clear_logs),
                        active = false,
                        onClick = {
                            onClearLogs()
                            logResetNonce++
                        },
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_copy_diagnostics),
                        active = false,
                        enabled = reportPreview.isNotBlank(),
                        onClick = {
                            onCopyText("VelaMirel Diagnostics", reportPreview)
                            showDiagnosticsSheet = false
                        },
                    )
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_save_log_file),
                        active = true,
                        onClick = {
                            scope.launch {
                                val fullReport = withContext(Dispatchers.IO) {
                                    buildDiagnosticsReport(
                                        vpnActive = vpnActive,
                                        tuning = tuning,
                                        tunSnap = tunSnap,
                                        warpState = warpState,
                                        autopilotState = autopilotState,
                                        dpiState = dpiState,
                                        tgState = tgState,
                                        fullLogHistory = true,
                                    )
                                }
                                onSaveLogFile(fullReport)
                                showDiagnosticsSheet = false
                            }
                        },
                    )
                }
            }

            // Unified App Filter, RU Auto-Bypass & Installed Apps Sheet (with app icons)
            AppFilterSheet(
                visible = showExcludedAppsSheet,
                initialMode = tuning.appListType,
                initialBypassRu = tuning.bypassRuApps,
                initialSelected = tuning.excludedPackages,
                onDismiss = { showExcludedAppsSheet = false },
                onApply = { nextMode, nextBypassRu, chosen ->
                    onSaveTuning(
                        tuning.copy(
                            appListType = nextMode,
                            bypassRuApps = nextBypassRu,
                            excludedPackages = chosen,
                        )
                    )
                    showExcludedAppsSheet = false
                },
            )

            // ByeDPI / ByeByeDPI Clean-Room Manual Strategy Studio Sheet
            DpiStrategyStudioSheet(
                visible = showStrategyStudioSheet,
                tuning = tuning,
                initialDraftName = studioPreloadName,
                initialDraftArgs = studioPreloadArgs,
                initialIsMobile = activeIsMobile,
                onTestStrategy = onTestCustomStrategy,
                onDismiss = {
                    showStrategyStudioSheet = false
                    studioPreloadName = null
                    studioPreloadArgs = null
                },
                onCopyText = onCopyText,
                onSaveTuning = onSaveTuning,
            )

            // First-run background, autostart & notifications permissions wizard
            PermissionsOnboardingSheet(
                visible = showPermissionsOnboarding,
                notificationsGranted = notificationsGranted,
                batteryUnrestricted = batteryUnrestricted,
                batteryBannerDismissed = batteryBannerDismissed,
                autostartConfirmed = autostartConfirmed,
                onRequestNotifications = onRequestNotifications,
                onOpenBatterySettings = onOpenBatterySettings,
                onOpenAutostartSettings = onOpenAutostartSettings,
                onDismiss = onDismissPermissionsOnboarding,
            )

            // 2-way per-domain Site Filter (via WARP / direct bypass)
            SiteFilterSheet(
                visible = showSiteFilterSheet,
                initialWarpDomainsCsv = tuning.customSplitDomains,
                initialBypassDomainsCsv = tuning.customBypassDomains,
                onDismiss = { showSiteFilterSheet = false },
                onApply = { warpCsv, bypassCsv ->
                    onSaveTuning(
                        tuning.copy(
                            customSplitDomains = warpCsv,
                            customBypassDomains = bypassCsv,
                        )
                    )
                    showSiteFilterSheet = false
                },
            )

            // Custom WARP / AmneziaWG (.conf) import sheet
            CustomAwgConfigSheet(
                visible = showCustomAwgSheet,
                tuning = tuning,
                summary = warpState.customAwgSummary,
                noticeText = customAwgNotice,
                noticeIsError = customAwgNoticeIsError,
                onDismiss = { showCustomAwgSheet = false },
                onPickConfFile = onPickCustomAwgFile,
                onImportConfText = onImportCustomAwgText,
                onToggleEnabled = { enabled ->
                    onSaveTuning(tuning.copy(customAwgConfigEnabled = enabled))
                },
                onToggleFallbackCf = { enabled ->
                    onSaveTuning(tuning.copy(customAwgFallbackCfEndpoints = enabled))
                },
                onDeleteConfig = onDeleteCustomAwgConfig,
            )

            // 1-tap parallel network probe (DPI / AWG UDP / MASQUE TLS)
            if (onRunNetworkTest != null) {
                NetworkTestSheet(
                    visible = showNetworkTestSheet,
                    onRunTest = onRunNetworkTest,
                    onDismiss = { showNetworkTestSheet = false },
                )
            }
        }
    }
    }
}

@Composable
private fun FloatingOutlineNavDock(
    currentTab: VelaTab,
    onSelectTab: (VelaTab) -> Unit,
) {
    val palette = LocalVelaPalette.current
    val dockShape = RoundedCornerShape(20.dp)

    Surface(
        shape = dockShape,
        color = palette.bg.copy(alpha = if (palette.isLight) 0.90f else 0.72f),
        border = BorderStroke(1.dp, palette.border),
        modifier = Modifier
            .adaptiveMaxWidth()
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 10.dp),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            for (tab in VelaTab.entries) {
                val selected = tab == currentTab
                val pillShape = RoundedCornerShape(14.dp)
                Surface(
                    shape = pillShape,
                    color = if (selected) palette.primary.copy(alpha = 0.12f) else Color.Transparent,
                    modifier = Modifier
                        .weight(1f)
                        .velaFocusBorder(
                            shape = pillShape,
                            idleBorderColor = if (selected) palette.primary.copy(alpha = 0.45f) else Color.Transparent,
                            idleWidth = 1.dp,
                        )
                        .springPress { onSelectTab(tab) },
                ) {
                    Row(
                        modifier = Modifier.padding(vertical = 10.dp, horizontal = 6.dp),
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            painter = painterResource(tab.iconRes),
                            contentDescription = null,
                            tint = if (selected) palette.primary else palette.textMuted,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = stringResource(tab.labelRes),
                            color = if (selected) palette.primary else palette.textMuted,
                            fontSize = 12.5.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }
}

private data class InstalledAppEntry(
    val packageName: String,
    val label: String,
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AppFilterSheet(
    visible: Boolean,
    initialMode: String,
    initialBypassRu: Boolean,
    initialSelected: Set<String>,
    onDismiss: () -> Unit,
    onApply: (mode: String, bypassRu: Boolean, selected: Set<String>) -> Unit,
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    var apps by remember { mutableStateOf<List<InstalledAppEntry>>(emptyList()) }
    var loading by remember { mutableStateOf(false) }
    var query by remember(visible) { mutableStateOf("") }
    var draftMode by remember(visible) { mutableStateOf(initialMode) }
    var draftBypassRu by remember(visible) { mutableStateOf(initialBypassRu) }
    var draftSelection by remember(visible) { mutableStateOf(initialSelected) }
    var showSystemApps by remember(visible) { mutableStateOf(false) }

    LaunchedEffect(visible, showSystemApps) {
        if (!visible) return@LaunchedEffect
        loading = true
        val initialSelectedSnapshot = initialSelected
        val loaded = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val resolved = runCatching { pm.queryIntentActivities(intent, 0) }.getOrDefault(emptyList())
            val seen = HashSet<String>()
            val out = ArrayList<InstalledAppEntry>(resolved.size + 4)
            fun addEntry(pkg: String, label: String) {
                if (pkg == context.packageName || !seen.add(pkg)) return
                out.add(InstalledAppEntry(packageName = pkg, label = label.ifBlank { pkg }))
            }
            for (ri in resolved) {
                val pkg = ri.activityInfo?.packageName ?: continue
                val appLabel = runCatching { ri.loadLabel(pm).toString().trim() }.getOrDefault("")
                addEntry(pkg, appLabel)
            }
            // Android Auto (Gearhead) has no LAUNCHER activity on Android 10-15 but often needs VPN exclusion.
            val alwaysProbePkgs = if (showSystemApps) {
                listOf("com.google.android.projection.gearhead", "com.google.android.gms")
            } else {
                listOf("com.google.android.projection.gearhead")
            }
            for (extraPkg in alwaysProbePkgs) {
                if (seen.contains(extraPkg)) continue
                runCatching { pm.getApplicationInfo(extraPkg, 0) }.getOrNull()?.let { ai ->
                    val label = runCatching { pm.getApplicationLabel(ai).toString().trim() }.getOrDefault("")
                    addEntry(extraPkg, label)
                }
            }
            if (showSystemApps) {
                val installed = runCatching { pm.getInstalledApplications(0) }.getOrDefault(emptyList())
                for (ai in installed) {
                    val pkg = ai.packageName.orEmpty()
                    if (pkg.isEmpty() || seen.contains(pkg)) continue
                    val label = runCatching { pm.getApplicationLabel(ai).toString().trim() }.getOrDefault("")
                    addEntry(pkg, label)
                }
            }
            out.sortWith(
                compareByDescending<InstalledAppEntry> { it.packageName in initialSelectedSnapshot }
                    .thenBy { it.label.lowercase(Locale.US) }
            )
            out
        }
        apps = loaded
        loading = false
    }

    MirrlyBottomSheet(
        visible = visible,
        onDismiss = onDismiss,
        title = stringResource(R.string.title_app_filter),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false),
        ) {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val modeOptions = listOf(
                    "disable" to R.string.app_filter_mode_all,
                    "blacklist" to R.string.app_filter_mode_except,
                    "whitelist" to R.string.app_filter_mode_only,
                )
                for ((key, resId) in modeOptions) {
                    MirrlyOutlinePill(
                        label = stringResource(resId),
                        active = draftMode == key,
                        onClick = { draftMode = key },
                    )
                }
            }

            Spacer(Modifier.height(8.dp))
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = Color(palette.surfaceTheme.elevatedArgb).copy(alpha = 0.65f),
                border = BorderStroke(1.dp, palette.border.copy(alpha = 0.5f)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                val modeDescRes = when (draftMode) {
                    "blacklist" -> R.string.app_filter_desc_except
                    "whitelist" -> R.string.app_filter_desc_only
                    else -> R.string.app_filter_desc_all
                }
                Text(
                    text = stringResource(modeDescRes),
                    color = palette.textMuted,
                    fontSize = 12.5.sp,
                    lineHeight = 17.sp,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                )
            }

            AnimatedVisibility(
                visible = draftMode != "whitelist",
                enter = expandVertically() + fadeIn(),
                exit = shrinkVertically() + fadeOut(),
            ) {
                Column {
                    Spacer(Modifier.height(10.dp))
                    MirrlyGroupCard {
                        MirrlySwitchRow(
                            iconRes = R.drawable.ic_vela_settings,
                            title = stringResource(R.string.tuning_bypass_ru_apps),
                            subtitle = stringResource(
                                R.string.help_bypass_ru_apps_count,
                                VelaSettingsStore.DEFAULT_RU_EXCLUDED_PACKAGES.size,
                            ),
                            checked = draftBypassRu,
                            onCheckedChange = { draftBypassRu = it },
                        )
                    }
                }
            }

            AnimatedVisibility(
                visible = draftMode != "disable",
                enter = expandVertically() + fadeIn(),
                exit = shrinkVertically() + fadeOut(),
                modifier = Modifier.weight(1f, fill = false),
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        placeholder = {
                            Text(stringResource(R.string.hint_search_apps), fontSize = 13.sp, color = palette.textMuted)
                        },
                        singleLine = true,
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedTextColor = palette.textPrimary,
                            unfocusedTextColor = palette.textPrimary,
                            focusedBorderColor = palette.primary,
                            unfocusedBorderColor = palette.border,
                            cursorColor = palette.primary,
                            focusedContainerColor = Color.Transparent,
                            unfocusedContainerColor = Color.Transparent,
                        ),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(10.dp))
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (draftMode == "blacklist") {
                            MirrlyOutlinePill(
                                label = stringResource(R.string.action_preset_ru_banks),
                                active = false,
                                onClick = {
                                    val installedSet = apps.map { it.packageName }.toSet()
                                    val matched = VelaSettingsStore.DEFAULT_RU_EXCLUDED_PACKAGES.intersect(installedSet)
                                    val toMerge = matched.ifEmpty { VelaSettingsStore.DEFAULT_RU_EXCLUDED_PACKAGES }
                                    draftSelection = draftSelection + toMerge
                                },
                            )
                        }
                        MirrlyOutlinePill(
                            label = stringResource(R.string.action_show_system_apps),
                            active = showSystemApps,
                            onClick = { showSystemApps = !showSystemApps },
                        )
                        MirrlyOutlinePill(
                            label = stringResource(R.string.action_clear_selection),
                            active = false,
                            onClick = { draftSelection = emptySet() },
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.End,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(R.string.summary_apps_count, draftSelection.size),
                            color = palette.textMuted,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    MirrlyGroupCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f, fill = false),
                    ) {
                        if (loading) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 120.dp, max = 200.dp)
                                    .padding(16.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    text = stringResource(R.string.loading_apps_list),
                                    color = palette.textMuted,
                                    fontSize = 13.sp,
                                )
                            }
                        } else {
                            val needle = query.trim().lowercase(Locale.US)
                            val filtered = remember(apps, needle) {
                                if (needle.isEmpty()) {
                                    apps
                                } else {
                                    apps.filter {
                                        it.label.lowercase(Locale.US).contains(needle) ||
                                            it.packageName.lowercase(Locale.US).contains(needle)
                                    }
                                }
                            }
                            LazyColumn(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 120.dp, max = 240.dp),
                            ) {
                                items(filtered, key = { it.packageName }) { item ->
                                    val isSelected = item.packageName in draftSelection
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .velaFocusBorder(RoundedCornerShape(8.dp), Color.Transparent, 0.dp)
                                            .clip(RoundedCornerShape(8.dp))
                                            .clickable {
                                                draftSelection = if (isSelected) {
                                                    draftSelection - item.packageName
                                                } else {
                                                    draftSelection + item.packageName
                                                }
                                            }
                                            .padding(horizontal = 12.dp, vertical = 9.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        val appIcon by produceState<ImageBitmap?>(initialValue = null, key1 = item.packageName) {
                                            value = withContext(Dispatchers.IO) {
                                                runCatching {
                                                    context.packageManager
                                                        .getApplicationIcon(item.packageName)
                                                        .toBitmap(width = 72, height = 72)
                                                        .asImageBitmap()
                                                }.getOrNull()
                                            }
                                        }
                                        if (appIcon != null) {
                                            Image(
                                                bitmap = appIcon!!,
                                                contentDescription = null,
                                                modifier = Modifier
                                                    .size(34.dp)
                                                    .clip(RoundedCornerShape(8.dp)),
                                            )
                                        } else {
                                            Icon(
                                                painter = painterResource(R.drawable.ic_vela_settings),
                                                contentDescription = null,
                                                tint = palette.textMuted,
                                                modifier = Modifier.size(28.dp),
                                            )
                                        }
                                        Spacer(Modifier.width(10.dp))
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = item.label,
                                                color = palette.textPrimary,
                                                fontSize = 13.5.sp,
                                                fontWeight = FontWeight.Medium,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            Text(
                                                text = item.packageName,
                                                color = palette.textMuted,
                                                fontSize = 11.sp,
                                                fontFamily = FontFamily.Monospace,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                        }
                                        Spacer(Modifier.width(8.dp))
                                        Checkbox(
                                            checked = isSelected,
                                            onCheckedChange = null,
                                            colors = CheckboxDefaults.colors(
                                                checkedColor = palette.primary,
                                                checkmarkColor = palette.onPrimary,
                                                uncheckedColor = palette.border,
                                            ),
                                        )
                                    }
                                    MirrlyHairlineDivider()
                                }
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
        ) {
            MirrlyOutlinePill(
                label = stringResource(R.string.action_apply_selection),
                active = true,
                onClick = { onApply(draftMode, draftBypassRu, draftSelection) },
            )
        }
    }
}

private fun buildDiagnosticsReport(
    vpnActive: Boolean,
    tuning: VelaTuningSettings,
    tunSnap: TunTelemetrySnapshot?,
    warpState: WarpUiState,
    autopilotState: AutopilotUiState,
    dpiState: DpiProxyUiState,
    tgState: TelegramProxyState,
    fullLogHistory: Boolean = false,
): String {
    val info = VelaNative.getCoreInfo()
    val masqueReady = MasqueNativeEngine.ensureLoaded()
    val logs = if (fullLogHistory) VelaNative.readPersistedLogs(2000) else VelaNative.snapshotLogs().takeLast(120)
    val (isMobile, netKey) = VelaVpnService.currentNetworkContext()
    val device = VelaDiagnosticsFormatter.collectDeviceInfo(
        appId = BuildConfig.APPLICATION_ID,
        appVersion = BuildConfig.VERSION_NAME,
    )
    return VelaDiagnosticsFormatter.buildReport(
        device = device,
        coreInfo = info,
        masqueReady = masqueReady,
        vpnActive = vpnActive,
        isMobileNetwork = isMobile,
        networkKey = netKey,
        tuning = tuning,
        tunSnap = tunSnap,
        warpState = warpState,
        autopilotState = autopilotState,
        dpiState = dpiState,
        tgState = tgState,
        logs = logs,
        strictPrivateDnsHost = VelaVpnService.strictPrivateDnsHost.value,
    )
}
