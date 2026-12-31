package app.velamirel.client.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.role
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.TunTelemetrySnapshot
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaDiagnosticsFormatter
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.tg.VelaTelegramProxyController
import app.velamirel.client.ui.XrayStatus
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyActionRow
import app.velamirel.client.ui.mirrly.MirrlyGroupCard
import app.velamirel.client.ui.mirrly.MirrlyGroupHeader
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.MirrlySwitchRow
import app.velamirel.client.ui.mirrly.OrbVisualState
import app.velamirel.client.ui.mirrly.VelaHaptics
import app.velamirel.client.ui.mirrly.VelaPrismOrbButton
import app.velamirel.client.ui.mirrly.springPress
import app.velamirel.client.ui.mirrly.velaFocusBorder
import app.velamirel.client.update.AppUpdateState
import app.velamirel.client.vpn.OemBackgroundHelper
import app.velamirel.client.warp.WarpUiState

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun HomeScreen(
    vpnActive: Boolean,
    tunSnap: TunTelemetrySnapshot?,
    warpState: WarpUiState,
    autopilotState: AutopilotUiState,
    dpiState: DpiProxyUiState,
    tgState: TelegramProxyState,
    animationsEnabled: Boolean,
    showSocks5OnHome: Boolean = false,
    tiltRollDeg: Float = 0f,
    primaryControl: PrimaryControl,
    xrayStatus: XrayStatus?,
    hybridActive: Boolean,
    target: HybridTarget,
    chooseHybrid: (HybridTarget) -> Unit,
    xrayPanel: (@Composable () -> Unit)?,
    xrayAction: String?,
    waiting: Boolean,
    autopilotWarpFallback: Boolean = true,
    tgSyncWithVpn: Boolean = false,
    strictPrivateDnsHost: String? = null,
    batteryUnrestricted: Boolean = true,
    batteryBannerDismissed: Boolean = false,
    batteryUnavailable: Boolean = false,
    onToggleVpn: () -> Unit,
    onSelectMode: (TunnelRoutingMode) -> Unit,
    onOpenPrivateDnsSettings: () -> Unit = {},
    onOpenPermissionsWizard: () -> Unit = {},
    onDismissBatteryBanner: () -> Unit = {},
    onOpenAutopilotTab: () -> Unit,
    onSwitchToWarpRescue: () -> Unit,
    onDismissWarpRescue: () -> Unit,
    onToggleTg: () -> Unit,
    onConnectTgDirect: () -> Unit,
    onOpenTgBackupPorts: () -> Unit,
    onToggleSocks5: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onOpenNetworkTest: () -> Unit = {},
    onOpenAutoSetup: () -> Unit = {},
    updateState: AppUpdateState = AppUpdateState.Idle,
    onOpenUpdateSheet: () -> Unit = {},
    onDismissUpdateBanner: () -> Unit = {},
    physicalAvailable: Boolean? = null,
    healthReport: app.velamirel.client.core.HealthReport? = null,
    statusHints: (@Composable () -> Unit)? = null,
    focusTelegram: Boolean = false,
    onTelegramFocused: () -> Unit = {},
    onToggleTheme: (() -> Unit)? = null,
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    // TV focus goes from power to the network test and then to the selected mode.
    val testFocus = remember { FocusRequester() }
    val powerFocus = remember { FocusRequester() }
    val selectedModeFocus = remember { FocusRequester() }
    val variantFocus = remember { FocusRequester() }
    val telegramFocus = remember { FocusRequester() }
    val telegramLocation = remember { BringIntoViewRequester() }
    var hintsVisible by remember { mutableStateOf(false) }
    LaunchedEffect(focusTelegram) {
        if (focusTelegram) {
            // First reveal the row, then request focus after the dialog window has closed.
            telegramLocation.bringIntoView()
            withFrameNanos { }
            telegramFocus.requestFocus()
            onTelegramFocused()
        }
    }
    val displayedMode = if (xrayPanel != null) TunnelRoutingMode.HYBRID_WARP_SPLIT else warpState.mode
    val hasVariants = displayedMode == TunnelRoutingMode.HYBRID_WARP_SPLIT && !primaryControl.socks

    val xrayActive = primaryControl.xray
    val isProxyMode = primaryControl.socks
    val primaryActive = primaryControl.active
    val vpnStatus = if (primaryControl == PrimaryControl.VPN_ON) {
        resolveHomeVpnStatus(warpState, physicalAvailable, autopilotState)
    } else null
    val offline = vpnStatus == HomeVpnStatus.NO_NETWORK || vpnStatus == HomeVpnStatus.NO_INTERNET
    var networkInterrupted by remember(primaryControl) { mutableStateOf(false) }
    LaunchedEffect(offline, primaryControl) {
        if (offline) networkInterrupted = true
    }
    val isProbing = !offline && !xrayActive && primaryActive && autopilotState.enabled &&
        autopilotState.snapshot.state == "probing"
    val connectionPending = xrayStatus?.orb == OrbVisualState.PROBING || vpnStatus?.pending == true
    val connectionWarning = xrayStatus?.orb == OrbVisualState.WARNING || vpnStatus?.warning == true
    var dismissedPrivateDnsHost by rememberSaveable { mutableStateOf<String?>(null) }
    val showPrivateDnsBanner = !isProxyMode && !xrayActive &&
        !strictPrivateDnsHost.isNullOrBlank() &&
        dismissedPrivateDnsHost != strictPrivateDnsHost &&
        (warpState.mode == TunnelRoutingMode.DPI_ONLY || warpState.mode == TunnelRoutingMode.HYBRID_WARP_SPLIT)
    val showBatteryBanner = !batteryUnavailable && OemBackgroundHelper.shouldShowBatteryBanner(
        ignoringBatteryOptimizations = batteryUnrestricted,
        bannerAcknowledged = batteryBannerDismissed,
        anyEngineRunning = tgState.running || vpnActive || dpiState.running || xrayActive,
    )
    val isRegionalWhitelist = !offline && primaryControl == PrimaryControl.VPN_ON &&
        autopilotState.enabled &&
        autopilotState.snapshot.diagnosis == "regional_whitelist" &&
        warpState.mode != TunnelRoutingMode.FULL_WARP_MASQUE &&
        warpState.mode != TunnelRoutingMode.FULL_WARP_AWG
    val showRescueBanner = !offline && primaryControl == PrimaryControl.VPN_ON &&
        autopilotState.enabled &&
        !autopilotState.bannerDismissed &&
        warpState.mode != TunnelRoutingMode.FULL_WARP_MASQUE &&
        warpState.mode != TunnelRoutingMode.FULL_WARP_AWG &&
        (isRegionalWhitelist || (autopilotWarpFallback && autopilotState.snapshot.recommendWarp))

    val orbState = when {
        xrayStatus != null -> xrayStatus.orb
        !primaryActive -> OrbVisualState.IDLE
        showRescueBanner || connectionWarning -> OrbVisualState.WARNING
        isProbing || connectionPending -> OrbVisualState.PROBING
        else -> OrbVisualState.CONNECTED
    }

    val statusSummary = when {
        xrayStatus != null -> stringResource(xrayStatus.label)
        xrayPanel != null -> stringResource(R.string.home_selected_mode, stringResource(target.title))
        isProxyMode && !dpiState.running -> dpiState.lastError?.let { resolveFriendlyError(it) }.orEmpty()
        isProxyMode -> stringResource(R.string.home_socks_scope, dpiState.listenPort)
        vpnStatus == null -> stringResource(R.string.home_selected_mode, localizedRoutingModeTitle(warpState.mode))
        else -> {
            val running = warpState.runtimeMode
            val mode = when {
                running == null -> stringResource(R.string.home_selected_mode, localizedRoutingModeTitle(warpState.mode))
                running != warpState.mode -> stringResource(
                    R.string.home_switching_mode, localizedRoutingModeTitle(running), localizedRoutingModeTitle(warpState.mode),
                )
                else -> stringResource(R.string.home_active_mode, localizedRoutingModeTitle(running))
            }
            val networkMessage = vpnStatus.connectionDetail(warpState, networkInterrupted && physicalAvailable == true)
            val detail = when {
                offline || vpnStatus.warning && networkMessage != null -> networkMessage?.let { stringResource(it) }
                warpState.enrolling -> stringResource(R.string.warp_enrolling_short)
                !warpState.lastError.isNullOrBlank() &&
                    vpnStatus.pending && warpState.mode != TunnelRoutingMode.DPI_ONLY ->
                    stringResource(app.velamirel.client.core.warpFailureLabel(warpState.lastError))
                isProbing -> stringResource(R.string.autopilot_status_probing, autopilotState.snapshot.networkKey)
                running == TunnelRoutingMode.DPI_ONLY && healthReport != null && physicalAvailable == true ->
                    healthSummary(healthReport)
                else -> networkMessage?.let { stringResource(it) }
            }
            listOfNotNull(mode, detail).joinToString("\n")
        }
    }

    val tide = !isProxyMode && tideEnabled()
    val pillLabel = stringResource(homeControlTitle(primaryControl, vpnStatus, hybridActive))
    val stopping = primaryControl == PrimaryControl.XRAY_STOPPING
    val modePicker: @Composable (Boolean) -> Unit = { split ->
        TideModePicker(
            selected = ModeChoice.from(displayedMode, target),
            onSelect = { choice ->
                if (choice.mode == TunnelRoutingMode.HYBRID_WARP_SPLIT) chooseHybrid(choice.variant)
                else onSelectMode(choice.mode)
            },
            modifier = Modifier.focusRequester(selectedModeFocus).focusProperties {
                up = powerFocus
                if (split) left = powerFocus
                down = if (hintsVisible) FocusRequester.Default else testFocus
            },
        )
    }
    HomeScroll(tide, modePicker = modePicker, hero = { viewport, split ->
        val detail = when {
            stopping || !primaryActive -> ""
            xrayStatus != null || warpState.runtimeMode != warpState.mode -> statusSummary
            else -> statusSummary.substringAfter('\n', "")
        }
        TideHome(
            sharedScenery = split,
            viewport = viewport, title = pillLabel, detail = detail, state = orbState,
            action = xrayAction ?: stringResource(when {
                stopping -> R.string.home_xray_stopping
                primaryActive -> R.string.action_disconnect
                else -> R.string.action_connect
            }),
            enabled = !stopping && !waiting,
            animationsEnabled = animationsEnabled,
            compact = !split && (hintsVisible || xrayPanel != null || dpiState.running),
            onPower = onToggleVpn,
            powerModifier = Modifier.focusRequester(powerFocus).focusProperties {
                down = selectedModeFocus
                if (split) right = selectedModeFocus
            },
            onDiagnostics = onOpenDiagnostics,
            onTheme = onToggleTheme,
        ) { modePicker(false) }
    }, header = { shortViewport ->
        if (!tide) Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(painterResource(R.drawable.ic_vela_sail), null, Modifier.size(26.dp), tint = palette.primary)
            Text(
                stringResource(R.string.app_name),
                modifier = Modifier.weight(1f).padding(horizontal = 10.dp),
                color = palette.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold,
                letterSpacing = (-.5).sp,
            )
            Box(
                Modifier.size(48.dp).velaFocusBorder(CircleShape, Color.Transparent, 0.dp)
                    .springPress(onClick = onOpenDiagnostics),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    painterResource(R.drawable.ic_vela_diagnostics),
                    stringResource(R.string.diagnostics_title),
                    modifier = Modifier.size(24.dp), tint = palette.primary,
                )
            }
        }

        HomeUpdateBanner(updateState, onOpenUpdateSheet, onDismissUpdateBanner)

        if (!tide) VelaPrismOrbButton(
            sceneHeight = shortViewport?.let { (it * .32f).coerceIn(80.dp, 134.dp) } ?: 174.dp,
            orbState = orbState,
            title = pillLabel,
            detail = statusSummary.takeUnless { it == pillLabel || primaryControl == PrimaryControl.XRAY_STOPPING }.orEmpty(),
            stopping = primaryControl == PrimaryControl.XRAY_STOPPING,
            isProxyMode = isProxyMode,
            actionLabel = xrayAction,
            waiting = waiting,
            animationsEnabled = animationsEnabled,
            tiltRollDeg = tiltRollDeg,
            onClick = onToggleVpn,
            modifier = Modifier.focusRequester(powerFocus).focusProperties {
                down = if (hintsVisible) FocusRequester.Default else testFocus
            },
        )
    }) {
        Column(Modifier.fillMaxWidth().onSizeChanged { hintsVisible = it.height > 0 }) {
            statusHints?.invoke()
        }
        if (!isProxyMode && dpiState.running) {
            Text(
                stringResource(R.string.home_socks_separate, dpiState.listenPort),
                color = palette.textPrimary, fontSize = 13.sp, textAlign = TextAlign.Center,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
        if (vpnStatus?.showTraffic == true && tunSnap?.running == true) {
            val down = VelaDiagnosticsFormatter.formatBytes(tunSnap.rxBytes + tunSnap.awgRxBytes)
            val up = VelaDiagnosticsFormatter.formatBytes(tunSnap.txBytes + tunSnap.awgTxBytes)
            val traffic = stringResource(R.string.home_traffic, down, up)
            Text(
                text = if (tunSnap.dnsRttMs > 0) stringResource(R.string.home_traffic_dns, traffic, tunSnap.dnsRttMs)
                    else traffic,
                color = palette.textMuted, fontSize = 12.sp, lineHeight = 16.sp,
                textAlign = TextAlign.Center, modifier = Modifier.padding(top = 8.dp),
            )
        }

        Spacer(Modifier.height(12.dp))

        // Routing Mode Strip
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                if (isProxyMode) MirrlyGroupHeader(
                    title = stringResource(R.string.vpn_mode_proxy),
                    modifier = Modifier.weight(1f, fill = false),
                )
                Text(
                    text = "${stringResource(R.string.action_network_test)} ›",
                    color = palette.primary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .focusRequester(testFocus)
                        .focusProperties {
                            up = when {
                                hintsVisible -> FocusRequester.Default
                                tide -> selectedModeFocus
                                else -> powerFocus
                            }
                            down = when {
                                isProxyMode || tide -> FocusRequester.Default
                                else -> selectedModeFocus
                            }
                        }
                        .velaFocusBorder(RoundedCornerShape(8.dp), Color.Transparent, 0.dp)
                        .springPress {
                            if (!offline) networkInterrupted = false
                            onOpenNetworkTest()
                        }
                        .heightIn(min = 48.dp).wrapContentHeight()
                        .padding(horizontal = 6.dp, vertical = 4.dp),
                )
            }
            if (!tide && !isProxyMode) {
                BoxWithConstraints(Modifier.fillMaxWidth()) {
                    val modes = listOf(
                        TunnelRoutingMode.DPI_ONLY to R.string.mode_short_dpi,
                        TunnelRoutingMode.HYBRID_WARP_SPLIT to R.string.mode_short_hybrid,
                        TunnelRoutingMode.FULL_WARP_AWG to R.string.mode_short_awg,
                        TunnelRoutingMode.FULL_WARP_MASQUE to R.string.mode_short_masque,
                    )
                    val rows = modes.chunked(if (maxWidth < 320.dp * LocalDensity.current.fontScale) 2 else 4)
                    Surface(shape = RoundedCornerShape(14.dp), color = palette.sheetSurface) {
                        Column(Modifier.fillMaxWidth().padding(4.dp)) {
                            rows.forEachIndexed { index, entries ->
                                Row(Modifier.fillMaxWidth()) {
                                    for ((mode, labelRes) in entries) {
                                        val chosen = displayedMode == mode
                                        val shape = RoundedCornerShape(10.dp)
                                        Surface(
                                            shape = shape,
                                            color = if (chosen) palette.primary.copy(alpha = .13f) else Color.Transparent,
                                            modifier = Modifier.weight(1f)
                                                .then(if (chosen) Modifier.focusRequester(selectedModeFocus) else Modifier)
                                                .focusProperties {
                                                    if (index == 0) up = testFocus
                                                    if (index == rows.lastIndex && hasVariants) down = variantFocus
                                                }
                                                .velaFocusBorder(shape, Color.Transparent, 0.dp)
                                                .semantics { selected = chosen; role = Role.RadioButton }
                                                .springPress { onSelectMode(mode) },
                                        ) {
                                            Text(
                                                stringResource(labelRes),
                                                color = if (chosen) palette.primary else palette.textMuted,
                                                fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold,
                                                textAlign = TextAlign.Center,
                                                modifier = Modifier.heightIn(min = 48.dp).wrapContentHeight()
                                                    .padding(horizontal = 2.dp, vertical = 6.dp),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (!tide && hasVariants) {
                Spacer(Modifier.height(7.dp))
                Surface(color = palette.sheetSurface, shape = RoundedCornerShape(14.dp)) {
                    Row(Modifier.fillMaxWidth().padding(4.dp)) {
                        for (choice in HybridTarget.entries) {
                            val chosen = target == choice
                            val shape = RoundedCornerShape(10.dp)
                            Surface(
                                shape = shape,
                                color = if (chosen) palette.primary.copy(alpha = .13f) else Color.Transparent,
                                modifier = Modifier.weight(if (choice == HybridTarget.XRAY) .75f else 1.15f)
                                    .then(if (chosen) Modifier.focusRequester(variantFocus) else Modifier)
                                    .focusProperties {
                                        up = selectedModeFocus
                                    }
                                    .velaFocusBorder(shape, Color.Transparent, 0.dp)
                                    .semantics { selected = chosen; role = Role.RadioButton }
                                    .springPress { if (!chosen) chooseHybrid(choice) },
                            ) {
                                Text(stringResource(choice.title), color = if (chosen) palette.primary else palette.textMuted,
                                    fontSize = 12.sp, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center,
                                    lineHeight = 16.sp, modifier = Modifier.heightIn(min = 48.dp)
                                        .wrapContentHeight().padding(horizontal = 3.dp, vertical = 6.dp))
                            }
                        }
                    }
                }
            }
            if (!tide && xrayPanel == null) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = if (isProxyMode) stringResource(R.string.home_socks_help) else localizedRoutingModeDesc(warpState.mode),
                    color = palette.textMuted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                    modifier = Modifier.padding(horizontal = 4.dp),
                )
            }
            if (xrayPanel != null) {
                Spacer(Modifier.height(12.dp))
                xrayPanel()
            }
            AnimatedVisibility(
                visible = showPrivateDnsBanner,
                enter = expandVertically() + fadeIn(),
                exit = shrinkVertically() + fadeOut(),
            ) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = palette.primary.copy(alpha = 0.08f),
                    border = BorderStroke(1.dp, palette.primary.copy(alpha = 0.30f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 10.dp),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = stringResource(
                                R.string.private_dns_banner_title,
                                strictPrivateDnsHost.orEmpty(),
                            ),
                            color = palette.textPrimary,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            lineHeight = 17.sp,
                        )
                        Text(
                            text = stringResource(R.string.private_dns_banner_desc),
                            color = palette.textMuted,
                            fontSize = 12.sp,
                            lineHeight = 16.sp,
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            MirrlyOutlinePill(
                                label = stringResource(R.string.action_open_network_settings),
                                active = true,
                                onClick = onOpenPrivateDnsSettings,
                            )
                            MirrlyOutlinePill(
                                label = stringResource(R.string.action_dismiss),
                                active = false,
                                onClick = { dismissedPrivateDnsHost = strictPrivateDnsHost },
                            )
                        }
                    }
                }
            }
            AnimatedVisibility(
                visible = showBatteryBanner,
                enter = expandVertically() + fadeIn(),
                exit = shrinkVertically() + fadeOut(),
            ) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = palette.warning.copy(alpha = 0.08f),
                    border = BorderStroke(1.dp, palette.warning.copy(alpha = 0.32f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 10.dp),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.battery_banner_title),
                            color = palette.textPrimary,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            lineHeight = 17.sp,
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            MirrlyOutlinePill(
                                label = stringResource(R.string.action_permissions_wizard),
                                active = true,
                                onClick = onOpenPermissionsWizard,
                            )
                            MirrlyOutlinePill(
                                label = stringResource(R.string.battery_banner_hide),
                                active = false,
                                onClick = onDismissBatteryBanner,
                            )
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(14.dp))

        // Modules Group Card
        Column(modifier = Modifier.fillMaxWidth()) {
            MirrlyGroupHeader(title = stringResource(R.string.section_modules))
            MirrlyGroupCard {
                if (!xrayActive) {
                    MirrlyActionRow(
                        iconRes = R.drawable.ic_vela_autopilot,
                        title = stringResource(R.string.auto_setup_row_title),
                        valueText = stringResource(R.string.badge_beta),
                        accentValue = true,
                        trailingChevron = true,
                        onClick = onOpenAutoSetup,
                    )
                    MirrlyHairlineDivider()
                }
                val apValue = when {
                    xrayActive -> null
                    !autopilotState.enabled -> stringResource(R.string.state_off)
                    offline -> stringResource(R.string.home_await_network)
                    isRegionalWhitelist -> stringResource(R.string.state_regional_whitelist)
                    showRescueBanner -> stringResource(R.string.state_need_warp)
                    autopilotState.snapshot.state == "probing" -> stringResource(R.string.state_scanning)
                    autopilotState.snapshot.state == "offline" ->
                        stringResource(if (vpnActive && physicalAvailable == true) R.string.state_ready else R.string.diag_offline_title)
                    autopilotState.snapshot.diagnosis == "dns_failed" -> stringResource(R.string.diag_dns_title)
                    autopilotState.snapshot.state == "inconclusive" -> stringResource(R.string.diag_incomplete_title)
                    autopilotState.snapshot.state == "active" -> stringResource(R.string.state_active_short)
                    else -> stringResource(R.string.state_ready)
                }
                MirrlyActionRow(
                    iconRes = R.drawable.ic_vela_autopilot,
                    title = stringResource(R.string.autopilot_card_title),
                    valueText = apValue,
                    accentValue = !offline && !xrayActive && autopilotState.enabled && !showRescueBanner && !isRegionalWhitelist &&
                        autopilotState.snapshot.state !in setOf("offline", "inconclusive"),
                    trailingChevron = true,
                    onClick = onOpenAutopilotTab,
                )

                // Flat Inline WARP Rescue / Regional Whitelist Warning (Zero popup, Zero card-in-card)
                AnimatedVisibility(
                    visible = showRescueBanner,
                    enter = expandVertically() + fadeIn(),
                    exit = shrinkVertically() + fadeOut(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 14.dp, end = 14.dp, bottom = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = stringResource(
                                if (isRegionalWhitelist) R.string.autopilot_whitelist_message
                                else R.string.autopilot_warp_rescue_message
                            ),
                            color = palette.warning,
                            fontSize = 12.sp,
                            lineHeight = 16.sp,
                        )
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            MirrlyOutlinePill(
                                label = stringResource(
                                    if (isRegionalWhitelist) R.string.action_try_warp
                                    else R.string.action_switch_to_warp
                                ),
                                active = true,
                                accentColor = palette.warning,
                                onClick = onSwitchToWarpRescue,
                            )
                            MirrlyOutlinePill(
                                label = stringResource(
                                    if (isRegionalWhitelist) R.string.action_dismiss
                                    else R.string.action_keep_dpi
                                ),
                                active = false,
                                onClick = onDismissWarpRescue,
                            )
                        }
                    }
                }

                MirrlyHairlineDivider()

                // Telegram Local Proxy Row + Clean Two-Line One-Tap Connect Bar
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .focusRequester(telegramFocus)
                            .focusProperties { canFocus = true }
                            .bringIntoViewRequester(telegramLocation)
                            .velaFocusBorder(RoundedCornerShape(10.dp), Color.Transparent, 0.dp)
                            .toggleable(value = tgState.running, role = Role.Switch) {
                                VelaHaptics.playTick(context)
                                onToggleTg()
                            }
                            .heightIn(min = 56.dp)
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_vela_telegram),
                            contentDescription = null,
                            tint = if (tgState.running) palette.primary else palette.textMuted,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = stringResource(R.string.tg_proxy_card_title),
                                color = palette.textPrimary,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            val tgSubtitle = when {
                                tgState.running && tgState.httpPort80 ->
                                    stringResource(R.string.tg_proxy_card_status_on, tgState.listenPort)
                                tgState.running ->
                                    stringResource(R.string.tg_proxy_card_status_on_tls, tgState.listenPort)
                                tgState.lastError != null -> resolveFriendlyError(tgState.lastError)
                                tgSyncWithVpn ->
                                    stringResource(R.string.tg_sync_idle_hint)
                                else -> stringResource(R.string.tg_proxy_card_status_off)
                            }
                            Text(
                                text = tgSubtitle,
                                color = palette.textMuted,
                                fontSize = 12.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Switch(
                            checked = tgState.running,
                            onCheckedChange = null,
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = palette.onPrimary,
                                checkedTrackColor = palette.primary,
                                uncheckedThumbColor = palette.textMuted,
                                uncheckedTrackColor = Color.Transparent,
                                uncheckedBorderColor = palette.border,
                            ),
                        )
                    }
                    AnimatedVisibility(
                        visible = tgState.running,
                        enter = expandVertically() + fadeIn(),
                        exit = shrinkVertically() + fadeOut(),
                    ) {
                        val showTgBypassWarn = primaryControl == PrimaryControl.VPN_ON &&
                            (warpState.mode == TunnelRoutingMode.FULL_WARP_MASQUE ||
                                warpState.mode == TunnelRoutingMode.FULL_WARP_AWG)
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 14.dp, end = 14.dp, bottom = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            if (showTgBypassWarn) {
                                Text(
                                    text = stringResource(R.string.tg_warp_bypass_warning),
                                    color = palette.warning,
                                    fontSize = 11.5.sp,
                                    lineHeight = 15.5.sp,
                                )
                            }
                            if (
                                tgState.listenPort > 0 &&
                                tgState.listenPort != VelaTelegramProxyController.DEFAULT_MTPROTO_PORT
                            ) {
                                Text(
                                    text = stringResource(R.string.tg_proxy_alternate_port_hint, tgState.listenPort),
                                    color = palette.textMuted,
                                    fontSize = 11.5.sp,
                                    lineHeight = 15.5.sp,
                                )
                            }
                            val btnShape = RoundedCornerShape(12.dp)
                            Surface(
                                shape = btnShape,
                                color = palette.primary.copy(alpha = 0.14f),
                                border = BorderStroke(1.dp, palette.primary.copy(alpha = 0.55f)),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .velaFocusBorder(btnShape, palette.primary.copy(alpha = 0.55f))
                                    .springPress(onClick = onConnectTgDirect),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 14.dp, vertical = 10.dp),
                                    horizontalArrangement = Arrangement.Center,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Icon(
                                        painter = painterResource(R.drawable.ic_vela_telegram),
                                        contentDescription = null,
                                        tint = palette.primary,
                                        modifier = Modifier.size(16.dp),
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    Text(
                                        text = stringResource(R.string.action_connect_tg_full),
                                        color = palette.primary,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                            MirrlyOutlinePill(
                                label = stringResource(R.string.tg_backup_ports_title),
                                active = false,
                                onClick = onOpenTgBackupPorts,
                            )
                        }
                    }
                }

                if (!isProxyMode && ((showSocks5OnHome && !xrayActive) || dpiState.running)) {
                    MirrlyHairlineDivider()

                    // Standalone Local SOCKS5 DPI Engine Row
                    val socksSub = if (dpiState.running) {
                        stringResource(
                            R.string.dpi_socks_live_short,
                            dpiState.listenPort,
                            dpiState.telemetry?.handshakeOk ?: 0L,
                        )
                    } else {
                        dpiState.lastError?.let { resolveFriendlyError(it) }
                            ?: stringResource(R.string.dpi_socks_idle_short)
                    }
                    MirrlySwitchRow(
                        iconRes = R.drawable.ic_vela_dpi,
                        title = stringResource(R.string.dpi_socks_row_title),
                        subtitle = socksSub,
                        checked = dpiState.running,
                        onCheckedChange = { onToggleSocks5() },
                    )
                }
            }
        }

        Spacer(Modifier.height(16.dp))
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun HomeUpdateBanner(state: AppUpdateState, onOpen: () -> Unit, onDismiss: () -> Unit) {
    val palette = LocalVelaPalette.current
    val ready = state as? AppUpdateState.ReadyToInstall
    val release = when (state) {
        is AppUpdateState.Available -> state.info.takeUnless { state.bannerDismissed }
        else -> ready?.info
    }
    AnimatedVisibility(
        visible = release != null,
        enter = expandVertically() + fadeIn(),
        exit = shrinkVertically() + fadeOut(),
    ) {
        if (release == null) return@AnimatedVisibility
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = palette.primary.copy(alpha = 0.08f),
            border = BorderStroke(1.dp, palette.primary.copy(alpha = 0.34f)),
            modifier = Modifier.fillMaxWidth().padding(bottom = 10.dp),
        ) {
            FlowRow(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(
                    text = stringResource(
                        when {
                            ready == null -> R.string.update_banner_available
                            ready.verifying -> R.string.update_banner_verifying
                            else -> R.string.update_banner_ready
                        },
                        stringResource(release.kind.titleRes()),
                        release.version,
                    ),
                    color = palette.textPrimary,
                    fontSize = 14.sp,
                    lineHeight = 20.sp,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (ready == null) {
                    MirrlyOutlinePill(
                        label = stringResource(R.string.action_dismiss),
                        active = false,
                        onClick = onDismiss,
                    )
                }
                MirrlyOutlinePill(
                    label = stringResource(R.string.update_banner_open),
                    active = true,
                    onClick = onOpen,
                )
            }
        }
    }
}

@Composable
private fun localizedRoutingModeTitle(mode: TunnelRoutingMode): String = stringResource(
    when (mode) {
        TunnelRoutingMode.DPI_ONLY -> R.string.mode_short_dpi
        TunnelRoutingMode.HYBRID_WARP_SPLIT -> R.string.vmh_warp
        TunnelRoutingMode.FULL_WARP_AWG -> R.string.mode_short_awg
        TunnelRoutingMode.FULL_WARP_MASQUE -> R.string.mode_short_masque
    }
)

@Composable
private fun localizedRoutingModeDesc(mode: TunnelRoutingMode): String = stringResource(
    when (mode) {
        TunnelRoutingMode.DPI_ONLY -> R.string.mode_desc_dpi_only
        TunnelRoutingMode.HYBRID_WARP_SPLIT -> R.string.mode_desc_hybrid
        TunnelRoutingMode.FULL_WARP_AWG -> R.string.mode_desc_awg
        TunnelRoutingMode.FULL_WARP_MASQUE -> R.string.mode_desc_masque
    }
)

@Composable
private fun resolveFriendlyError(raw: String): String = stringResource(connectionErrorLabel(raw))
