package app.velamirel.client.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.core.TunTelemetrySnapshot
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.tg.TelegramProxyState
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
import app.velamirel.client.ui.mirrly.adaptiveMaxWidth
import app.velamirel.client.ui.mirrly.fadingEdges
import app.velamirel.client.ui.mirrly.springPress
import app.velamirel.client.ui.mirrly.velaFocusBorder
import app.velamirel.client.vpn.OemBackgroundHelper
import app.velamirel.client.warp.WarpUiState
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HomeScreen(
    vpnActive: Boolean,
    tunSnap: TunTelemetrySnapshot?,
    warpState: WarpUiState,
    autopilotState: AutopilotUiState,
    dpiState: DpiProxyUiState,
    tgState: TelegramProxyState,
    animationsEnabled: Boolean,
    tiltRollDeg: Float = 0f,
    vpnMode: String = "vpn",
    autopilotWarpFallback: Boolean = true,
    tgSyncWithVpn: Boolean = false,
    strictPrivateDnsHost: String? = null,
    batteryUnrestricted: Boolean = true,
    batteryBannerDismissed: Boolean = false,
    onToggleVpn: () -> Unit,
    onSelectMode: (TunnelRoutingMode) -> Unit,
    onOpenPrivateDnsSettings: () -> Unit = {},
    onOpenBatterySettings: () -> Unit = {},
    onOpenOemBackgroundSettings: () -> Unit = {},
    onDismissBatteryBanner: () -> Unit = {},
    onOpenAutopilotTab: () -> Unit,
    onSwitchToWarpRescue: () -> Unit,
    onDismissWarpRescue: () -> Unit,
    onToggleTg: () -> Unit,
    onConnectTgDirect: () -> Unit,
    onToggleSocks5: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onOpenNetworkTest: () -> Unit = {},
) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current

    val isProxyMode = vpnMode == "proxy"
    val primaryActive = if (isProxyMode) dpiState.running else vpnActive
    val isProbing = primaryActive && autopilotState.enabled && autopilotState.snapshot.state == "probing"
    var dismissedPrivateDnsHost by rememberSaveable { mutableStateOf<String?>(null) }
    val oemProfile = OemBackgroundHelper.currentProfile()
    val showPrivateDnsBanner = !isProxyMode &&
        !strictPrivateDnsHost.isNullOrBlank() &&
        dismissedPrivateDnsHost != strictPrivateDnsHost &&
        (warpState.mode == TunnelRoutingMode.DPI_ONLY || warpState.mode == TunnelRoutingMode.HYBRID_WARP_SPLIT)
    val showBatteryBanner = OemBackgroundHelper.shouldShowBatteryBanner(
        ignoringBatteryOptimizations = batteryUnrestricted,
        bannerAcknowledged = batteryBannerDismissed,
        anyEngineRunning = tgState.running || vpnActive || dpiState.running,
    )
    val isRegionalWhitelist = !isProxyMode &&
        vpnActive &&
        autopilotState.enabled &&
        autopilotState.snapshot.diagnosis == "regional_whitelist" &&
        warpState.mode != TunnelRoutingMode.FULL_WARP_MASQUE &&
        warpState.mode != TunnelRoutingMode.FULL_WARP_AWG
    val showRescueBanner = !isProxyMode &&
        vpnActive &&
        autopilotState.enabled &&
        !autopilotState.bannerDismissed &&
        warpState.mode != TunnelRoutingMode.FULL_WARP_MASQUE &&
        warpState.mode != TunnelRoutingMode.FULL_WARP_AWG &&
        (isRegionalWhitelist || (autopilotWarpFallback && autopilotState.snapshot.recommendWarp))

    val orbState = when {
        !primaryActive -> OrbVisualState.IDLE
        showRescueBanner -> OrbVisualState.WARNING
        isProbing -> OrbVisualState.PROBING
        else -> OrbVisualState.CONNECTED
    }

    val statusSummary = when {
        isProxyMode && !dpiState.running ->
            dpiState.lastError?.let { resolveFriendlyError(it) } ?: stringResource(R.string.status_idle)
        isProxyMode && isProbing ->
            stringResource(R.string.autopilot_status_probing, autopilotState.snapshot.networkKey)
        isProxyMode ->
            stringResource(
                R.string.dpi_socks_live_short,
                dpiState.listenPort,
                dpiState.telemetry?.handshakeOk ?: 0L,
            )
        !vpnActive -> stringResource(R.string.status_idle)
        isProbing -> stringResource(R.string.autopilot_status_probing, autopilotState.snapshot.networkKey)
        warpState.enrolling -> stringResource(R.string.warp_enrolling_short)
        !warpState.lastError.isNullOrBlank() -> resolveFriendlyError(warpState.lastError)
        tunSnap != null -> {
            val modeName = localizedRoutingModeTitle(warpState.mode)
            val rx = formatCompactBytes(tunSnap.rxBytes + tunSnap.awgRxBytes)
            val tx = formatCompactBytes(tunSnap.txBytes + tunSnap.awgTxBytes)
            stringResource(R.string.status_active_human, modeName, rx, tx)
        }
        else -> stringResource(R.string.status_active)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .adaptiveMaxWidth()
            .fadingEdges(topFadeHeight = 10.dp, bottomFadeHeight = 28.dp)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // Clean top header: brand + live status pill + diagnostics button
        val probingBlue = if (palette.isLight) {
            lerp(palette.glow, Color(0xFF1D4ED8), 0.30f)
        } else {
            lerp(palette.glow, Color(0xFF4F9CFF), 0.35f)
        }
        val targetPillColor = when {
            !primaryActive -> palette.textMuted
            showRescueBanner -> palette.warning
            isProbing -> probingBlue
            else -> palette.primary
        }
        val pillColor by animateColorAsState(
            targetValue = targetPillColor,
            animationSpec = tween(durationMillis = 550, easing = FastOutSlowInEasing),
            label = "pillColor",
        )
        val pillLabel = when {
            !primaryActive -> stringResource(R.string.status_pill_idle)
            isProbing -> stringResource(R.string.status_pill_probing)
            else -> stringResource(R.string.status_pill_connected)
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.app_name),
                    color = palette.textPrimary,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    text = stringResource(R.string.app_tagline),
                    color = palette.textMuted,
                    fontSize = 12.sp,
                )
            }
            Surface(
                shape = CircleShape,
                color = pillColor.copy(alpha = 0.12f),
                border = BorderStroke(1.dp, pillColor.copy(alpha = 0.35f)),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(pillColor),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = pillLabel,
                        color = pillColor,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                    )
                }
            }
            Spacer(Modifier.width(8.dp))
            Surface(
                shape = CircleShape,
                color = palette.sheetSurface.copy(alpha = if (palette.isLight) 0.85f else 0.55f),
                border = BorderStroke(1.dp, palette.border),
                modifier = Modifier
                    .size(40.dp)
                    .velaFocusBorder(CircleShape, palette.border)
                    .springPress(onClick = onOpenDiagnostics),
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_vela_diagnostics),
                    contentDescription = stringResource(R.string.diagnostics_title),
                    tint = palette.primary,
                    modifier = Modifier.padding(9.dp),
                )
            }
        }

        Spacer(Modifier.height(14.dp))

        VelaPrismOrbButton(
            orbState = orbState,
            animationsEnabled = animationsEnabled,
            tiltRollDeg = tiltRollDeg,
            onClick = onToggleVpn,
        )

        Spacer(Modifier.height(6.dp))
        Text(
            text = statusSummary,
            color = if (showRescueBanner) palette.warning else palette.textMuted,
            fontSize = 12.5.sp,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 12.dp),
        )

        AnimatedVisibility(visible = !isProxyMode && vpnActive && tunSnap != null) {
            if (tunSnap != null) {
                val down = formatCompactBytes(tunSnap.rxBytes + tunSnap.awgRxBytes)
                val up = formatCompactBytes(tunSnap.txBytes + tunSnap.awgTxBytes)
                val metricItems = listOf(
                    "↓ $down",
                    "↑ $up",
                    "DNS ${tunSnap.dnsRttMs}ms",
                )
                Row(
                    modifier = Modifier.padding(top = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    metricItems.forEach { item ->
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = palette.sheetSurface.copy(alpha = if (palette.isLight) 0.82f else 0.50f),
                            border = BorderStroke(1.dp, palette.border.copy(alpha = 0.75f)),
                        ) {
                            Text(
                                text = item,
                                color = palette.textMuted,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Medium,
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
                            )
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(18.dp))

        // Routing Mode Strip
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                MirrlyGroupHeader(title = stringResource(R.string.section_routing_mode))
                Text(
                    text = "${stringResource(R.string.action_network_test)} ›",
                    color = palette.primary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier
                        .padding(bottom = 6.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .springPress(onClick = onOpenNetworkTest)
                        .padding(horizontal = 6.dp, vertical = 4.dp),
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val modes = listOf(
                    TunnelRoutingMode.DPI_ONLY to R.string.mode_short_dpi,
                    TunnelRoutingMode.HYBRID_WARP_SPLIT to R.string.mode_short_hybrid,
                    TunnelRoutingMode.FULL_WARP_AWG to R.string.mode_short_awg,
                    TunnelRoutingMode.FULL_WARP_MASQUE to R.string.mode_short_masque,
                )
                for ((mode, labelRes) in modes) {
                    val selected = warpState.mode == mode
                    val shape = RoundedCornerShape(12.dp)
                    Surface(
                        shape = shape,
                        color = if (selected) {
                            palette.primary.copy(alpha = 0.16f)
                        } else {
                            palette.sheetSurface.copy(alpha = if (palette.isLight) 0.72f else 0.42f)
                        },
                        modifier = Modifier
                            .weight(1f)
                            .velaFocusBorder(
                                shape,
                                if (selected) palette.primary.copy(alpha = 0.70f) else palette.border,
                            )
                            .springPress { onSelectMode(mode) },
                    ) {
                        Text(
                            text = stringResource(labelRes),
                            color = if (selected) palette.primary else palette.textPrimary,
                            fontSize = 12.5.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            textAlign = TextAlign.Center,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(vertical = 10.dp, horizontal = 4.dp),
                        )
                    }
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = localizedRoutingModeDesc(warpState.mode),
                color = palette.textMuted,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                modifier = Modifier.padding(horizontal = 4.dp),
            )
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
                            text = stringResource(R.string.battery_banner_title, oemProfile.displayName),
                            color = palette.textPrimary,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            lineHeight = 17.sp,
                        )
                        Text(
                            text = stringResource(R.string.battery_banner_desc),
                            color = palette.textMuted,
                            fontSize = 12.sp,
                            lineHeight = 16.sp,
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            MirrlyOutlinePill(
                                label = stringResource(R.string.battery_banner_allow),
                                active = true,
                                onClick = onOpenBatterySettings,
                            )
                            if (oemProfile.aggressiveBgKiller) {
                                MirrlyOutlinePill(
                                    label = stringResource(
                                        R.string.battery_banner_oem_settings,
                                        oemProfile.displayName,
                                    ),
                                    active = false,
                                    onClick = onOpenOemBackgroundSettings,
                                )
                            }
                            MirrlyOutlinePill(
                                label = stringResource(R.string.action_dismiss),
                                active = false,
                                onClick = onDismissBatteryBanner,
                            )
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(18.dp))

        // Modules Group Card
        Column(modifier = Modifier.fillMaxWidth()) {
            MirrlyGroupHeader(title = stringResource(R.string.section_modules))
            MirrlyGroupCard {
                val apValue = when {
                    !autopilotState.enabled -> stringResource(R.string.state_off)
                    isRegionalWhitelist -> stringResource(R.string.state_regional_whitelist)
                    showRescueBanner -> stringResource(R.string.state_need_warp)
                    autopilotState.snapshot.state == "probing" -> stringResource(R.string.state_scanning)
                    autopilotState.snapshot.state == "active" -> stringResource(R.string.state_active_short)
                    else -> stringResource(R.string.state_ready)
                }
                MirrlyActionRow(
                    iconRes = R.drawable.ic_vela_autopilot,
                    title = stringResource(R.string.autopilot_card_title),
                    valueText = apValue,
                    accentValue = autopilotState.enabled && !showRescueBanner && !isRegionalWhitelist,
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
                                tgSyncWithVpn ->
                                    stringResource(R.string.tg_sync_idle_hint)
                                else -> tgState.lastError?.let { resolveFriendlyError(it) }
                                    ?: stringResource(R.string.tg_proxy_card_status_off)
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
                            onCheckedChange = {
                                VelaHaptics.playTick(context)
                                onToggleTg()
                            },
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
                        val btnShape = RoundedCornerShape(12.dp)
                        Surface(
                            shape = btnShape,
                            color = palette.primary.copy(alpha = 0.14f),
                            border = BorderStroke(1.dp, palette.primary.copy(alpha = 0.55f)),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 14.dp, end = 14.dp, bottom = 12.dp)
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
                    }
                }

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

        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun localizedRoutingModeTitle(mode: TunnelRoutingMode): String = stringResource(
    when (mode) {
        TunnelRoutingMode.DPI_ONLY -> R.string.mode_dpi_only
        TunnelRoutingMode.HYBRID_WARP_SPLIT -> R.string.mode_hybrid_warp_split
        TunnelRoutingMode.FULL_WARP_AWG -> R.string.mode_full_warp_awg
        TunnelRoutingMode.FULL_WARP_MASQUE -> R.string.mode_full_warp_masque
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
private fun resolveFriendlyError(raw: String): String = when {
    raw == "port_busy" || raw.startsWith("bind_failed") -> stringResource(R.string.err_port_busy)
    raw.contains("enroll", ignoreCase = true) || raw.contains("warp", ignoreCase = true) ->
        stringResource(R.string.err_warp_pending)
    raw == "engine_start" || raw == "start_failed" || raw.startsWith("configure") ||
        raw.contains('_') || raw.contains('(') || raw.contains('=') ->
        stringResource(R.string.err_engine_start)
    else -> raw
}

private fun formatCompactBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.0f KB", kb)
    val mb = kb / 1024.0
    return String.format(Locale.US, "%.1f MB", mb)
}
