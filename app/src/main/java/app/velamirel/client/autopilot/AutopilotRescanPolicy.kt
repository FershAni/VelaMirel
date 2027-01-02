package app.velamirel.client.autopilot

import app.velamirel.client.core.AutopilotStatusSnapshot
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.settings.VelaTuningSettings

internal enum class RescanBlockReason(val logValue: String) {
    FULL_WARP("full_warp"),
    ENGINE_INACTIVE("engine_inactive"),
    MANUAL_STRATEGY("manual_strategy"),
    AUTOPILOT_DISABLED("autopilot_disabled"),
}

// A cached strategy may already be applied while the coordinator rechecks it.
internal fun AutopilotStatusSnapshot.hasCurrentStrategy(block: RescanBlockReason?): Boolean =
    block == null && activeLabel.isNotBlank() && (state == "active" || (state == "probing" && fromCache))

internal fun rescanBlockReason(
    vpnActive: Boolean,
    engineActive: Boolean,
    mode: TunnelRoutingMode,
    manualStrategyActive: Boolean,
    autopilotEnabled: Boolean,
): RescanBlockReason? = when {
    vpnActive && (mode == TunnelRoutingMode.FULL_WARP_AWG ||
        mode == TunnelRoutingMode.FULL_WARP_MASQUE) -> RescanBlockReason.FULL_WARP
    !engineActive -> RescanBlockReason.ENGINE_INACTIVE
    manualStrategyActive -> RescanBlockReason.MANUAL_STRATEGY
    !autopilotEnabled -> RescanBlockReason.AUTOPILOT_DISABLED
    else -> null
}

internal fun VelaTuningSettings.releaseManualStrategy(isMobile: Boolean): VelaTuningSettings =
    if (dpiSplitByNetwork && isMobile) {
        copy(dpiMobileManualStrategyActive = false)
    } else {
        copy(dpiManualStrategyActive = false)
    }
