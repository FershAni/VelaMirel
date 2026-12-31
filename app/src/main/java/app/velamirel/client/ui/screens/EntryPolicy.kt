package app.velamirel.client.ui.screens

import app.velamirel.client.R
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.settings.VelaSettingsStore

// A clean install has a baseline, but no "read" receipt. Legacy installations use baseline 0.
internal fun updateIsDue(baseline: Int, lastSeen: Int, current: Int, enabled: Boolean) =
    VelaSettingsStore.shouldAutoShowWhatsNewLogic(maxOf(baseline, lastSeen), enabled, current)

enum class VpnEntryNotice(val message: Int, val action: Int) {
    NEED_PERMISSION(R.string.entry_permission_needed, R.string.entry_request),
    DENIED(R.string.entry_denied, R.string.entry_request_again),
    FAILED(R.string.entry_failed, R.string.action_retry)
}

internal enum class ModeChoice(
    val label: Int,
    val mode: TunnelRoutingMode,
    val variant: HybridTarget = HybridTarget.WARP,
) {
    DPI(R.string.mode_short_dpi, TunnelRoutingMode.DPI_ONLY),
    WARP(R.string.vmh_warp, TunnelRoutingMode.HYBRID_WARP_SPLIT),
    AWG(R.string.mode_short_awg, TunnelRoutingMode.FULL_WARP_AWG),
    MASQUE(R.string.mode_short_masque, TunnelRoutingMode.FULL_WARP_MASQUE),
    MIXED(R.string.vmh_xray, TunnelRoutingMode.HYBRID_WARP_SPLIT, HybridTarget.MIXED),
    XRAY(R.string.vmh_only, TunnelRoutingMode.HYBRID_WARP_SPLIT, HybridTarget.XRAY);

    companion object {
        fun from(mode: TunnelRoutingMode, target: HybridTarget = HybridTarget.WARP) =
            entries.first { it.variant == target && (target != HybridTarget.WARP || it.mode == mode) }
    }
}

internal enum class SwitchAction { SELECT, CONFIRM, STOP_FIRST, WAIT }

internal fun switchAction(control: PrimaryControl, choice: ModeChoice): SwitchAction = when {
    control == PrimaryControl.XRAY_STOPPING -> SwitchAction.WAIT
    control.xray -> SwitchAction.STOP_FIRST
    control != PrimaryControl.VPN_ON -> SwitchAction.SELECT
    choice.variant != HybridTarget.WARP -> SwitchAction.STOP_FIRST
    else -> SwitchAction.CONFIRM
}
