package app.velamirel.client.vpn

import androidx.annotation.StringRes
import app.velamirel.client.R
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.warp.WarpUiState

/** Navigation hints only. Neither action authorizes starting or stopping a service. */
internal object TileLaunch {
    const val NEED_PERMISSION = "app.velamirel.client.action.TILE_NEED_PERMISSION"
    const val START_FAILED = "app.velamirel.client.action.TILE_START_FAILED"

    fun request(
        needsPermission: () -> Boolean,
        start: () -> Boolean,
        logFailure: (String) -> Unit,
    ): String? {
        val prompt = runCatching(needsPermission).getOrElse {
            logFailure("prepare_failed_${it.javaClass.simpleName}")
            return START_FAILED
        }
        if (prompt) return NEED_PERMISSION
        val accepted = runCatching(start).getOrElse {
            logFailure("start_rejected_${it.javaClass.simpleName}")
            return START_FAILED
        }
        if (accepted) return null
        logFailure("start_rejected_missing_service")
        return START_FAILED
    }
}

/** A reported runtime identifies the local VPN, not the reachability of any particular site. */
internal data class VpnNotice(
    @param:StringRes val mode: Int? = null,
    @param:StringRes val pending: Int? = null,
)

internal fun vpnNotice(running: Boolean, state: WarpUiState, physicalAvailable: Boolean? = null): VpnNotice {
    val runtime = state.runtimeMode.takeIf { running }
    return when (runtime) {
        null -> VpnNotice(pending = R.string.status_vpn_starting)
        TunnelRoutingMode.DPI_ONLY -> VpnNotice(R.string.mode_short_dpi)
        TunnelRoutingMode.HYBRID_WARP_SPLIT -> VpnNotice(R.string.mode_short_hybrid)
        TunnelRoutingMode.FULL_WARP_AWG -> VpnNotice(
            R.string.mode_short_awg,
            when {
                state.awgUnanswered -> R.string.home_awg_limited
                state.awgConnected -> null
                else -> R.string.status_awg_connecting
            },
        )
        TunnelRoutingMode.FULL_WARP_MASQUE -> VpnNotice(
            R.string.mode_short_masque,
            when (state.masqueStatus?.phase) {
                "connected" -> null
                "reconnecting" -> R.string.status_masque_reconnecting
                "disconnected", "error" -> R.string.status_masque_unavailable
                else -> R.string.status_masque_connecting
            },
        )
    }.let { notice ->
        if (running && physicalAvailable == false) {
            notice.copy(pending = if (runtime == null) R.string.notice_offline_waiting else R.string.notice_offline)
        } else notice
    }
}

@StringRes
internal fun proxyStopLabel(socks: Boolean, telegram: Boolean): Int = when {
    socks && telegram -> R.string.notice_stop_both
    socks -> R.string.notice_stop_socks
    telegram -> R.string.notice_stop_telegram
    else -> R.string.notice_stop_proxies
}
