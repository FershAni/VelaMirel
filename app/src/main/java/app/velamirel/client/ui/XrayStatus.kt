package app.velamirel.client.ui

import androidx.annotation.StringRes
import app.velamirel.client.R
import app.velamirel.client.core.PrimaryControl
import app.velamirel.client.ui.mirrly.OrbVisualState
import app.velamirel.xraylab.LiveState

/** The VPN can keep its routes after every server fails. Only an Xray check can confirm the Xray path. */
internal enum class XrayStatus(
    @param:StringRes val label: Int,
    val orb: OrbVisualState = OrbVisualState.PROBING,
) {
    STARTING(R.string.home_xray_starting),
    STOPPING(R.string.home_xray_stopping),
    WAITING(R.string.home_xray_waiting),
    RECONNECTING(R.string.home_xray_reconnecting),
    CHECKING(R.string.home_xray_checking),
    LIMITED(R.string.home_xray_limited, OrbVisualState.WARNING),
    VERIFIED(R.string.home_xray_verified, OrbVisualState.CONNECTED);

    companion object {
        fun resolve(control: PrimaryControl, health: LiveState): XrayStatus? = when (control) {
            PrimaryControl.XRAY_STARTING -> if (health == LiveState.RECONNECTING) RECONNECTING else STARTING
            PrimaryControl.XRAY_STOPPING -> STOPPING
            PrimaryControl.XRAY_ON -> when (health) {
                LiveState.IDLE -> WAITING
                LiveState.RECONNECTING -> RECONNECTING
                LiveState.CHECKING -> CHECKING
                LiveState.LIMITED -> LIMITED
                LiveState.VERIFIED -> VERIFIED
            }
            else -> null
        }
    }
}
