package app.velamirel.client.vpn

import app.velamirel.client.core.TunnelRoutingMode

/** A selected custom profile must never be replaced with a different account. */
internal enum class AwgStartup(val rustMode: Int) {
    DIRECT(0), WAIT_FOR_SPLIT(0), SPLIT(1), FULL(2), TELEGRAM_WEB(3), MISSING_PROFILE(-1), ENROLL_FULL(2);

    fun accepts(mode: Int, result: Int): Boolean =
        this != MISSING_PROFILE && mode == rustMode && result == 0

    companion object {
        fun plan(
            mode: TunnelRoutingMode,
            split: Boolean,
            customEnabled: Boolean,
            customAvailable: Boolean,
            enrolled: Boolean,
            telegramWebViaAwg: Boolean = false,
        ): AwgStartup = when {
            // No implicit enrolment or substitution of a missing custom account for a DPI exception.
            mode == TunnelRoutingMode.DPI_ONLY && telegramWebViaAwg -> when {
                customEnabled -> if (customAvailable) TELEGRAM_WEB else DIRECT
                enrolled -> TELEGRAM_WEB
                else -> DIRECT
            }
            !usesAwgProfileInMode(mode, split) -> DIRECT
            customEnabled && !customAvailable -> MISSING_PROFILE
            mode == TunnelRoutingMode.FULL_WARP_AWG ->
                if (customEnabled || enrolled) FULL else ENROLL_FULL
            customEnabled || enrolled -> SPLIT
            else -> WAIT_FOR_SPLIT
        }
    }
}
