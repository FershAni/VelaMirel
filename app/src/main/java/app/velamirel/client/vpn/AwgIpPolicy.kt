package app.velamirel.client.vpn

import app.velamirel.client.core.TunWarpConfigPayload
import app.velamirel.client.settings.VelaTuningSettings
import java.net.Inet6Address
import java.net.InetAddress

/** Whether the active built-in AWG configuration can carry IPv6 inside WARP.
 * The Android TUN may still have the previous MASQUE address or a guard address.
 */
internal object AwgIpPolicy {
    fun eligible(tuning: VelaTuningSettings): Boolean =
        tuning.ipStackMode == "auto" && !tuning.warpIpv4Only && !tuning.customAwgConfigEnabled &&
            // The direct-site exception cache currently tracks IPv4 answers only.
            tuning.customBypassDomains.isBlank()

    fun canEnable(tuning: VelaTuningSettings, payload: TunWarpConfigPayload, rc: Int): Boolean {
        if (rc != 0 || !eligible(tuning) || payload.mode != 2 || !payload.isCloudflareAnycast ||
            payload.customBypassDomains.isNotBlank()
        ) return false
        val literal = payload.addressV6.substringBefore('/').trim()
        // Numeric IPv6 literals only. Never invoke name resolution on a profile field.
        if (literal.length !in 3..39 || ':' !in literal ||
            literal.any { it !in "0123456789abcdefABCDEF:" }
        ) return false
        val ip = runCatching { InetAddress.getByName(literal) }.getOrNull()
        return ip is Inet6Address && (ip.address[0].toInt() and 0xe0) == 0x20
    }

    fun dualStack(tuning: VelaTuningSettings, autoAwgActive: Boolean): Boolean =
        tuning.ipStackMode == "dual_stack" || (autoAwgActive && eligible(tuning))
}
