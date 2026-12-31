package app.velamirel.client.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.TelephonyNetworkSpecifier
import android.net.wifi.WifiInfo
import android.os.Build
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import app.velamirel.client.vpn.PhysicalNetworkTracker
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale

internal data class DiagnosticProvider(val key: String, val label: String, val persistent: Boolean) {
    override fun toString() = "DiagnosticProvider(persistent=$persistent)"

    companion object {
        private val operatorCode = Regex("[0-9]{5,6}")
        private val accessPoint = Regex("[0-9a-f]{2}(:[0-9a-f]{2}){5}")
        private val labelChars = Regex("[^\\p{L}\\p{Nd} .+&_-]")

        fun resolve(context: Context, network: Network, link: ProbeLink): DiagnosticProvider {
            val unknown = anonymous(link)
            if (link.handle <= 0L || network.networkHandle != link.handle ||
                PhysicalNetworkTracker.currentGeneration() != link.generation
            ) return unknown
            return runCatching {
                val cm = context.getSystemService(ConnectivityManager::class.java) ?: return unknown
                val caps = cm.getNetworkCapabilities(network) ?: return unknown
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
                    !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                ) return unknown
                val result = when (link.transport) {
                    ProbeTransport.MOBILE -> {
                        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return unknown
                        val sub = subscription(cm, network, caps) ?: return unknown
                        val tm = context.getSystemService(TelephonyManager::class.java)
                            ?.createForSubscriptionId(sub) ?: return unknown
                        val operator = tm.networkOperator
                        val provider = mobile(link, salt(context), sub, operator, tm.networkOperatorName)
                        // The data SIM may switch before Android dispatches the handover callback.
                        val latest = cm.getNetworkCapabilities(network) ?: return unknown
                        if (subscription(cm, network, latest) != sub || operator != tm.networkOperator) return unknown
                        provider
                    }
                    ProbeTransport.WIFI -> {
                        if (Build.VERSION.SDK_INT < 31 || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                            return unknown
                        }
                        val info = caps.transportInfo as? WifiInfo ?: return unknown
                        wifi(link, salt(context), info.networkId, info.bssid)
                    }
                    ProbeTransport.ETHERNET, ProbeTransport.OTHER -> return unknown
                }
                if (PhysicalNetworkTracker.currentGeneration() == link.generation) result else unknown
            }.getOrDefault(unknown)
        }

        private fun subscription(cm: ConnectivityManager, network: Network, caps: NetworkCapabilities): Int? {
            if (Build.VERSION.SDK_INT < 30 || !caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            ) return null
            val spec = caps.networkSpecifier
            if (spec != null) return (spec as? TelephonyNetworkSpecifier)?.subscriptionId?.takeIf(::validSub)
            val active = cm.activeNetwork ?: return null
            val vpn = cm.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                ?: return null
            val candidates = mutableListOf<Long>()
            if (vpn) {
                // Reject ambiguous handovers even if the second cellular network is still validating.
                @Suppress("DEPRECATION")
                for (other in cm.allNetworks) {
                    val state = cm.getNetworkCapabilities(other) ?: return null
                    if (other == network && !state.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                        return null
                    }
                    if (state.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                        state.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        (state.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ||
                            state.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))
                    ) candidates += other.networkHandle
                }
            }
            val matches = matchesActiveData(
                network.networkHandle, caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                active.networkHandle, vpn, candidates,
            )
            if (!matches) return null
            return SubscriptionManager.getActiveDataSubscriptionId().takeIf { validSub(it) && active == cm.activeNetwork }
        }

        internal fun matchesActiveData(
            target: Long,
            validated: Boolean,
            active: Long,
            activeVpn: Boolean,
            candidates: List<Long>,
        ): Boolean = validated && target > 0L && active > 0L &&
            if (activeVpn) active != target && candidates.singleOrNull() == target else active == target

        private fun validSub(id: Int) = id in 1 until Int.MAX_VALUE

        internal fun mobile(link: ProbeLink, salt: String, sub: Int?, mccMnc: String?, name: String?): DiagnosticProvider {
            val code = mccMnc?.trim().orEmpty()
            if (link.transport != ProbeTransport.MOBILE || salt.isEmpty() || sub == null || !validSub(sub) ||
                !operatorCode.matches(code) || code.startsWith("000")
            ) return anonymous(link)
            val label = name.orEmpty().replace(labelChars, " ").trim().replace(Regex(" +"), " ")
                .takeIf { it.any(Char::isLetter) && !it.contains(Regex("\\p{Nd}{4}")) }
                .orEmpty().take(24).trimEnd()
            return DiagnosticProvider(hash("$salt|cell|$sub|$code"), label, true)
        }

        internal fun wifi(link: ProbeLink, salt: String, networkId: Int, bssid: String?): DiagnosticProvider {
            val ap = bssid?.lowercase(Locale.ROOT).orEmpty()
            // A saved configuration id alone may be recycled. Never use a gateway, DNS or SSID.
            if (link.transport != ProbeTransport.WIFI || salt.isEmpty() || networkId < 0 ||
                !accessPoint.matches(ap) || ap == "02:00:00:00:00:00" || ap == "00:00:00:00:00:00" ||
                (ap.take(2).toInt(16) and 1) != 0
            ) return anonymous(link)
            return DiagnosticProvider(hash("$salt|wifi|$networkId|$ap"), "", true)
        }

        internal fun anonymous(link: ProbeLink) =
            DiagnosticProvider(hash("local|${link.transport}|${link.handle}|${link.generation}"), "", false)

        @Synchronized
        private fun salt(context: Context): String {
            val prefs = context.getSharedPreferences("diagnostic_identity", Context.MODE_PRIVATE)
            return prefs.getString("salt", null) ?: ByteArray(32).also { SecureRandom().nextBytes(it) }
                .hex().also { prefs.edit().putString("salt", it).apply() }
        }

        private fun hash(value: String) = MessageDigest.getInstance("SHA-256").digest(value.encodeToByteArray()).hex()

        private fun ByteArray.hex() = joinToString("") { "%02x".format(Locale.ROOT, it) }
    }
}
