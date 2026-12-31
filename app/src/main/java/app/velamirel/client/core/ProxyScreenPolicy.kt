package app.velamirel.client.core

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.PowerManager
import app.velamirel.client.vpn.PhysicalNetworkSnapshot

internal data class ProxyScreenPolicy(
    val screenOn: Boolean,
    val wake: Boolean,
    val powerSave: Boolean,
) {
    fun shouldCheckListener(vpnRunning: Boolean): Boolean = screenOn && (!vpnRunning || wake)
}

/** Read the display state on the worker, after any wait for an earlier lifecycle operation. */
internal fun staleProxyScreenOff(action: String, interactive: Boolean): Boolean =
    action == Intent.ACTION_SCREEN_OFF && interactive

internal fun proxyScreenPolicy(
    action: String,
    interactive: Boolean,
    inDoze: Boolean,
    powerSave: Boolean,
): ProxyScreenPolicy {
    // A Doze maintenance window can end idle mode with the display still asleep.
    val screenOn = interactive && !inDoze && action != Intent.ACTION_SCREEN_OFF
    val wake = screenOn && (action == Intent.ACTION_SCREEN_ON || action == Intent.ACTION_USER_PRESENT ||
        action == PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
    return ProxyScreenPolicy(screenOn, wake, powerSave || inDoze)
}

internal fun validatedProxyCapabilities(hasCapability: (Int) -> Boolean): Boolean =
    hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
        hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
        hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)

/** Recheck the selected link only for warmup. A fallback route can still be unvalidated. */
internal fun hasValidatedProxyNetwork(context: Context, snapshot: PhysicalNetworkSnapshot?): Boolean {
    val network = snapshot?.network ?: return false
    if (snapshot.waitingForLanRoute) return false
    val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
    val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull() ?: return false
    return !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && validatedProxyCapabilities(caps::hasCapability)
}
