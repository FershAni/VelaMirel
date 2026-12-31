package app.velamirel.xraylab

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager

/** Delay for routine checks on a healthy tunnel. Handover and explicit checks wake it early. */
internal data class BatteryAwareScheduler(
    val foreground: Boolean,
    val interactive: Boolean,
    val charging: Boolean,
    val powerSave: Boolean,
    val idle: Boolean,
    val thermalStatus: Int,
    val temperatureTenthsC: Int,
    val metered: Boolean,
    val roaming: Boolean,
) {
    fun intervalMs(): Long {
        // Android thermal levels 2 and 3 are MODERATE and SEVERE respectively.
        // Apply the strictest interval once, so combined limits never disable monitoring.
        return when {
            idle || thermalStatus >= 3 || temperatureTenthsC >= 450 -> 600_000L
            roaming -> 480_000L
            powerSave -> 360_000L
            thermalStatus >= 2 || temperatureTenthsC >= 400 || (!interactive && !charging) -> 300_000L
            metered || !interactive -> 240_000L
            !foreground && !charging -> 180_000L
            !foreground -> 120_000L
            else -> 90_000L
        }
    }
}

/** Snapshot on the session's IO dispatcher, using the physical link rather than the VPN. */
internal fun monitorIntervalMs(context: Context, cm: ConnectivityManager, network: Network): Long = try {
    val caps = cm.getNetworkCapabilities(network)
    @Suppress("DEPRECATION")
    val roaming = if (Build.VERSION.SDK_INT >= 28) {
        caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true &&
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING)
    } else {
        cm.getNetworkInfo(network)?.isRoaming == true
    }
    val power = context.getSystemService(PowerManager::class.java)
    val process = ActivityManager.RunningAppProcessInfo()
    ActivityManager.getMyMemoryState(process)
    // A null receiver queries the sticky snapshot without subscribing to broadcasts.
    val battery = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
    val status = battery?.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
    BatteryAwareScheduler(
        foreground = process.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND,
        interactive = power?.isInteractive == true,
        charging = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL,
        powerSave = power?.isPowerSaveMode == true,
        idle = power?.isDeviceIdleMode == true,
        thermalStatus = if (Build.VERSION.SDK_INT >= 29) power?.currentThermalStatus ?: 0 else 0,
        temperatureTenthsC = battery?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) ?: 0,
        metered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true,
        roaming = roaming,
    ).intervalMs()
} catch (_: RuntimeException) {
    // A failed system service query must not disconnect an otherwise verified VPN.
    600_000L
}
