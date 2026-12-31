package app.velamirel.client.vpn

import android.content.Context

internal fun Context.countInstalledVpnApps(selectedPackages: Set<String>): Int =
    countAllowedVpnApps(selectedPackages, packageName) {
        packageManager.getApplicationInfo(it, 0)
    }

internal fun countAllowedVpnApps(
    selectedPackages: Set<String>,
    vpnPackage: String,
    acceptPackage: (String) -> Unit,
): Int = selectedPackages.count { packageName ->
    packageName != vpnPackage && runCatching { acceptPackage(packageName) }.isSuccess
}
