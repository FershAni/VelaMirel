package app.velamirel.client.ui.screens

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import app.velamirel.client.core.AutoSetupBackupSnapshot
import app.velamirel.client.core.AutoSetupProbePlan

/** Activity memory only. Neither the previous configuration nor the measured plan goes into a Bundle. */
internal class AutoSetupSession : ViewModel() {
    var backup by mutableStateOf<AutoSetupBackupSnapshot?>(null)
        private set
    var wantsProxy by mutableStateOf(true)
    private var appliedPlan: AutoSetupProbePlan? = null
    private var permissionPlan by mutableStateOf<AutoSetupProbePlan?>(null)
    val waitingForPermission get() = permissionPlan != null

    fun requestPermission(plan: AutoSetupProbePlan): Boolean {
        if (waitingForPermission || backup != null || plan.recommendedMode == null) return false
        permissionPlan = plan
        return true
    }

    fun consumePermission(granted: Boolean): AutoSetupProbePlan? {
        val pending = permissionPlan
        permissionPlan = null
        return pending.takeIf { granted }
    }

    suspend fun previewOrProbe(probe: suspend () -> AutoSetupProbePlan): AutoSetupProbePlan? =
        if (backup == null) permissionPlan ?: probe() else appliedPlan

    fun retain(plan: AutoSetupProbePlan, snapshot: AutoSetupBackupSnapshot) {
        appliedPlan = plan
        backup = snapshot
    }

    fun invalidatePreview() {
        permissionPlan = null
        appliedPlan = null
    }

    fun reset() {
        invalidatePreview()
        backup = null
        wantsProxy = true
    }
}

internal enum class AutoSetupProxyLaunch {
    RUNNING, WITH_VPN, OPTIONAL;

    fun requestStandalone(checked: Boolean): Boolean = this == OPTIONAL && checked
}

internal fun autoSetupProxyLaunch(
    tgRunning: Boolean,
    vpnActive: Boolean,
    tgSyncWithVpn: Boolean,
): AutoSetupProxyLaunch = when {
    tgRunning -> AutoSetupProxyLaunch.RUNNING
    !vpnActive && tgSyncWithVpn -> AutoSetupProxyLaunch.WITH_VPN
    else -> AutoSetupProxyLaunch.OPTIONAL
}
