package app.velamirel.xraylab

import android.app.Activity
import android.net.VpnService
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.*
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle

/** The host owns navigation. The catalog, permission ticket and VPN stay in XrayLab. */
class XrayHub internal constructor(
    internal val vm: XrayViewModel,
    internal val active: Boolean,
    internal val runningServer: Profile?,
    internal val runningAuto: Boolean,
    internal val sourceFilter: MutableState<String?>,
    private val extended: Boolean,
    private val request: (Boolean, Boolean) -> Unit,
) {
    internal val editable get() = !active && !vm.busy && !vm.awaitingConsent && vm.loaded && !vm.unreadable
    internal val automatic get() = if (active) runningAuto else vm.homeAutomatic
    internal val selected get() = if (active) runningServer else vm.manualServer
    internal val count get() = vm.routing.run { apps.size + sites.size + forceXray.size }
    private fun needsRules(mixed: Boolean) = mixed && !vm.routing.enabled && vm.routing.apps.isEmpty() && vm.routing.sites.isEmpty()

    @Composable
    fun action(mixed: Boolean): String = stringResource(when {
        !vm.loaded -> R.string.hub_loading
        vm.unreadable -> R.string.hub_more
        vm.uniqueCount == 0 -> if (vm.sources.isEmpty()) R.string.xd_add else R.string.xd_manage
        needsRules(mixed) -> R.string.hub_new_rules
        !automatic && selected == null -> R.string.hub_server
        vm.permissionRetry && !vm.otherVpn -> R.string.xr_permission_retry
        automatic && extended -> R.string.xa_continue
        else -> R.string.hub_start
    })

    fun power(mixed: Boolean, add: () -> Unit, subscriptions: () -> Unit, servers: () -> Unit,
              routes: () -> Unit, manage: () -> Unit) {
        if (active || vm.busy || vm.awaitingConsent || !vm.loaded) return
        when {
            vm.unreadable -> manage()
            vm.uniqueCount == 0 -> if (vm.sources.isEmpty()) add() else subscriptions()
            needsRules(mixed) -> routes()
            !automatic && selected == null -> servers()
            else -> request(automatic, mixed)
        }
    }

    fun beforeImport() = vm.clearHubNotice()

    val blocked get() = vm.busy || vm.awaitingConsent || !vm.loaded
}

@Composable
fun rememberXrayHub(visible: Boolean, active: Boolean): XrayHub? {
    val activity = LocalActivity.current as? ComponentActivity ?: return null
    val vm = remember(activity, visible) {
        if (visible) ViewModelProvider(activity)[XrayViewModel::class.java] else null
    }
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        // A late permission result must never start a tunnel after the user leaves Xray.
        val result = ConsentResult.returned(visible, it.resultCode == Activity.RESULT_OK)
        ViewModelProvider(activity)[XrayViewModel::class.java].consent(result)
    }
    if (vm == null) return null
    LifecycleResumeEffect(vm, active) {
        vm.refreshNetwork()
        onPauseOrDispose { }
    }
    val auto by XrayEngine.auto.collectAsStateWithLifecycle()
    val current by XrayEngine.currentProfile.collectAsStateWithLifecycle()
    val automatic = auto.stage != AutoStage.IDLE
    val server = if (automatic) auto.profile else current
    val extended = vm.sameSessionCatalog && auto.stage == AutoStage.EXHAUSTED && auto.attempt < auto.total
    // Filtering the list must not narrow the catalog used by manual selection or auto-connect.
    val sourceFilter = remember(vm.finderCatalog) { mutableStateOf<String?>(null) }
    return XrayHub(vm, active, server, automatic, sourceFilter, extended) { useAuto, mixed ->
        vm.refreshNetwork()
        val rules = vm.routing.copy(enabled = mixed)
        val error = when {
            vm.otherVpn -> R.string.xr_other_vpn
            !useAuto && (vm.manualServer == null || vm.selected != vm.manualServer) -> R.string.hub_later
            rules != vm.routing && !vm.saveRouting(rules) -> R.string.xh_save_error
            !vm.requestConsent(useAuto, extended, rules) -> R.string.xr_not_started
            else -> 0
        }
        if (error == R.string.xr_other_vpn) Toast.makeText(activity, error, Toast.LENGTH_SHORT).show()
        else if (error != 0) vm.startFailure(error)
        else try {
            val intent = VpnService.prepare(activity)
            if (intent != null) consent.launch(intent) else vm.consent(ConsentResult.GRANTED)
        } catch (_: Exception) {
            vm.consent(ConsentResult.FAILED)
        }
    }
}
