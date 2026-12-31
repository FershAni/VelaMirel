package app.velamirel.xraylab

import androidx.activity.ComponentActivity
import androidx.lifecycle.ViewModelProvider

/** Opt-in test seam: real ViewModel admission, with a synthetic owner and no service. */
class ActiveDiagnosticFixture(owner: ComponentActivity) {
    private val vm: XrayViewModel
    init {
        installHubFixture(owner)
        vm = ViewModelProvider(owner)[XrayViewModel::class.java]
    }

    val ready get() = vm.loaded && vm.uniqueCount == 6

    fun request() = vm.requestConsent(automatic = true, extended = false)
    fun approve() = vm.consent(ConsentResult.GRANTED)
    fun deny() = vm.consent(ConsentResult.DENIED)
    val awaiting get() = vm.awaitingConsent

    fun verify() {
        val gate = XrayEngine.sessions
        check(ready && gate.state.value == LabState.IDLE)
        check(vm.requestConsent(automatic = true, extended = true))
        check(vm.awaitingConsent)
        vm.consent(ConsentResult.DENIED)
        check(!vm.awaitingConsent && vm.message == ConsentResult.DENIED.message)
        check(vm.requestConsent(automatic = true, extended = true))
        vm.consent(ConsentResult.returned(visible = false, allowed = false))
        check(!vm.awaitingConsent && gate.state.value == LabState.IDLE)

        val profile = vm.profiles.first()
        val previousHealth = XrayEngine.health.value
        val previousRechecks = XrayEngine.rechecks.value
        var cancellations = 0
        val token = gate.begin(profile, revision = 156L)
        try {
            check(gate.takeRequest(token) { cancellations++ }?.profile === profile)
            check(!vm.requestConsent(automatic = true, extended = true))
            check(gate.running(token))
            val progress = AutoProgress(AutoStage.CONNECTED, profile = profile)
            check(gate.publish(token, progress))
            XrayEngine.markLive(LiveState.VERIFIED)

            check(!vm.requestConsent(automatic = true, extended = true))
            // A stale approval after abandon/refusal has no eligible ticket to start a service.
            check(!vm.awaitingConsent)
            vm.consent(ConsentResult.returned(visible = true, allowed = true))
            check(cancellations == 0 && XrayEngine.rechecks.value == previousRechecks)
            vm.recheckVPN()
            check(XrayEngine.rechecks.value == previousRechecks + 1)
            check(gate.state.value == LabState.RUNNING && gate.sourceRevision == 156L)
            check(gate.currentProfile.value === profile && gate.auto.value == progress)
            check(gate.publish(token, progress))
            check(cancellations == 0)
        } finally {
            gate.finish(token, failed = false)
            XrayEngine.markLive(previousHealth)
            XrayEngine.rechecks.value = previousRechecks
        }
    }
}
