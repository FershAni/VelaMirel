package app.velamirel.xraylab

/** Test-only synthetic automatic session; never submits a service or native request. */
class HeldRecoveryUiFixture : AutoCloseable {
    private val gate = XrayEngine.sessions
    private val oldHealth = XrayEngine.health.value
    private val oldRechecks = XrayEngine.rechecks.value
    private val token = gate.beginAuto(revision = 173L, extended = false)
    val rechecks: Long get() = XrayEngine.rechecks.value

    init {
        check(gate.takeRequest(token) {} != null)
        check(gate.running(token))
        publish(total = 2)
        XrayEngine.markLive(LiveState.LIMITED)
    }

    fun publish(total: Int) {
        check(gate.publish(token, AutoProgress(
            AutoStage.EXHAUSTED, attempt = total, total = total, holdingRoute = true,
        )))
    }

    fun stop() {
        check(gate.requestStop())
        gate.finish(token, failed = false)
        XrayEngine.markLive(LiveState.IDLE)
    }

    override fun close() {
        gate.finish(token, failed = false)
        XrayEngine.markLive(oldHealth)
        XrayEngine.rechecks.value = oldRechecks
    }
}
