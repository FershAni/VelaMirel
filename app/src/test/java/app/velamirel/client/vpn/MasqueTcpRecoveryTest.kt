package app.velamirel.client.vpn

import app.velamirel.client.core.MasqueStatusSnapshot
import app.velamirel.client.vpn.MasqueTcpRecovery.Action
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MasqueTcpRecoveryTest {
    private val policy = MasqueTcpRecovery()
    private val connected = MasqueStatusSnapshot(
        phase = "connected", transport = "http3", endpointFamily = "ipv4", txBytes = 100, rxBytes = 200,
    )
    private var signal = false
    private val bridge = MasqueDnsBridge { command ->
        when (command) {
            10 -> 42
            -5 -> (if (signal) 1 else 0).also { signal = false }
            -6 -> 0.also { signal = false }
            else -> error("Unexpected bridge command $command")
        }
    }.apply { start(10) }

    private fun poll(
        seconds: Int,
        status: MasqueStatusSnapshot = connected,
        stalled: Boolean = false,
        allowFallback: Boolean = true,
    ): Action {
        signal = stalled
        return policy.observe(seconds * 1_000L, status, bridge, allowFallback)
    }

    @Test
    fun firstSignalRecoversThenRequiresAnotherFreshSeriesForFallback() {
        assertEquals(Action.NONE, poll(0, stalled = true))
        assertFalse(signal)
        assertEquals(Action.RECOVER, poll(2, stalled = true))
        assertEquals(Action.NONE, poll(4, stalled = true))
        assertEquals(Action.NONE, poll(6))
        assertEquals(Action.NONE, poll(10))
        assertEquals(Action.FALLBACK, poll(14, stalled = true))
    }

    @Test
    fun secondIndependentSeriesSurvivesFirstRecoveryAndDnsTraffic() {
        poll(0)
        poll(2)
        poll(4)
        assertEquals(Action.RECOVER, poll(6, stalled = true))
        poll(8)
        assertEquals(Action.NONE, poll(10))
        // The bridge has already required six seconds of new multi-host TCP demand.
        // Bytes from unrelated DNS exchanges must not hide another failed series.
        assertEquals(Action.FALLBACK, poll(12, connected.copy(rxBytes = 1_000), stalled = true))
        assertFalse(signal)
    }

    @Test
    fun manualH3StaysOnH3AndLimitsRecoveryToTwoPerMinute() {
        poll(0, allowFallback = false)
        for (second in 6..78 step 6) {
            val expected = if (second in listOf(6, 12, 72, 78)) Action.RECOVER else Action.NONE
            assertEquals("at second $second", expected, poll(second, stalled = true, allowFallback = false))
            assertFalse(signal)
        }
        policy.clear()
        assertEquals(Action.NONE, poll(80, stalled = true, allowFallback = false))
        assertEquals(Action.RECOVER, poll(86, stalled = true, allowFallback = false))
        assertEquals(Action.RECOVER, poll(92, stalled = true, allowFallback = false))
    }

    @Test
    fun manualH3DoesNotCarryRecoveryLimitAcrossScreenOffGap() {
        poll(0, allowFallback = false)
        assertEquals(Action.RECOVER, poll(6, stalled = true, allowFallback = false))
        assertEquals(Action.RECOVER, poll(12, stalled = true, allowFallback = false))
        assertEquals(Action.NONE, poll(24, stalled = true, allowFallback = false))
        assertEquals(Action.RECOVER, poll(30, stalled = true, allowFallback = false))
        assertEquals(Action.RECOVER, poll(36, stalled = true, allowFallback = false))
    }

    @Test
    fun newNetworkAndScreenOffGapDiscardOldEvidenceAndPenalty() {
        poll(0)
        assertEquals(Action.RECOVER, poll(2, stalled = true))
        policy.clear()
        assertEquals(Action.NONE, poll(4, stalled = true))
        assertFalse(signal)
        poll(10)
        assertEquals(Action.RECOVER, poll(16, stalled = true))
        assertEquals(Action.NONE, poll(26, stalled = true))
        assertFalse(signal)
        poll(32)
        assertEquals(Action.RECOVER, poll(38, stalled = true))
    }

    @Test
    fun reconnectAndCounterChangesInvalidateQueuedSignals() {
        for (next in listOf(
            connected.copy(endpointFamily = "ipv6"), connected.copy(reconnectCount = 1),
            connected.copy(txBytes = 0), connected.copy(rxBytes = 0),
            connected.copy(phase = "connecting"), connected.copy(transport = "http2"),
        )) {
            policy.clear()
            poll(0)
            assertEquals(Action.NONE, poll(2, next, stalled = true))
            assertFalse(signal)
        }
    }

    @Test
    fun briefReconnectPreservesAttemptButRequiresNewEvidence() {
        for (phase in listOf("connecting", "reconnecting")) {
            policy.clear()
            poll(0)
            assertEquals(Action.RECOVER, poll(2, stalled = true))
            assertEquals(Action.NONE, poll(4, connected.copy(phase = phase), stalled = true))
            assertFalse(signal)
            val resumed = connected.copy(reconnectCount = 1)
            assertEquals(Action.NONE, poll(6, resumed, stalled = true))
            assertFalse(signal)
            poll(10, resumed)
            poll(14, resumed)
            assertEquals(Action.FALLBACK, poll(18, resumed, stalled = true))
        }
    }

    @Test
    fun expiredIncidentDoesNotPenalizeAnotherFailure() {
        poll(0)
        assertEquals(Action.RECOVER, poll(2, stalled = true))
        for (second in 4..64 step 2) assertEquals(Action.NONE, poll(second))
        assertEquals(Action.RECOVER, poll(66, stalled = true))
    }

    @Test
    fun inactiveBridgeSkipsNativeCommands() {
        val inactive = MasqueDnsBridge { error("Unavailable") }
        poll(0)
        assertEquals(Action.NONE, policy.observe(2_000, connected, inactive))
    }

    @Test
    fun lateBulkCountersDoNotReplayStartupOrScreenOffTraffic() {
        assertFalse(VelaVpnService.shouldTriggerMasqueH2Watchdog(60_000, 32_000, 0))
        val asleep = VelaVpnService.Companion.MasqueTrafficWindow(lastPollMs = 1_000)
        assertTrue(asleep.record(32_000, 0, 12_000, 0))
        assertEquals(0L, asleep.txBytes)
        val window = VelaVpnService.Companion.MasqueTrafficWindow()
        assertFalse(window.record(100, 100, 2_000, 0))
        assertTrue(window.record(31_000, 100, 12_000, 0))
        assertEquals(0L, window.txBytes)
        assertFalse(window.record(31_200, 200, 14_000, 0))
        assertEquals(200L, window.txBytes)
        assertEquals(100L, window.rxBytes)
        assertTrue(window.record(61_000, 200, 16_000, 1))
        assertEquals(0L, window.txBytes)
    }

    @Test
    fun bulkStallStreakClearsOnIdleSmallReplyOrCounterRollback() {
        for ((tx, rx) in listOf(100L to 200L, 5000L to 201L, 0L to 200L, 5000L to 0L)) {
            assertEquals(0 to false, VelaVpnService.evaluateMasqueH3MidSessionStall(100, 200, tx, rx, 2))
        }
    }
}
