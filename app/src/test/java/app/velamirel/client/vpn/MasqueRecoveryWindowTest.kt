package app.velamirel.client.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class MasqueRecoveryWindowTest {
    private val window = MasqueRecoveryWindow()

    @Test fun briefConnectionsDoNotEraseTheRestartBudget() {
        for (i in 1..3) {
            val time = 10_000L * i
            window.record(time)
            window.connected(time + 100)
            window.interrupted()
            assertEquals(i, window.snapshot().attempts)
            assertEquals(time, window.snapshot().lastMs)
        }
    }

    @Test fun recoveryNeedsOneContinuousHealthyInterval() {
        window.record(100)
        window.connected(200)
        window.connected(19_900)
        window.interrupted()
        window.connected(20_200)
        window.connected(40_199)
        assertEquals(1, window.snapshot().attempts)
        window.connected(40_200)
        assertEquals(0, window.snapshot().attempts)
        assertEquals(0L, window.snapshot().lastMs)
    }

    @Test fun aNewNetworkStartsFresh() {
        window.record(100)
        window.connected(200)
        window.reset()
        assertEquals(0, window.snapshot().attempts)
        window.record(30_000)
        window.connected(31_000)
        assertEquals(1, window.snapshot().attempts)
    }
}
