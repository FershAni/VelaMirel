package app.velamirel.xraylab

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class TunnelOpenAdmissionTest {
    @Test fun delayedPreparationDoesNotOpenAtOrBeyondDeadline() = runBlocking {
        var now = 90L
        assertTrue(now < 100L) // Search iteration admitted before preparation.
        now = 100L
        for (elapsed in listOf(now, now + 1)) {
            val result = withAdmittedTunnel(
                { true }, { elapsed }, 100L, { "stale" }, { "timed out" },
                { fail("Native open after deadline"); 1 }, { fail("Unowned tunnel closed") },
                { "opened" },
            )
            assertEquals("timed out", result)
        }
    }

    @Test fun invalidatedOwnerCannotOpenAfterPreparation() = runBlocking {
        var current = true
        assertTrue(current)
        current = false
        assertEquals("stale", withAdmittedTunnel(
            { current }, { 90L }, 100L, { "stale" }, { "timed out" },
            { fail("Stale owner reached native open"); 1 }, { fail("Unowned tunnel closed") },
            { "opened" },
        ))
    }

    @Test fun admittedTunnelStillClosesExactlyOnceAfterItsBlock() = runBlocking {
        val events = mutableListOf<String>()
        val result = withAdmittedTunnel(
            { true }, { 99L }, 100L, { "stale" }, { "timed out" },
            { events.add("open"); 1 }, { events.add("close") },
        ) { events.add("run"); "opened" }
        assertEquals("opened", result)
        assertEquals(listOf("open", "run", "close"), events)
    }
}
