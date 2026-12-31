package app.velamirel.client.ui.screens

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StudioProbeStateTest {
    @Test
    fun lateCompletionAfterEditingDoesNotRestoreResult() {
        val probe = StudioProbeState<String>()
        val previous = probe.start()
        probe.reset()

        assertFalse(probe.complete(previous, "previous draft"))
        assertFalse(probe.finish(previous))
        assertNull(probe.result)
        assertFalse(probe.running)
    }

    @Test
    fun oldCompletionDoesNotStopOrReplaceTheCurrentTest() {
        val probe = StudioProbeState<String>()
        val previous = probe.start()
        probe.reset()
        val current = probe.start()

        assertFalse(probe.complete(previous, "previous draft"))
        assertFalse(probe.finish(previous))
        assertTrue(probe.running)
        assertTrue(probe.complete(current, "current draft"))
        assertTrue(probe.finish(current))
        assertEquals("current draft", probe.result)
    }

    @Test
    fun editingAlsoHidesAnAlreadyDisplayedResult() {
        val probe = StudioProbeState<String>()
        val current = probe.start()
        assertTrue(probe.complete(current, "current draft"))
        assertTrue(probe.finish(current))

        probe.reset()
        assertNull(probe.result)
    }
}
