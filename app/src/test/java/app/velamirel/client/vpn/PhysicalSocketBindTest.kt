package app.velamirel.client.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class PhysicalSocketBindTest {
    @Test
    fun missingOrOlderNetworkDoesNotTouchTheSocket() {
        assertEquals(
            PhysicalSocketBind.NO_NETWORK,
            bindPhysicalSocket(4L, null, true, { error("protect") }, { error("bind") }, { true }),
        )
        assertEquals(
            PhysicalSocketBind.STALE,
            bindPhysicalSocket(4L, 3L, true, { error("protect") }, { error("bind") }, { true }),
        )
    }

    @Test
    fun protectionFailureRejectsButBindingFailureIsRetryable() {
        assertEquals(
            PhysicalSocketBind.REJECTED,
            bindPhysicalSocket(4L, 4L, true, { false }, { error("bind") }, { true }),
        )
        assertEquals(
            PhysicalSocketBind.BIND_FAILED,
            bindPhysicalSocket(4L, 4L, true, { true }, { false }, { true }),
        )
    }

    @Test
    fun networkRaceInvalidatesSuccessfulBind() {
        var current = true
        assertEquals(
            PhysicalSocketBind.STALE,
            bindPhysicalSocket(0L, 4L, true, { true }, { current = false; true }, { current }),
        )
        var protectionAttempted = false
        assertEquals(
            PhysicalSocketBind.BOUND,
            bindPhysicalSocket(4L, 4L, false, { protectionAttempted = true; false }, { true }, { true }),
        )
        assertEquals(true, protectionAttempted)
    }
}
