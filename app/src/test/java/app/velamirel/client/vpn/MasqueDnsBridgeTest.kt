package app.velamirel.client.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MasqueDnsBridgeTest {
    @Test
    fun usesOriginalTunIfBridgeUnavailable() {
        val commands = mutableListOf<Int>()
        val bridge = MasqueDnsBridge { commands += it; -1 }
        assertEquals(42, bridge.start(42))
        bridge.networkChanged(online = false)
        bridge.networkChanged(online = true)
        assertFalse(bridge.failed())
        bridge.stop {}
        assertEquals(listOf(42), commands)
    }

    @Test
    fun releasesBorrowedDescriptorAfterNativeSessionAndCanStartNextTransport() {
        val commands = mutableListOf<Int>()
        var alive = 1
        val bridge = MasqueDnsBridge {
            commands += it
            if (it >= 0) 84 else alive
        }
        assertEquals(84, bridge.start(42))
        assertFalse(bridge.failed())
        bridge.networkChanged(online = false)
        bridge.networkChanged(online = true)
        alive = 0
        assertTrue(bridge.failed())
        bridge.stop { commands += 100 }
        assertFalse(bridge.active)
        assertEquals(listOf(42, -3, -4, -2, -3, 100, -1), commands)
        assertEquals(84, bridge.start(42))
        val result = runCatching { bridge.stop { error("native stop failed") } }
        assertTrue(result.isFailure)
        assertFalse(bridge.active)
        assertEquals(-1, commands.last())
    }
}
