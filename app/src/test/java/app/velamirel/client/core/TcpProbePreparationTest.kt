package app.velamirel.client.core

import java.io.IOException
import java.net.Socket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TcpProbePreparationTest {
    @Test fun descriptorExistsBeforeProtectionAndNetworkBinding() {
        val calls = mutableListOf<String>()
        Socket().use { socket ->
            assertTrue(NetworkModeProbe.prepareTcpProbe(socket, {
                assertTrue(it.isBound && it.localPort > 0)
                assertFalse(it.isConnected)
                calls.add("protect")
            }, {
                assertFalse(it.isConnected)
                calls.add("physical")
            }))
            assertEquals(listOf("protect", "physical"), calls)
            assertFalse(socket.isConnected)
        }
    }

    @Test fun failedProtectionOrBindingNeverOpensAConnection() {
        Socket().use { socket ->
            assertFalse(NetworkModeProbe.prepareTcpProbe(socket, { false }, { error("bind after failed protect") }))
            assertFalse(socket.isConnected)
            assertThrows(IOException::class.java) {
                NetworkModeProbe.prepareTcpProbe(socket, { true }, { throw IOException("network lost") })
            }
            assertFalse(socket.isConnected)
        }
    }
}
