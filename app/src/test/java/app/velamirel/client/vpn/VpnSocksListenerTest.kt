package app.velamirel.client.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnSocksListenerTest {
    private var nativePort = 0
    private var nextPort = 53000
    private var startResult = 0
    private var stops = 0
    private var reads = 0
    private val starts = mutableListOf<Boolean>()
    private val messages = mutableListOf<String>()
    private val listener = VpnSocksListener(
        readPort = { reads++; nativePort },
        start = { verbose ->
            starts += verbose
            if (startResult == 0) nativePort = nextPort
            startResult
        },
        close = { stops++; nativePort = 0 },
        log = { messages += it },
    )

    @Test fun warmApplyAndHandoverReadTheRealPortWithoutRestartingAHealthyListener() {
        listener.configure(0, verbose = false)
        assertEquals(53000, listener.port)
        nativePort = 53001
        listener.configure(0, verbose = false)
        assertEquals(53001, listener.port)
        nativePort = 53002
        assertEquals(53002, listener.verify())
        assertEquals(listOf(false), starts)
        assertEquals(0, stops)
    }

    @Test fun heartbeatReloadsOnlyWhenTheEffectivePortChanges() {
        val reloads = mutableListOf<Int>()
        listener.configure(0, verbose = true)
        listener.checkForChanges { reloads += it }
        nativePort = 53003
        listener.checkForChanges { reloads += it }
        nativePort = 0
        nextPort = 53004
        listener.checkForChanges { reloads += it }
        listener.checkForChanges { reloads += it }
        assertEquals(listOf(53003, 53004), reloads)
        assertEquals(listOf(true, true), starts)
    }

    @Test fun failedRebindWithdrawsTheOldRouteAndCanRecoverOnTheNextHeartbeat() {
        val reloads = mutableListOf<Int>()
        listener.configure(0, verbose = false)
        nativePort = 0
        startResult = -3
        listener.checkForChanges { reloads += it }
        assertEquals(0, listener.port)
        listener.checkForChanges { reloads += it }
        startResult = 0
        nextPort = 53444
        listener.checkForChanges { reloads += it }
        assertEquals(listOf(0, 53444), reloads)
        assertTrue(messages.any { "rc=-3" in it })
    }

    @Test fun failedConfigurationAndStopCannotResurrectAnOldListener() {
        listener.configure(0, verbose = false)
        listener.configure(-101, verbose = false)
        assertEquals(0, listener.port)
        assertEquals(1, stops)
        assertTrue(messages.any { "rc=-101" in it })
        val before = reads
        listener.checkForChanges { error("no configured route") }
        assertEquals(before, reads)
        listener.configure(0, verbose = true)
        listener.stop()
        listener.stop()
        assertEquals(2, stops)
        assertEquals(0, listener.verify())
        assertEquals(listOf(false, true), starts)
        nativePort = 53333 // Native state can outlive a controller that did not publish the port.
        listener.configure(-101, verbose = false)
        assertEquals(3, stops)
        assertEquals(0, nativePort)
    }

    @Test fun successfulStartWithoutAUsablePortIsNotPublished() {
        for (port in listOf(0, -1, 65536)) {
            nextPort = port
            listener.configure(0, verbose = false)
            assertEquals(0, listener.port)
        }
        assertEquals(3, stops)
        assertTrue(messages.any { "missing port" in it })
    }

    @Test fun onlyChangingTheStartupFlagReopensAHealthyListener() {
        listener.configure(0, verbose = false)
        listener.configure(0, verbose = false)
        listener.configure(0, verbose = true)
        assertEquals(listOf(false, true), starts)
        assertEquals(1, stops)
    }
}
