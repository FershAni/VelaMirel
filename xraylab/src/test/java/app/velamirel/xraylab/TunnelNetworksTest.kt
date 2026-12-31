package app.velamirel.xraylab

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.UnknownHostException

class TunnelNetworksTest {
    private val wifi = TunnelNetworks.Link(TunnelNetworks.Transport.WIFI, true, setOf("wlan", "v4"))
    private val cell = TunnelNetworks.Link(TunnelNetworks.Transport.CELLULAR, true, setOf("rmnet", "v6"))
    private val server = InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8))
    private val local = InetAddress.getByAddress(byteArrayOf(10, 0, 0, 1))

    private fun scenario(block: suspend CoroutineScope.() -> Unit) = runBlocking {
        withTimeout(5_000) { block() }
    }

    @Test fun sameNetworkHandleAfterLossCannotReusePhysicalMeasurements() = scenario {
        val links = TunnelNetworks<Int>()
        links.update(11, wifi)
        val current = checkNotNull(links.pinInitial(11))
        assertTrue(current())
        links.update(11, null)
        links.update(11, wifi)
        assertFalse(current())
        assertTrue(checkNotNull(links.pinInitial(11))())
    }

    @Test fun translatedServerRequiresTheReportedPrefixAndEveryDestinationMustBePublic() = scenario {
        val prefix = InetAddress.getByName("64:ff9b::")
        val public = InetAddress.getByName("64:ff9b::808:808")
        val privateHost = InetAddress.getByName("64:ff9b::a00:1")
        assertThrows(IllegalArgumentException::class.java) { publicServer(listOf(public)) }
        assertThrows(IllegalArgumentException::class.java) { publicServer(listOf(public, privateHost), prefix) }
        assertEquals(public.hostAddress, awaitPublicServer(nat64 = prefix) { listOf(public) })
    }

    @Test fun prefersValidatedLinksAndJoinsThePreviousMonitorBeforeOpening() = scenario {
        val links = TunnelNetworks<Int>()
        val events = Channel<String>(Channel.UNLIMITED)
        val session = launch {
            links.follow { network, current ->
                if (network == null) {
                    events.send("offline")
                    return@follow
                }
                events.send("open $network")
                try {
                    awaitCancellation()
                } finally {
                    assertFalse(current())
                    withContext(NonCancellable) {
                        delay(1)
                        events.send("close $network")
                    }
                }
            }
        }
        assertEquals("offline", events.receive())
        links.update(1, cell.copy(validated = false))
        assertEquals("open 1", events.receive())
        links.update(1, cell)
        links.update(2, wifi.copy(validated = false))
        links.update(2, wifi)
        assertEquals("close 1", events.receive())
        assertEquals("open 2", events.receive())
        links.update(2, null)
        assertEquals("close 2", events.receive())
        assertEquals("open 1", events.receive())
        links.update(1, null)
        assertEquals("close 1", events.receive())
        assertEquals("offline", events.receive())
        links.update(2, wifi)
        assertEquals("open 2", events.receive())
        session.cancelAndJoin()
        assertEquals("close 2", events.receive())
    }

    @Test fun sameHandleInvalidatesStaleBindsEvenOnConflatedLossAndRecovery() = scenario {
        val links = TunnelNetworks<Int>()
        val guards = Channel<() -> Boolean>(Channel.UNLIMITED)
        links.update(1, wifi)
        val session = launch {
            links.follow { _, current ->
                guards.send(current)
                awaitCancellation()
            }
        }
        val first = guards.receive()
        links.update(1, wifi.copy(path = setOf("v4", "wlan")))
        links.update(2, cell)
        assertTrue(first())
        links.update(2, null)
        links.update(1, null)
        links.update(1, wifi)
        assertFalse(first())
        val second = guards.receive()
        assertTrue(second())
        links.update(1, wifi.copy(path = setOf("wlan", "v6")))
        assertFalse(second())
        val third = guards.receive()
        assertTrue(third())
        session.cancelAndJoin()
        assertFalse(third())
    }

    @Test fun onlyValidationChangesOnTheSelectedPathRecheckWithoutReopening() = scenario {
        var checks = 0
        val links = TunnelNetworks<Int> { checks++ }
        val guards = Channel<() -> Boolean>(Channel.UNLIMITED)
        links.update(1, wifi)
        val session = launch {
            links.follow { _, current ->
                guards.send(current)
                awaitCancellation()
            }
        }
        val guard = guards.receive()
        links.update(2, cell)
        links.update(2, cell.copy(validated = false))
        assertEquals(0, checks)
        links.update(1, wifi.copy(validated = false))
        links.update(1, wifi.copy(validated = false))
        assertEquals(1, checks)
        links.update(1, wifi)
        assertEquals(2, checks)
        assertTrue(guard())
        links.update(2, cell)
        links.update(1, wifi.copy(validated = false))
        assertFalse(guard())
        assertEquals(2, checks)
        session.cancelAndJoin()
    }

    @Test fun handoverAndStopInterruptPendingDnsWithoutWaitingForItsDeadline() = scenario {
        val links = TunnelNetworks<Int>()
        val events = Channel<String>(Channel.UNLIMITED)
        links.update(1, wifi)
        val session = launch {
            links.follow { network, _ ->
                awaitPublicServer {
                    events.send("lookup $network")
                    try {
                        awaitCancellation()
                    } finally {
                        events.trySend("cancel $network")
                    }
                }
                error("A cancelled lookup was used")
            }
        }
        assertEquals("lookup 1", events.receive())
        links.update(2, cell)
        links.update(1, null)
        assertEquals("cancel 1", events.receive())
        assertEquals("lookup 2", events.receive())
        session.cancelAndJoin()
        assertEquals("cancel 2", events.receive())
    }

    @Test fun rejectsEveryMixedDnsAnswerAndRetriesTimeoutsAndTemporaryFailures() = scenario {
        assertThrows(IllegalArgumentException::class.java) { publicServer(listOf(server, local)) }
        var attempts = 0
        val selected = awaitPublicServer(timeoutMs = 50, retryMs = 1) {
            when (++attempts) {
                1 -> awaitCancellation()
                2 -> throw UnknownHostException()
                3 -> emptyList()
                4 -> listOf(server, local)
                else -> listOf(server)
            }
        }
        assertEquals(5, attempts)
        assertEquals("8.8.8.8", selected)
    }
}
