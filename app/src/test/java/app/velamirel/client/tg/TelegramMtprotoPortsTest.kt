package app.velamirel.client.tg

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class TelegramMtprotoPortsTest {
    @Test
    fun usesDefaultPortAndReservesWhenNoListenerWasConfirmed() {
        val expected = listOf(1443, 1082, 1444, 1445)
        assertEquals(expected, telegramMtprotoCandidates(0))
        assertEquals(expected, telegramMtprotoCandidates(65_536))
        assertEquals(expected, telegramMtprotoCandidates(1443))
    }

    @Test
    fun prefersPreviouslyConfirmedReserveWithoutRetryingItTwice() {
        assertEquals(listOf(1082, 1443, 1444, 1445), telegramMtprotoCandidates(1082))
        assertEquals(listOf(23000, 1443, 1082, 1444, 1445), telegramMtprotoCandidates(23000))
    }

    @Test
    fun linksCoverEveryCandidateOnlyWhileProxyIsRunning() {
        val running = TelegramProxyState(running = true, listenPort = 1082, secret = "test")
        val expected = listOf(1082, 1443, 1444, 1445)
        expected.forEach { port ->
            assertEquals("tg://proxy?server=127.0.0.1&port=$port&secret=test", running.proxyLinkForPort(port))
        }
        assertEquals(running.proxyLinkForPort(1082), running.proxyLinkForPort())
        assertNull(running.proxyLinkForPort(8080))
        assertNull(running.copy(running = false).proxyLinkForPort(1443))
        assertNull(running.copy(secret = "").proxyLinkForPort(1443))
    }
}
