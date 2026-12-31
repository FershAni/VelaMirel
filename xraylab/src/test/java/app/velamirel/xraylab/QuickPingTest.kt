package app.velamirel.xraylab

import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test

class QuickPingTest {
    private val publicIp = InetAddress.getByAddress(byteArrayOf(1, 1, 1, 1))
    private fun profile(port: Int, type: String = "tcp") = Vless.parse(
        "vless://00000000-0000-4000-8000-000000000001@one.example:$port?security=tls&type=$type",
    ).single()

    @Test fun oneConnectPerEndpointButResultsForEveryDistinctProfile() = runBlocking {
        val tcp = profile(443)
        val ws = profile(443, "ws")
        val other = profile(8443)
        val caller = Thread.currentThread()
        val results = mutableListOf<Pair<Profile, QuickPing>>()
        val calls = AtomicInteger()
        runQuickPings(false, listOf(tcp, ws, tcp, other), null, { listOf(publicIp) },
            { ip, port, timeout ->
                calls.incrementAndGet()
                assertEquals(publicIp, ip)
                assertEquals(1500, timeout)
                if (port == 443) 20 else 40
            },
        ) { profile, ping ->
            assertSame(caller, Thread.currentThread())
            results += profile to ping
        }
        assertEquals(2, calls.get())
        assertEquals(3, results.size)
        assertEquals(mapOf(tcp to QuickPing(20), ws to QuickPing(20), other to QuickPing(40)), results.toMap())
    }

    @Test fun neverDialsMixedAnswersIncludingPrivateOrLoopback() = runBlocking {
        for (local in listOf(byteArrayOf(127, 0, 0, 1), byteArrayOf(10, 0, 0, 1))) {
            runQuickPings(false, listOf(profile(443)), null,
                { listOf(publicIp, InetAddress.getByAddress(local)) },
                { _, _, _ -> throw AssertionError("Unexpected connect") },
            ) { _, result -> assertEquals(QuickPing(), result) }
        }
    }

    @Test fun onlyTimeoutIsRetriedAndOnlyOnce() = runBlocking {
        for (timeout in listOf(true, false)) {
            val calls = AtomicInteger()
            runQuickPings(true, listOf(profile(443)), null, { listOf(publicIp) },
                { _, _, budget ->
                    assertEquals(2000, budget)
                    calls.incrementAndGet()
                    if (timeout) throw SocketTimeoutException() else throw java.net.ConnectException()
                },
            ) { _, result -> assertEquals(QuickPing(timeout = timeout), result) }
            assertEquals(if (timeout) 2 else 1, calls.get())
        }
    }

    @Test fun cancellationDuringDnsPublishesNothing() = runBlocking {
        val entered = CompletableDeferred<Unit>()
        val job = launch {
            runQuickPings(false, listOf(profile(443)), null,
                { entered.complete(Unit); awaitCancellation() },
                { _, _, _ -> throw AssertionError("Unexpected connect") },
            ) { _, _ -> throw AssertionError("Unexpected late result") }
        }
        withTimeout(3000) {
            entered.await()
            job.cancelAndJoin()
        }
    }
}
