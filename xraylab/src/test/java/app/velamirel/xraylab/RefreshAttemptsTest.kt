package app.velamirel.xraylab

import java.io.IOException
import java.io.InterruptedIOException
import java.net.SocketTimeoutException
import java.util.concurrent.CancellationException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class RefreshAttemptsTest {
    private val valid = parseSubscriptionReport(
        "vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls",
    )
    private val empty = parseSubscriptionReport("other://invalid.example")

    @Test fun firstSuccessReturnsImmediatelyWithSafeSummary() {
        val result = refreshAttempts({ true }, { error("unexpected wait") }) { valid }
        assertSame(valid, result.report)
        assertEquals("RefreshResult(attempts=1, profiles=1)", result.toString())
    }

    @Test fun retriesFullLoadAfterIoFailureAndEmptyImport() {
        val delays = mutableListOf<Long>()
        var calls = 0
        val result = refreshAttempts({ true }, { delays.add(it) }) {
            when (++calls) {
                1 -> throw IOException()
                2 -> empty
                else -> valid
            }
        }
        assertSame(valid, result.report)
        assertEquals(3, result.attempts)
        assertEquals(listOf(1_000L, 2_000L), delays)
    }

    @Test fun thirdEmptyImportRetainsOnlyRejectionDetails() {
        var calls = 0
        val result = refreshAttempts({ true }, {}) { calls++; empty }
        assertEquals(3, calls)
        assertSame(empty, result.report)
        assertTrue(empty.profiles.isEmpty())
    }

    @Test fun serverFailuresAndTimeoutsHaveThreeAttemptsAndOnlyTwoPauses() {
        val errors = listOf(RefreshRefused(503), SocketTimeoutException(), InterruptedIOException("timeout"))
        for (error in errors) {
            var calls = 0
            val delays = mutableListOf<Long>()
            val result = refreshAttempts({ true }, { delays.add(it) }) { calls++; throw error }
            assertEquals(3, calls)
            assertEquals(3, result.attempts)
            assertNull(result.report)
            assertEquals(listOf(1_000L, 2_000L), delays)
        }
    }

    @Test fun accessRefusedGoneAndRateLimitedDoNotRetry() {
        for (status in listOf(401, 403, 404, 410, 429)) {
            val result = refreshAttempts({ true }, { error("unexpected wait") }) { throw RefreshRefused(status) }
            assertEquals(RefreshResult(null, 1), result)
        }
    }

    @Test fun staleRevisionBeforeOrDuringRequestStopsEvenOnSuccessOrRefusal() {
        var current = false
        assertThrows(InterruptedIOException::class.java) {
            refreshAttempts({ current }, { error("unexpected wait") }) { error("unexpected load") }
        }
        for (failure in listOf(null, IOException(), RefreshRefused(403))) {
            current = true
            assertThrows(InterruptedIOException::class.java) {
                refreshAttempts({ current }, { error("unexpected wait") }) {
                    current = false
                    if (failure != null) throw failure
                    valid
                }
            }
        }
    }

    @Test fun invalidatedDuringPauseNeverStartsAnotherRequest() {
        var current = true
        var calls = 0
        assertThrows(InterruptedIOException::class.java) {
            refreshAttempts({ current }, { current = false }) { calls++; empty }
        }
        assertEquals(1, calls)
    }

    @Test fun cancellationAndInterruptedIoAreNotRetried() {
        assertThrows(CancellationException::class.java) {
            refreshAttempts({ true }, { error("unexpected wait") }) { throw CancellationException() }
        }
        assertThrows(InterruptedIOException::class.java) {
            refreshAttempts({ true }, { error("unexpected wait") }) { throw InterruptedIOException() }
        }
    }

    @Test fun interruptedPausePreservesFlagAndStopsNextRefresh() {
        try {
            assertThrows(InterruptedIOException::class.java) {
                refreshAttempts({ true }, { throw InterruptedException() }) { empty }
            }
            assertTrue(Thread.currentThread().isInterrupted)
            assertThrows(InterruptedIOException::class.java) {
                refreshAttempts({ true }, { error("unexpected wait") }) { error("unexpected load") }
            }
        } finally {
            Thread.interrupted()
        }
    }
}
