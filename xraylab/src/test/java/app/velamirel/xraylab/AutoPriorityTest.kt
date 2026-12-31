package app.velamirel.xraylab

import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class AutoPriorityTest {
    private val a = Vless.parse(
        "vless://00000000-0000-4000-8000-000000000001@a.example:443?security=tls",
    ).single()
    private val b = a.copy(host = "b.example")
    private val c = a.copy(host = "c.example")
    private val groups = listOf(listOf(a, b), listOf(c, b))

    @Test fun routeHistoryStartsImmediatelyButTcpNeverConfirmsATunnel() = runBlocking {
        val path = CheckPath(1L, setOf("wifi"))
        val history = NetworkHistory { 5L }
        history.record(path, c, true, 1, 20)
        val preferred = history.order(path, groups, listOf(a))
        val search = CandidateSearch(groups, preferred, 2L, restricted = true)
        val priority = AutoPriority(search, preferred.first())
        assertEquals(c, priority.next())
        priority.report(c, QuickPing(1))
        priority.report(a, QuickPing(90))
        priority.report(b, QuickPing(20))
        priority.finish()
        assertEquals(b, priority.next())
        assertEquals(a, priority.next())
        assertNull(priority.next())
        assertNull(search.best())
    }

    @Test fun warmupReturnsTheFirstReachablePeerAndKeepsFailuresInReserve() = runBlocking {
        val priority = AutoPriority(CandidateSearch(groups, generation = 2, restricted = false), null)
        assertEquals(listOf(a, c, b), priority.profiles)
        val next = async(start = CoroutineStart.UNDISPATCHED) { priority.next() }
        assertFalse(next.isCompleted)
        priority.report(a, QuickPing(timeout = true))
        priority.report(b, QuickPing(22))
        assertEquals(b, next.await())
        priority.finish()
        assertEquals(c, priority.next())
        assertEquals(a, priority.next())
        assertEquals(0, priority.remaining)
    }

    @Test fun expandedSearchReopensTheEvidenceWindowAfterTwoMinutes() = runBlocking {
        var now = 0L
        val profiles = List(100) { a.copy(host = "host$it.example") }
        val search = CandidateSearch(listOf(profiles), generation = 1L, restricted = false,
            maxAttempts = Int.MAX_VALUE, monotonicMs = { now })
        val priority = AutoPriority(search, null)
        profiles.reversed().forEach { priority.report(it, QuickPing(1)) }
        priority.finish()
        profiles.forEach {
            now += 1_500L
            assertEquals(it, priority.next())
            assertTrue(search.record(it, 1L, success = it == profiles.last()))
        }
        assertEquals(profiles.last(), search.best())
        assertNull(priority.next())
    }

    @Test fun slowDnsLeavesTheProfileEligibleForTheFullPass() {
        val cursor = SearchContinuation { 100L }
        val path = CheckPath(1L, setOf("wifi"))
        val checked = setOf(0, 1, 2)
        cursor.save(5, path, checked, deferred = setOf(1))
        assertEquals(setOf(0, 2), cursor.resumeIndices(5, path, true))
        cursor.save(5, path, checked, deferred = checked)
        assertEquals(emptySet<Int>(), cursor.resumeIndices(5, path, true))
        assertNull(cursor.resumeIndices(5, path, false))
        assertNull(cursor.resumeIndices(5, CheckPath(2L, setOf("LTE")), true))
    }

    @Test fun cancellationInterruptsTheWarmupWait() = runBlocking {
        val priority = AutoPriority(CandidateSearch(groups, generation = 2, restricted = true), null)
        val waiting = async(start = CoroutineStart.UNDISPATCHED) { priority.next() }
        waiting.cancelAndJoin()
        assertTrue(waiting.isCancelled)
        assertEquals(3, priority.remaining)
        priority.finish()
    }
}
