package app.velamirel.client.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class SniSearchTest {
    private val names = listOf("first.example", "second.example")

    @Test fun emptyLibraryChecksAllFortyTwoPresetsInCatalogOrder() = runBlocking {
        val queue = SniSearch.candidates(SniLibrary(), isMobile = false)
        val checked = mutableListOf<String>()
        val steps = mutableListOf<Pair<Int, Int>>()
        val result = SniSearch.find(
            queue, { true }, { index, total -> steps += index to total },
            probe = { checked += it; null }, nowMs = { 0L },
        )
        assertNull(result)
        assertEquals(MasqueSni.russian + MasqueSni.foreign, checked)
        assertEquals((1..42).map { it to 42 }, steps)
    }

    @Test fun currentNetworkWinnerThenFavoritesThenRemainingCatalogOnly() {
        val library = SniLibrary(
            custom = setOf("home.example", "star.example", "private.example"),
            favorites = linkedSetOf("chatgpt.com", "removed.example", "star.example", "vk.com"),
            wifi = "home.example",
            mobile = "vk.com",
        )
        val tail = MasqueSni.presets - library.favorites
        assertEquals(
            listOf("home.example", "chatgpt.com", "star.example", "vk.com") + tail,
            SniSearch.candidates(library, isMobile = false),
        )
        assertEquals(
            listOf("vk.com", "chatgpt.com", "star.example") + tail,
            SniSearch.candidates(library, isMobile = true),
        )
    }

    @Test fun invalidNamesAndCanonicalDuplicatesDoNotCountAsAttempts() = runBlocking {
        val steps = mutableListOf<Pair<Int, Int>>()
        val checked = mutableListOf<String>()
        val result = SniSearch.find(
            listOf("", "https://first.example", " First.Example ", "first.example", "bad:443", "second.example"),
            { true }, { index, total -> steps += index to total },
            probe = { checked += it; null }, nowMs = { 0L },
        )
        assertNull(result)
        assertEquals(names, checked)
        assertEquals(listOf(1 to 2, 2 to 2), steps)
    }

    @Test fun firstConfirmedDnsWinsEvenWhenALaterAnswerWouldBeFaster() = runBlocking {
        val checked = mutableListOf<String>()
        val result = SniSearch.find(
            names + listOf("third.example", "last.example"), { true }, { _, _ -> },
            probe = {
                checked += it
                when (it) {
                    "first.example" -> null
                    "second.example" -> -1
                    "third.example" -> 91
                    else -> 1
                }
            },
            nowMs = { 0L },
        )
        assertEquals(SniMatch("third.example", 91), result)
        assertEquals(names + "third.example", checked)
    }

    @Test fun zeroMillisecondsIsAConfirmedAnswerBeforeTheDefaultDeadline() = runBlocking {
        var now = 500L
        val result = SniSearch.find(
            names, { true }, { _, _ -> },
            probe = { now += 44_999L; 0 }, nowMs = { now },
        )
        assertEquals(SniMatch(names.first(), 0), result)
    }

    @Test fun exhaustedBudgetSkipsAllProbesAndProgress() = runBlocking {
        for (budget in listOf(0L, -1L)) {
            assertNull(SniSearch.find(
                names, { true }, { _, _ -> error("Unexpected progress") },
                probe = { error("Unexpected probe") }, nowMs = { 0L }, budgetMs = budget,
            ))
        }
    }

    @Test fun deadlineIsSharedAndRejectsLateSuccess() = runBlocking {
        var now = 50L
        val checked = mutableListOf<String>()
        val result = SniSearch.find(
            names + "third.example", { true }, { _, _ -> },
            probe = {
                checked += it
                now += 10_000L
                if (checked.size == 1) null else 5
            },
            nowMs = { now }, budgetMs = 20_000L,
        )
        assertNull(result)
        assertEquals(names, checked)
    }

    @Test fun changedNetworkPreventsFirstProbe() {
        assertThrows(SniChanged::class.java) {
            runBlocking {
                SniSearch.find(
                    names, { false }, { _, _ -> error("Unexpected progress") },
                    probe = { error("Unexpected probe") },
                )
            }
        }
    }

    @Test fun handoverDuringSuspendedProbeRejectsItsAnswer() {
        val checked = mutableListOf<String>()
        assertThrows(SniChanged::class.java) {
            runBlocking {
                var current = true
                val answer = CompletableDeferred<Int>()
                launch {
                    current = false
                    answer.complete(15)
                }
                SniSearch.find(
                    names, { current }, { _, _ -> },
                    probe = { checked += it; answer.await() }, nowMs = { 0L },
                )
            }
        }
        assertEquals(names.take(1), checked)
    }

    @Test fun alreadyCancelledSearchDoesNotStartWork() = runBlocking {
        var attempted = false
        val job = launch {
            cancel()
            SniSearch.find(names, { true }, { _, _ -> attempted = true }, probe = { attempted = true; 7 })
        }
        job.join()
        assertTrue(job.isCancelled)
        assertFalse(attempted)
    }

    @Test fun cancelledSearchDiscardsLateAnswerEvenWhenProbeCannotStop() = runBlocking {
        val answer = CompletableDeferred<Int>()
        var returned = false
        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            SniSearch.find(
                names, { true }, { _, _ -> },
                probe = { withContext(NonCancellable) { answer.await() } }, nowMs = { 0L },
            )
            returned = true
        }
        assertTrue(job.isActive)
        job.cancel()
        answer.complete(4)
        job.join()
        assertTrue(job.isCancelled)
        assertFalse(returned)
    }

    @Test fun probeFailuresAndCancellationPropagateWithoutTryingAnotherName() = runBlocking {
        for (failure in listOf(IOException("offline"), CancellationException("cancelled"))) {
            val checked = mutableListOf<String>()
            val thrown = runCatching {
                SniSearch.find(
                    names, { true }, { _, _ -> },
                    probe = { checked += it; throw failure }, nowMs = { 0L },
                )
            }.exceptionOrNull()
            assertEquals(failure.javaClass, thrown?.javaClass)
            assertEquals(failure.message, thrown?.message)
            assertEquals(names.take(1), checked)
        }
    }
}
