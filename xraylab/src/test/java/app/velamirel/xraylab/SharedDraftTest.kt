package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class SharedDraftTest {
    private val action = "android.intent.action.SEND"

    @Test fun onlyPlainSingleSendReadsTheTextExtra() {
        for ((request, type) in listOf(
            "android.intent.action.VIEW" to "text/plain",
            "android.intent.action.SEND_MULTIPLE" to "text/plain",
            action to "text/html",
            action to null,
        )) {
            assertNull(sharedDraft(request, type) { error("Unexpected payload read") })
        }
    }

    @Test fun payloadMustBeNonblankAndWithinTheExistingDraftLimit() {
        val max = "x".repeat(8192)
        assertEquals(max, sharedDraft(action, "text/plain") { max })
        assertNull(sharedDraft(action, "text/plain") { " " + max })
        assertNull(sharedDraft(action, "text/plain") { " \n\t" })
        assertNull(sharedDraft(action, "text/plain") { null })
        assertNull(sharedDraft(action, "text/plain") { throw IllegalArgumentException() })
    }

    @Test fun acceptableTextStaysAnUnevaluatedEditableDraft() {
        val text = "  https://feed.example/subscription\n# example  "
        assertEquals(text, sharedDraft(action, "text/plain") { text })
    }

    @Test fun processHandoffIsBoundedExpiringAndConsumedExactlyOnce() {
        var time = 0L
        val handoff = SharedDraftHandoff { time }
        val evicted = handoff.offer("first")
        val kept = List(8) { handoff.offer("draft-$it") }
        assertNull(handoff.take(evicted))
        assertEquals("draft-0", handoff.take(kept.first()))
        assertNull(handoff.take(kept.first()))
        assertNull(handoff.take("unknown"))
        time = 30_000L
        assertNull(handoff.take(kept.last()))
        assertThrows(IllegalArgumentException::class.java) { handoff.offer("x".repeat(8193)) }
    }
}
