package app.velamirel.client.ui.screens

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppFilterDraftTest {
    private val initial = AppFilterDraft(
        mode = "blacklist",
        bypassRu = true,
        selected = setOf("org.example.visible", "org.example.hidden"),
    )

    @Test
    fun clearedSelectionSurvivesRecreationEvenWithPreviousExclusions() {
        val cleared = initial.copy(selected = emptySet())
        val state = cleared.save()
        assertTrue(state.isNotEmpty())
        assertEquals(cleared, AppFilterDraft.restore(state))
    }

    @Test
    fun changingVisibleRowsAndModesRetainsHiddenPackagesWithoutMutatingSavedRules() {
        val edited = initial.withApp("org.example.visible", false)
            .copy(mode = "disable", bypassRu = false)
            .copy(mode = "whitelist")
            .withApp("org.example.new", true)
        assertEquals(setOf("org.example.hidden", "org.example.new"), edited.selected)
        assertEquals(edited, AppFilterDraft.restore(edited.save()))
        assertEquals(setOf("org.example.visible", "org.example.hidden"), initial.selected)
        assertEquals(initial, initial.withApp("org.example.visible", false).withApp("org.example.visible", true))
    }

    @Test
    fun delayedValidationCannotApplyAfterChangeCloseOrRetry() {
        val draft = initial.copy(mode = "whitelist")
        val attempt = AppFilterValidation(draft)
        assertTrue(attempt.isCurrent(attempt, draft))
        assertFalse(attempt.isCurrent(attempt, initial))
        assertFalse(attempt.isCurrent(attempt, draft.copy(selected = emptySet())))
        assertFalse(attempt.isCurrent(null, draft))
        assertFalse(attempt.isCurrent(AppFilterValidation(draft), draft))
    }
}
