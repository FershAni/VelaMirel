package app.velamirel.client.ui.screens

import androidx.compose.runtime.saveable.SaverScope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StudioDraftsTest {
    @Test
    fun tappingActiveSlotDoesNotResetInputOrRequestProbeReset() {
        val drafts = StudioDrafts(false, "Home", "saved", "SIM", "mobile")
        drafts.args.value = "unsaved"
        assertFalse(drafts.select(false))
        assertEquals("unsaved", drafts.args.value)

        assertTrue(drafts.select(true))
        assertEquals("mobile", drafts.args.value)
        drafts.name.value = "Edited SIM"
        assertFalse(drafts.select(true))
        assertEquals("Edited SIM", drafts.name.value)
        assertTrue(drafts.select(false))
        assertEquals("Home", drafts.name.value)
        assertEquals("unsaved", drafts.args.value)
    }

    @Test
    fun recreationKeepsBothInputsIncludingAnIntentionallyClearedDraft() {
        val drafts = StudioDrafts(false, "Wi-Fi", "saved", "SIM", "mobile")
        drafts.name.value = "New name"
        drafts.args.value = ""
        drafts.select(true)
        drafts.args.value = "unsaved SIM"
        val scope = object : SaverScope {
            override fun canBeSaved(value: Any) = value is Boolean || value is String
        }
        val saved = with(StudioDrafts.saver) { checkNotNull(scope.save(drafts)) }
        val restored = checkNotNull(StudioDrafts.saver.restore(saved))
        assertTrue(restored.editingMobile)
        assertEquals("unsaved SIM", restored.args.value)
        restored.select(false)
        assertEquals("New name", restored.name.value)
        assertEquals("", restored.args.value)
    }
}
