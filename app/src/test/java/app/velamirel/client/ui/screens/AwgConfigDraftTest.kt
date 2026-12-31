package app.velamirel.client.ui.screens

import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import app.velamirel.client.warp.CustomAwgConfigParser
import app.velamirel.client.warp.CustomAwgImportOutcome
import app.velamirel.client.warp.CustomAwgSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class AwgConfigDraftTest {
    @Test
    fun utf8LimitIsInclusiveAndOversizeEditsKeepThePreviousText() {
        val draft = AwgConfigDraft()
        val limit = CustomAwgConfigParser.MAX_CONFIG_BYTES
        val full = "я".repeat(limit / 2)
        assertTrue(draft.edit(full))
        assertFalse(draft.edit(full + "a"))
        assertFalse(draft.edit("a".repeat(limit + 1)))
        assertEquals(full, draft.text)
        assertTrue(draft.edit("a".repeat(limit)))
    }

    @Test
    fun closingTwiceOrContinuingKeepsTheDraftUntilExplicitDiscard() {
        val draft = AwgConfigDraft()
        assertTrue(draft.requestClose())
        draft.edit("draft")
        assertFalse(draft.discard())
        assertFalse(draft.requestClose())
        assertTrue(draft.confirmDiscard)
        draft.edit("late edit")
        assertNull(draft.beginTextImport())
        assertFalse(draft.requestClose())
        assertFalse(draft.confirmDiscard)
        assertFalse(draft.requestClose())
        draft.keepEditing()
        assertEquals("draft", draft.text)
        assertFalse(draft.discard())
        assertFalse(draft.requestClose())
        assertTrue(draft.discard())
        assertFalse(draft.discard())
        assertEquals("", draft.text)
    }

    @Test
    fun discardedEditorRejectsLateFileSuccessAndErrorEvenAfterReopening() {
        val draft = AwgConfigDraft()
        draft.edit("draft")
        val first = draft.startRead()
        assertFalse(draft.beginPicker())
        assertFalse(draft.requestClose())
        assertTrue(draft.confirmDiscard)
        draft.keepEditing()
        assertEquals("draft", draft.text)
        assertFalse(draft.requestClose())
        assertTrue(draft.discard())
        assertEquals("", draft.text)
        assertFalse(draft.busy)
        val second = draft.startRead()
        assertFalse(draft.finishRead(first, null))
        assertFalse(draft.finishRead(first, "io"))
        assertNull(draft.outcome)
        assertTrue(draft.busy)
        assertTrue(draft.finishRead(second, null))
        assertFalse(draft.finishRead(second, null))
        assertTrue(draft.writing)
        assertFalse(draft.requestClose())
    }

    @Test
    fun closingAnEmptyEditorCancelsReadsAndIgnoresLatePickerResults() {
        val draft = AwgConfigDraft()
        assertTrue(draft.beginPicker())
        assertTrue(draft.requestClose())
        assertNull(draft.pickerResult(true))
        val pending = draft.startRead()
        assertTrue(draft.requestClose())
        assertFalse(draft.finishRead(pending, null))
        assertFalse(draft.busy)
    }

    @Test
    fun staleDiscardClickDoesNotCloseTheEditorOnceFileWriteStarts() {
        val draft = AwgConfigDraft()
        draft.edit("separate draft")
        val read = draft.startRead()
        assertFalse(draft.requestClose())
        assertTrue(draft.finishRead(read, null))
        assertFalse(draft.discard())
        assertFalse(draft.requestClose())
        assertNull(draft.beginTextImport())
        draft.finishWrite(CustomAwgImportOutcome.Success(CustomAwgSummary()))
        assertFalse(draft.busy)
        assertEquals("separate draft", draft.text)
        assertTrue(draft.discard())
        assertNull(draft.outcome)
    }

    @Test
    fun pendingAndFailedImportsPreserveInputAndSuccessfulRetryClearsIt() {
        val draft = AwgConfigDraft()
        draft.edit("  ")
        assertNull(draft.beginTextImport())
        draft.edit("profile")
        assertTrue(draft.beginPicker())
        assertNull(draft.pickerResult(false))
        val failedRead = draft.startRead()
        assertFalse(draft.finishRead(failedRead, "too_large"))
        assertEquals(CustomAwgImportOutcome.Error("too_large"), draft.outcome)
        assertEquals("profile", draft.beginTextImport())
        assertFalse(draft.requestClose())
        assertFalse(draft.confirmDiscard)
        assertNull(draft.beginTextImport())
        draft.edit("late IME input")
        draft.finishWrite(CustomAwgImportOutcome.Error("io"))
        assertEquals("profile", draft.text)
        assertEquals("profile", draft.beginTextImport())
        draft.finishWrite(CustomAwgImportOutcome.Success(CustomAwgSummary()))
        assertEquals("", draft.text)
        assertTrue(draft.requestClose())
    }

    @Test
    fun recreatedOwnerRetainsDraftInMemoryAndFinalDestructionClearsIt() {
        val store = ViewModelStore()
        fun recreate(): AwgConfigDraft {
            val owner = object : ViewModelStoreOwner {
                override val viewModelStore = store
            }
            return ViewModelProvider(owner)[AwgConfigDraft::class.java]
        }
        val editor = recreate()
        editor.edit("unsaved")
        val pending = editor.startRead()
        val recreated = recreate()
        assertSame(editor, recreated)
        assertEquals("unsaved", recreated.text)
        store.clear()
        assertEquals("", recreated.text)
        assertFalse(recreated.finishRead(pending, null))
        assertFalse(recreated.busy)
    }

    private fun AwgConfigDraft.startRead(): AwgConfigDraft.ReadAttempt {
        assertTrue(beginPicker())
        return checkNotNull(pickerResult(true))
    }
}
