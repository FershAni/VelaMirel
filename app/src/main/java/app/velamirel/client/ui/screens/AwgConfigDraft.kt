package app.velamirel.client.ui.screens

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import app.velamirel.client.warp.CustomAwgConfigParser
import app.velamirel.client.warp.CustomAwgImportOutcome

/** Main-thread owner. No saved state, Activity, or UI callbacks survive in the editor. */
class AwgConfigDraft : ViewModel() {
    class ReadAttempt internal constructor()
    private enum class Phase { IDLE, PICKING, READING, WRITING_TEXT, WRITING_FILE }
    private var phase by mutableStateOf(Phase.IDLE)
    private var pendingRead: ReadAttempt? = null
    val busy get() = phase != Phase.IDLE
    val writing get() = phase == Phase.WRITING_TEXT || phase == Phase.WRITING_FILE

    var text by mutableStateOf("")
        private set
    var confirmDiscard by mutableStateOf(false)
        private set
    var outcome by mutableStateOf<CustomAwgImportOutcome?>(null)
        private set
    var deleted by mutableStateOf(false)
        private set

    fun edit(candidate: String): Boolean {
        if (busy || confirmDiscard || candidate == text) return true
        val limit = CustomAwgConfigParser.MAX_CONFIG_BYTES
        if (candidate.length > limit || candidate.toByteArray(Charsets.UTF_8).size > limit) return false
        text = candidate
        return true
    }

    fun beginPicker(): Boolean {
        if (busy || confirmDiscard) return false
        phase = Phase.PICKING
        return true
    }

    fun pickerResult(hasFile: Boolean): ReadAttempt? {
        if (phase != Phase.PICKING) return null
        if (!hasFile) {
            phase = Phase.IDLE
            return null
        }
        phase = Phase.READING
        return ReadAttempt().also { pendingRead = it }
    }

    // Both success and failure must belong to this exact read before touching the editor.
    fun finishRead(attempt: ReadAttempt, error: String?): Boolean {
        if (pendingRead !== attempt) return false
        pendingRead = null
        if (error != null) {
            phase = Phase.IDLE
            outcome = CustomAwgImportOutcome.Error(error)
            return false
        }
        phase = Phase.WRITING_FILE
        return true
    }

    fun beginTextImport(): String? {
        if (busy || confirmDiscard || text.isBlank()) return null
        phase = Phase.WRITING_TEXT
        return text
    }

    fun finishWrite(result: CustomAwgImportOutcome) {
        if (!writing) return
        if (phase == Phase.WRITING_TEXT && result is CustomAwgImportOutcome.Success) text = ""
        outcome = result
        phase = Phase.IDLE
    }

    fun markDeleted() {
        outcome = null
        deleted = true
    }

    fun requestClose(): Boolean {
        if (writing) return false
        if (text.isBlank()) {
            clearEditor()
            return true
        }
        // A second Back cancels the prompt. Only the explicit discard button drops edits.
        confirmDiscard = !confirmDiscard
        return false
    }

    fun keepEditing() {
        confirmDiscard = false
    }

    fun discard(): Boolean {
        if (!confirmDiscard || writing) return false
        clearEditor()
        return true
    }

    private fun clearEditor() {
        pendingRead = null
        phase = Phase.IDLE
        text = ""
        confirmDiscard = false
        outcome = null
        deleted = false
    }

    override fun onCleared() = clearEditor()
}
