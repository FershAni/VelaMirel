package app.velamirel.client.ui.screens

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/** Owns the editor result on the main thread, including results from non-cooperative tests. */
internal class StudioProbeState<T> {
    private var revision = 0L

    var result by mutableStateOf<T?>(null)
        private set
    var running by mutableStateOf(false)
        private set

    fun reset() {
        revision += 1
        result = null
        running = false
    }

    fun start(): Long {
        reset()
        running = true
        return revision
    }

    fun complete(run: Long, result: T?): Boolean {
        if (run != revision || !running) return false
        this.result = result
        return true
    }

    fun finish(run: Long): Boolean {
        if (run != revision) return false
        running = false
        return true
    }
}
