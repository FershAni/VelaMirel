package app.velamirel.xraylab

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.delay

@Composable
internal fun HybridCounters() {
    val source by hybridTraffic.collectAsStateWithLifecycle()
    val current = source ?: return
    // JNI only increments atomics. Redraw once per second while these rows are visible.
    val sample by produceState(initialValue = current.snapshot(), current) {
        while (true) {
            value = current.snapshot()
            delay(1_000)
        }
    }
    if (sample.first !== current) return
    val t = sample.second
    Hint(stringResource(R.string.hybrid_received, t[4], t[2], t[5], t[1]))
    Hint(stringResource(R.string.hybrid_reasons, t[6], t[7], t[8], t[9]))
    if (t[3] > 0) Hint(stringResource(R.string.hybrid_failures, t[3]))
}

private fun HybridTraffic.snapshot() = this to List(10) { get(it) }
