package app.velamirel.client.vpn

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/** Re-read Android's physical link while the TV brings up Ethernet/DHCP. No traffic probes. */
internal class TvWakeRecovery {
    private var job: Job? = null

    @Synchronized
    fun cancel() {
        job?.cancel()
        job = null
    }

    @Synchronized
    fun start(
        scope: CoroutineScope,
        current: () -> Boolean,
        pause: suspend (Long) -> Unit = { delay(it) },
        rescan: suspend (WakeWindow) -> Unit,
    ) {
        if (job?.isActive == true) return // SCREEN_ON, USER_PRESENT and Doze exit may coincide.
        job = scope.launch {
            val window = WakeWindow()
            for (waitMs in listOf(0L, 2_000L, 6_000L)) {
                if (waitMs > 0) pause(waitMs)
                if (!isActive || !current()) break
                rescan(window)
            }
        }
    }

    internal class WakeWindow {
        private var stateSent = false
        private var handled = false

        fun next(changed: Boolean, validated: Boolean): Action {
            // The tracker's normal handover path owns a changed link, including MASQUE recovery.
            if (changed) handled = true
            if (!handled && validated) {
                handled = true
                stateSent = true
                return Action.WAKE
            }
            if (stateSent) return Action.NONE
            stateSent = true
            return Action.SCREEN_ONLY
        }
    }

    enum class Action { SCREEN_ONLY, WAKE, NONE }
}
