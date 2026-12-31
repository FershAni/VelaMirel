package app.velamirel.client.vpn

import app.velamirel.client.core.startupActions
import app.velamirel.client.settings.VelaTuningSettings
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.Job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.withTimeoutOrNull

/** A saved request allows a restart, but only a live VPN can own a proxy. */
internal fun shouldReviveVpn(
    proxyMode: Boolean,
    desired: Boolean,
    authorized: () -> Boolean,
): Boolean = !proxyMode && desired && authorized()

internal fun VelaTuningSettings.bootProxyActions(
    vpnActive: Boolean,
    socksRequested: Boolean,
    telegramRequested: Boolean,
) = startupActions(
    proxyMode = vpnMode == "proxy",
    autoConnect = autostartOnBoot,
    vpnActive = vpnActive,
    restoreSocks = socksRequested,
    restoreTelegram = tgAutostart || telegramRequested,
    syncTelegram = tgSyncWithVpn,
)

internal fun shouldStartTelegramWithVpn(syncTelegram: Boolean, telegramRequested: Boolean): Boolean =
    syncTelegram || telegramRequested

/** Recheck a queued start after acquiring the listener mutex. */
internal class ProxyStartGuard {
    private val stops = AtomicLong()
    fun snapshot(): Long = stops.get()
    fun stopped() { stops.incrementAndGet() }
    fun accepts(snapshot: Long, restoreOnly: Boolean, desired: () -> Boolean): Boolean =
        snapshot == stops.get() && (!restoreOnly || desired())
}

/** Both receiver dispatch and the foreground notification's Stop action run on Main. */
internal class BootProxyJobs {
    private val pending = mutableSetOf<Job>()

    suspend fun await(jobs: List<Job>, limitMs: Long = 7_000L): Boolean {
        pending.addAll(jobs)
        try {
            return withTimeoutOrNull(limitMs) {
                jobs.joinAll()
                true
            } ?: false
        } finally {
            jobs.forEach { job ->
                pending.remove(job)
                // In particular, do not let an old request waiting on a listener mutex run later.
                if (!job.isCompleted) job.cancel()
            }
        }
    }

    fun cancel() {
        pending.toList().forEach { it.cancel() }
    }
}
