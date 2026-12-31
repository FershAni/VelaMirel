package app.velamirel.client.tg

import android.content.Intent
import android.net.NetworkCapabilities
import android.os.PowerManager
import app.velamirel.client.core.MirrlyListenPorts
import app.velamirel.client.core.proxyScreenPolicy
import app.velamirel.client.core.staleProxyScreenOff
import app.velamirel.client.core.validatedProxyCapabilities
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TelegramListenerRecoveryTest {
    private val listener = TelegramProxyState(running = true, listenPort = 1082)

    @Test
    fun dozeMaintenanceAndScreenOffNeverWakeOrProbeTheListener() {
        val idle = PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED
        val asleep = listOf(
            proxyScreenPolicy(idle, interactive = false, inDoze = false, powerSave = false),
            proxyScreenPolicy(idle, interactive = true, inDoze = true, powerSave = false),
            proxyScreenPolicy(Intent.ACTION_SCREEN_OFF, interactive = false, inDoze = false, powerSave = false),
            proxyScreenPolicy(Intent.ACTION_SCREEN_ON, interactive = false, inDoze = false, powerSave = false),
        )
        for (policy in asleep) {
            assertFalse(policy.screenOn)
            assertFalse(policy.wake)
            assertFalse(policy.shouldCheckListener(vpnRunning = false))
            assertFalse(policy.shouldCheckListener(vpnRunning = true))
        }
        assertFalse(asleep.first().powerSave)
        assertTrue(asleep[1].powerSave)
    }

    @Test
    fun delayedScreenOffAfterWakeCannotOverwriteTheInteractiveState() {
        val dispatchOrder = listOf(Intent.ACTION_SCREEN_ON, Intent.ACTION_SCREEN_OFF)
        val delivered = dispatchOrder.filterNot { staleProxyScreenOff(it, interactive = true) }
        assertEquals(listOf(Intent.ACTION_SCREEN_ON), delivered)
        assertFalse(staleProxyScreenOff(Intent.ACTION_SCREEN_OFF, interactive = false))
        assertFalse(staleProxyScreenOff(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED, interactive = true))
    }

    @Test
    fun interactiveWakeChecksListenerEvenWhenVpnOwnsPowerNotifications() {
        for (action in listOf(
            Intent.ACTION_SCREEN_ON, Intent.ACTION_USER_PRESENT, PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED,
        )) {
            val policy = proxyScreenPolicy(action, interactive = true, inDoze = false, powerSave = true)
            assertTrue(policy.screenOn && policy.wake && policy.powerSave)
            assertTrue(policy.shouldCheckListener(vpnRunning = false))
            assertTrue(policy.shouldCheckListener(vpnRunning = true))
        }
        val change = proxyScreenPolicy(
            PowerManager.ACTION_POWER_SAVE_MODE_CHANGED, interactive = true, inDoze = false, powerSave = false,
        )
        assertTrue(change.screenOn)
        assertFalse(change.wake)
        assertTrue(change.shouldCheckListener(vpnRunning = false))
        assertFalse(change.shouldCheckListener(vpnRunning = true))
    }

    @Test
    fun onlyAValidatedPhysicalInternetLinkAllowsWarmup() {
        val ready = setOf(
            NetworkCapabilities.NET_CAPABILITY_INTERNET,
            NetworkCapabilities.NET_CAPABILITY_NOT_VPN,
            NetworkCapabilities.NET_CAPABILITY_VALIDATED,
        )
        assertTrue(validatedProxyCapabilities(ready::contains))
        for (missing in ready) {
            assertFalse(validatedProxyCapabilities((ready - missing)::contains))
        }
    }

    @Test
    fun lateRecoveryAfterStopDoesNotProbeOrRestart() {
        for (state in listOf(listener, TelegramProxyState())) {
            assertEquals(
                TelegramListenerAction.SKIP,
                state.listenerAction(false, { error("stopped") }, { error("stopped") }),
            )
        }
    }

    @Test
    fun lostOrReplacedPortIsNotHealthyEvenIfEngineIsAlive() {
        for (port in listOf(0, -1, 1443, 65536)) {
            assertEquals(
                TelegramListenerAction.RESTART,
                listener.listenerAction(true, { port }, { error("unrelated stats") }),
            )
        }
    }

    @Test
    fun processRestartCannotReuseAnUnpublishedListener() {
        for (state in listOf(TelegramProxyState(), listener.copy(listenPort = 0))) {
            assertEquals(
                TelegramListenerAction.RESTART,
                state.listenerAction(true, { error("missing state") }, { error("missing state") }),
            )
        }
    }

    @Test
    fun samePortRequiresLiveStatsAndPreservesAHealthyReserve() {
        assertEquals(TelegramListenerAction.RESTART, listener.listenerAction(true, { 1082 }, { "" }))
        assertEquals(TelegramListenerAction.RESTART, listener.listenerAction(true, { 1082 }, { "  " }))
        assertEquals(TelegramListenerAction.KEEP, listener.listenerAction(true, { 1082 }, { "{}" }))
    }

    @Test
    fun failedConfigurationClosesOnlyThePublishedOrReplacedMtprotoListener() {
        for (port in listOf(1082, 1443)) {
            var stops = 0
            val failed = failedTelegramTransport(MirrlyListenPorts(port, 52000), httpPort80 = false) { stops++ }
            assertEquals(1, stops)
            assertEquals(TelegramProxyState(httpPort80 = false, lastError = "engine_start"), failed)
        }
        val socksOnly = failedTelegramTransport(MirrlyListenPorts(0, 52000), httpPort80 = true) {
            error("SOCKS alone must not trigger listener teardown")
        }
        assertEquals(TelegramProxyState(lastError = "engine_start"), socksOnly)
    }

    @Test
    fun failedConfigurationDuringRotationAllowsRestartWithPreviousKey() = runBlocking {
        var stored = "old"
        var state = listener.copy(secret = stored)
        val attempts = mutableListOf<String>()
        val result = rotateProxyKey(
            previous = stored, next = "new", running = true,
            persist = { stored = it; true },
            restart = { expected ->
                attempts += stored
                state = if (stored == "new") {
                    failedTelegramTransport(MirrlyListenPorts(0, 52000), httpPort80 = true) {
                        error("rotation already stopped MTProto")
                    }
                } else listener.copy(secret = stored)
                state.running && state.secret == expected
            },
        )
        assertEquals(RotationResult.RESTORED, result)
        assertEquals(listOf("new", "old"), attempts)
        assertEquals(listener.copy(secret = "old"), state)
    }
}
