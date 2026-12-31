package app.velamirel.client.ui.screens

import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import app.velamirel.client.core.AutoSetupBackupSnapshot
import app.velamirel.client.core.ProbeChannelStatus
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaAutoSetupEngine
import app.velamirel.client.settings.VelaTuningSettings
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoSetupSessionTest {
    private val saved = AutoSetupBackupSnapshot(
        previousTuning = VelaTuningSettings(),
        previousMode = TunnelRoutingMode.FULL_WARP_AWG,
        previousAutopilotEnabled = true,
        previousTgRunning = false,
        previousVpnRunning = false,
        startedTgProxy = true,
    )
    private val failed = ProbeChannelStatus(false, 0)
    private val checked = VelaAutoSetupEngine.computePlan(
        isMobile = false,
        youtubeDpi = ProbeChannelStatus(true, 50, domainsPassed = 2),
        discordDpi = failed, awg = failed, masqueH3 = failed, masqueH2 = failed, telegramDc = failed,
        runetOk = false, tuning = saved.previousTuning, link = ProbeLink(42, 3, ProbeTransport.WIFI),
    )

    @Test fun deniedVpnConsentLeavesThePlanUnappliedAndCanBeRetried() {
        val state = AutoSetupSession()
        assertTrue(state.requestPermission(checked))
        assertFalse(state.requestPermission(checked))
        assertNull(state.consumePermission(granted = false))
        assertNull(state.backup)
        assertFalse(state.waitingForPermission)
        assertTrue(state.requestPermission(checked))
        assertSame(checked, state.consumePermission(granted = true))
        assertNull(state.consumePermission(granted = true))
    }

    @Test fun lateApprovalCannotApplyAnInvalidatedPlan() = runBlocking {
        val state = AutoSetupSession()
        assertFalse(state.requestPermission(checked.copy(recommendedMode = null)))
        assertTrue(state.requestPermission(checked))
        assertSame(checked, state.previewOrProbe { error("Another plan cannot replace the original during consent") })
        state.invalidatePreview()
        assertNull(state.consumePermission(granted = true))
        assertTrue(state.requestPermission(checked))
        state.reset()
        assertNull(state.consumePermission(granted = true))
        state.retain(checked, saved)
        assertFalse(state.requestPermission(checked))
    }

    @Test fun incompleteChecksHaveDistinctExplanations() {
        val reasons = listOf("warp_pin_mismatch", "warp_auth_failed", "no_profile", "no_identity", "partial", "awg_stalled", "all_blocked")
        val labels = reasons.mapNotNull(::networkVerdict)
        assertEquals(reasons.size, labels.distinct().size)
        assertNull(networkVerdict("hybrid_all"))
    }

    @Test fun changingActivityKeepsUndoAndDoesNotRunAnotherProbe() = runBlocking {
        val store = ViewModelStore()
        fun newOwner() = object : ViewModelStoreOwner {
            override val viewModelStore = store
        }
        val first = ViewModelProvider(newOwner())[AutoSetupSession::class.java]
        first.retain(checked, saved)
        val recreated = ViewModelProvider(newOwner())[AutoSetupSession::class.java]
        assertSame(first, recreated)
        assertSame(saved, recreated.backup)
        assertSame(checked, recreated.previewOrProbe { error("Do not probe an applied plan") })
        recreated.invalidatePreview()
        assertNull(recreated.previewOrProbe { error("Invalidated measurements still have undo") })
        assertSame(saved, recreated.backup)
        store.clear()
        assertNull(ViewModelProvider(newOwner())[AutoSetupSession::class.java].backup)
    }

    @Test fun closingTheSheetDiscardsMeasurementsAndOldBackup() = runBlocking {
        val state = AutoSetupSession()
        state.wantsProxy = false
        state.retain(checked, saved)
        state.reset()
        assertNull(state.backup)
        assertTrue(state.wantsProxy)
        var probes = 0
        state.previewOrProbe { probes++; checked }
        assertEquals(1, probes)
    }

    @Test fun onlyRequestASeparateProxyWhenNothingElseWillStartIt() {
        for (running in listOf(true, false)) {
            for (vpn in listOf(true, false)) {
                for (sync in listOf(true, false)) {
                    val action = autoSetupProxyLaunch(running, vpn, sync)
                    assertEquals(!running && !vpn && sync, action == AutoSetupProxyLaunch.WITH_VPN)
                    assertEquals(!running && (vpn || !sync), action.requestStandalone(checked = true))
                    assertFalse(action.requestStandalone(checked = false))
                }
            }
        }
    }
}
