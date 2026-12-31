package app.velamirel.client.ui.screens

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.NetworkInfo
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Rule
import app.velamirel.xraylab.CatalogDiagnosticEntryFixture
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowNetworkCapabilities
import org.robolectric.shadows.ShadowNetworkInfo

@Suppress("DEPRECATION")
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "en-rUS")
class CatalogDiagnosticEntryTest {
    @get:Rule val compose = createEmptyComposeRule()
    @Test fun explicitCatalogCheckCanFinishOrCancelWithoutReleasingBeforeFakeProbeDrains() {
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        try {
            val owner = controller.get()
            setPhysicalNetwork(owner)
            CatalogDiagnosticEntryFixture(owner).use { fixture ->
                await("fixture ready") { fixture.ready }
                assertEquals(0, fixture.calls)
                fixture.start()
                await("completed checks") { fixture.phase == "COMPLETE" }
                assertEquals(2, fixture.calls)
                assertEquals(2, fixture.attempted)
                assertEquals(2, fixture.exchanges)

                fixture.blockProbe()
                fixture.start()
                await("fake probe entered") { fixture.calls == 3 && fixture.phase == "RUNNING" }
                assertTrue(fixture.refuseCompetingConsent())
                fixture.cancel()
                assertEquals("STOPPING", fixture.phase)
                assertTrue(fixture.refuseCompetingConsent())
                fixture.releaseProbe()
                await("cancelled after fake probe drained") { fixture.phase == "CANCELLED" }
                assertEquals(3, fixture.calls)
                assertEquals(0, fixture.exchanges)
                assertTrue(fixture.verifyConsentReleased())
                assertTrue(fixture.unchanged())
                assertNull(shadowOf(owner.application).nextStartedService)
            }
        } finally {
            controller.pause().stop().destroy()
        }
    }

    @Test fun leavingSharedPanelCancelsWhileTheProbeDrains() {
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        try {
            val owner = controller.get()
            setPhysicalNetwork(owner)
            CatalogDiagnosticEntryFixture(owner).use { fixture ->
                await("fixture ready") { fixture.ready }
                fixture.blockProbe()
                val visible = mutableStateOf(true)
                owner.setContent { MaterialTheme { if (visible.value) fixture.Panel() } }
                compose.onNodeWithText("Check profiles").performClick()
                await("fake probe entered from production panel") { fixture.calls == 1 }
                compose.runOnIdle { visible.value = false }
                compose.waitForIdle()
                assertEquals("STOPPING", fixture.phase)
                assertTrue(fixture.refuseCompetingConsent())
                fixture.releaseProbe()
                await("panel departure cancelled after drain") { fixture.phase == "CANCELLED" }
                assertEquals(1, fixture.calls)
                assertTrue(fixture.unchanged())
            }
        } finally {
            controller.pause().stop().destroy()
        }
    }

    @Test fun explicitContinuationChecksOnlyTheUntouchedCatalogSuffix() {
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        try {
            val owner = controller.get()
            setPhysicalNetwork(owner)
            CatalogDiagnosticEntryFixture(owner, profileCount = 21).use { fixture ->
                await("fixture ready") { fixture.ready }
                val expected = (1..21).map { "edge-$it.example" }
                fixture.start()
                await("first bounded batch completed") { fixture.phase == "COMPLETE" && fixture.calls == 16 }
                assertEquals(16, fixture.checked)
                assertEquals(21, fixture.catalogTotal)
                assertTrue(fixture.canContinue)
                assertEquals(expected.take(16), fixture.inspected)
                assertTrue(fixture.unchanged())

                fixture.continueChecks()
                await("untouched suffix completed") { fixture.phase == "COMPLETE" && fixture.calls == 21 }
                assertEquals(expected, fixture.inspected)
                assertEquals(21, fixture.checked)
                assertEquals(21, fixture.catalogTotal)
                assertFalse(fixture.canContinue)
                fixture.continueChecks()
                shadowOf(Looper.getMainLooper()).idle()
                assertEquals(21, fixture.calls)
                assertTrue(fixture.unchanged())
                assertNull(shadowOf(owner.application).nextStartedService)
            }
        } finally {
            controller.pause().stop().destroy()
        }
    }

    private fun setPhysicalNetwork(owner: ComponentActivity) {
        val cm = requireNotNull(owner.getSystemService(ConnectivityManager::class.java))
        val manager = shadowOf(cm)
        manager.setActiveNetworkInfo(
            ShadowNetworkInfo.newInstance(NetworkInfo.DetailedState.CONNECTED, ConnectivityManager.TYPE_WIFI, 0, true, true),
        )
        val active = requireNotNull(cm.activeNetwork)
        val capabilities = ShadowNetworkCapabilities.newInstance()
        shadowOf(capabilities).apply {
            addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        }
        manager.setNetworkCapabilities(active, capabilities)
    }

    private fun await(label: String, complete: () -> Boolean) {
        val looper = shadowOf(Looper.getMainLooper())
        val deadline = System.nanoTime() + 5_000_000_000L
        while (!complete() && System.nanoTime() < deadline) {
            looper.idle()
            Thread.sleep(5)
        }
        assertTrue(label, complete())
    }
}
