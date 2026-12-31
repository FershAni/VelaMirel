package app.velamirel.client.ui.screens

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import app.velamirel.xraylab.R as XrayR
import app.velamirel.xraylab.ShareDraftActivity
import app.velamirel.xraylab.ShareJourneyFixture
import app.velamirel.xraylab.ShareToVelaActivity
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "en-rUS-w390dp-h844dp-port-xhdpi")
class VelaShareJourneyTest {
    @get:Rule val rule = createEmptyComposeRule()
    private val labels = (1..6).joinToString("\n") { "ss://aes-256-gcm:test-marker@1:443#private-label-$it" }

    @Test fun sharePreviewAndCancelDoNotFetchOrWriteUntilExplicitImport() {
        shareJourney { activity, fixture, originalSources ->
            try {
                // The file write completes on IO before Compose delivers the success notice.
                rule.waitUntil(5_000) { fixture.writes > 0 && rule.runOnIdle { activity.isFinishing } }
            } catch (e: ComposeTimeoutException) {
                throw AssertionError("Approval timed out: fetches=${fixture.fetches}, writes=${fixture.writes}", e)
            }
            assertEquals(originalSources + fixture.syntheticSource, fixture.sourceURLs)
            assertEquals(1, fixture.fetches)
            assertEquals(1, fixture.writes)
            assertFalse(fixture.untouched)
        }
    }

    private fun assertLabelNotice(activity: ShareDraftActivity) {
        val reason = activity.getString(XrayR.string.xr_reason_ss_label_only)
        val count = activity.getString(XrayR.string.xr_import_reason_count, reason, 6)
        rule.waitUntil(5_000) { rule.onAllNodesWithText(count).fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithText(count).performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("private-label-", substring = true).assertDoesNotExist()
        rule.onNodeWithText("test-marker", substring = true).assertDoesNotExist()
        assertFalse(activity.isFinishing)
    }

    @Test fun acceptedFeedWithSkippedLabelsKeepsResultOpenUntilAcknowledged() {
        val working = "vless://00000000-0000-4000-8000-000000000001@new.example:443?security=tls"
        shareJourney("$working\n$labels") { activity, fixture, originalSources ->
            assertLabelNotice(activity)
            rule.onNodeWithText(activity.getString(XrayR.string.xr_manager_result, 1, 0)).assertExists()
            rule.onNodeWithText(activity.getString(XrayR.string.xr_failed_sources, 1)).assertDoesNotExist()
            assertEquals(originalSources + fixture.syntheticSource, fixture.sourceURLs)
            assertEquals(1, fixture.importedProfiles)
            val ok = rule.onNodeWithText(activity.getString(android.R.string.ok))
            ok.performScrollTo().assertIsDisplayed().assertIsEnabled()
            assertFalse(activity.isFinishing)
            ok.performClick()
            rule.waitUntil(5_000) { activity.isFinishing }
            assertEquals(1, fixture.fetches)
            assertEquals(1, fixture.writes)
        }
    }

    @Test fun rejectedShadowsocksLabelsShowTheirCountAndLeaveTheCatalogUntouched() {
        shareJourney(labels) { activity, fixture, originalSources ->
            assertLabelNotice(activity)
            rule.onNodeWithText(activity.getString(XrayR.string.xr_failed_sources, 1)).assertExists()
            assertEquals(3, fixture.fetches)
            assertEquals(0, fixture.writes)
            assertEquals(originalSources, fixture.sourceURLs)
            assertTrue(fixture.untouched)
        }
    }

    private fun shareJourney(
        response: String? = null,
        afterApproval: (ShareDraftActivity, ShareJourneyFixture, List<String>) -> Unit,
    ) {
        val app = RuntimeEnvironment.getApplication()
        val fixture = ShareJourneyFixture(app, response)
        val originalSources = fixture.sourceURLs
        fun untouched() {
            assertEquals(0, fixture.fetches)
            assertEquals(0, fixture.writes)
            assertEquals(originalSources, fixture.sourceURLs)
            assertTrue(fixture.untouched)
            assertTrue(fixture.sessionIdle)
            assertNull(shadowOf(app).nextStartedService)
        }
        fun button(id: Int) = hasText(app.getString(id)) and hasClickAction()
        val observer = object : Application.ActivityLifecycleCallbacks {
            override fun onActivityPreCreated(activity: Activity, state: Bundle?) {
                if (activity is ShareDraftActivity) fixture.install(activity)
            }
            override fun onActivityCreated(activity: Activity, state: Bundle?) = Unit
            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityResumed(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        }
        val dispatch = Robolectric.buildActivity(ShareToVelaActivity::class.java,
            Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, fixture.syntheticSource))
            .create()
        try {
            val receiver = dispatch.get()
            val draft = checkNotNull(shadowOf(receiver).nextStartedActivity)
            assertEquals(ShareDraftActivity::class.java.name, draft.component?.className)
            assertNull(shadowOf(receiver).nextStartedActivity)
            untouched()
            app.registerActivityLifecycleCallbacks(observer)
            // The private Activity deliberately clears its Intent on create; use its controller
            // rather than ActivityScenario, which matches subsequent lifecycle by launch Intent.
            val controller = Robolectric.buildActivity(ShareDraftActivity::class.java, draft).setup()
            try {
                val activity = controller.get()
                val preview = button(XrayR.string.xr_preview_action)
                val approval = button(XrayR.string.xr_import) and hasAnyAncestor(isDialog())
                rule.onNode(preview).assertIsDisplayed().assertIsEnabled()
                rule.onNode(approval).assertDoesNotExist()
                rule.runOnIdle {
                    assertEquals("ShareDraftActivity", FLAG_SECURE, activity.window.attributes.flags and FLAG_SECURE)
                }
                untouched()

                fun previewAndWait() {
                    rule.onNode(preview).assertIsEnabled().performClick()
                    rule.waitUntil(5_000) {
                        fixture.ready && rule.onAllNodes(approval and isEnabled()).fetchSemanticsNodes().size == 1
                    }
                    rule.onNode(approval).assertIsDisplayed()
                    rule.runOnIdle {
                        val dialog = checkNotNull(ShadowDialog.getLatestDialog())
                        assertTrue(dialog.isShowing)
                        val flags = checkNotNull(dialog.window).attributes.flags
                        assertEquals("DocumentConfirmation", FLAG_SECURE, flags and FLAG_SECURE)
                    }
                }

                previewAndWait()
                untouched()
                rule.onNode(button(XrayR.string.xr_cancel) and hasAnyAncestor(isDialog())).performClick()
                rule.onNode(approval).assertDoesNotExist()
                untouched()

                previewAndWait()
                untouched()
                rule.onNode(approval).performClick()
                afterApproval(activity, fixture, originalSources)
                rule.waitForIdle()
                assertTrue(fixture.sessionIdle)
                assertNull(shadowOf(activity).nextStartedActivity)
                assertNull(shadowOf(app).nextStartedService)
            } finally {
                controller.pause().stop().destroy()
            }
        } finally {
            app.unregisterActivityLifecycleCallbacks(observer)
            dispatch.destroy()
        }
    }
}
