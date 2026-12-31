package app.velamirel.client.ui.screens

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Looper
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import app.velamirel.xraylab.QrUiFixture
import app.velamirel.xraylab.R as XrayR
import app.velamirel.xraylab.ShareJourneyFixture
import app.velamirel.xraylab.XrayActivity
import app.velamirel.xraylab.xrayImportIntent
import java.io.ByteArrayInputStream
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "en-rUS-w390dp-h844dp-port-xhdpi")
class VelaQrImportTest {
    @get:Rule val rule = createEmptyComposeRule()

    @Test fun pickerCancelAndStaleResultsPreserveDraftAndValidImageOnlyOffersExplicitPreview() {
        val app = RuntimeEnvironment.getApplication()
        val catalog = ShareJourneyFixture(app)
        val observer = object : Application.ActivityLifecycleCallbacks {
            override fun onActivityPreCreated(activity: Activity, state: Bundle?) {
                if (activity is XrayActivity) catalog.install(activity)
            }
            override fun onActivityCreated(activity: Activity, state: Bundle?) = Unit
            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityResumed(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        }
        app.registerActivityLifecycleCallbacks(observer)
        try {
            val intent = xrayImportIntent(app, darkColorScheme(), isLight = false, largeFont = false, importOnly = true)
            val controller = Robolectric.buildActivity(XrayActivity::class.java, intent).setup()
            try {
                val activity = controller.get()
                val fixture = QrUiFixture(activity)
                val uri = Uri.parse("content://fixture.example/qr.png")
                val bytes = QrUiFixture.png(catalog.syntheticSource)
                val opened = AtomicInteger()
                shadowOf(activity.contentResolver).registerInputStreamSupplier(uri) {
                    check(Looper.myLooper() != Looper.getMainLooper())
                    opened.incrementAndGet()
                    ByteArrayInputStream(bytes)
                }
                fun button(id: Int) = rule.onNode(hasText(app.getString(id)) and hasClickAction())
                fun pick(): Intent {
                    button(XrayR.string.xr_qr_image).performScrollTo().assertIsEnabled().performClick()
                    val picked = checkNotNull(shadowOf(activity).nextStartedActivityForResult).intent
                    assertTrue(picked.action in setOf("android.provider.action.PICK_IMAGES",
                        "androidx.activity.result.contract.action.PICK_IMAGES", Intent.ACTION_OPEN_DOCUMENT))
                    if (picked.action == Intent.ACTION_OPEN_DOCUMENT) assertEquals("image/*", picked.type)
                    return picked
                }
                fun result(picked: Intent, uri: Uri?) = rule.runOnIdle {
                    shadowOf(activity).receiveResult(picked,
                        if (uri == null) Activity.RESULT_CANCELED else Activity.RESULT_OK,
                        Intent().setData(uri))
                }

                rule.waitUntil(5_000) { fixture.ready }
                result(pick(), null)
                button(XrayR.string.xr_preview_action).assertDoesNotExist()
                rule.runOnIdle { assertFalse(fixture.hasDraft) }

                val stale = pick()
                rule.runOnIdle { fixture.manualEdit("manual draft") }
                result(stale, uri)
                rule.runOnIdle { assertTrue(fixture.draftIs("manual draft")) }
                assertEquals(0, opened.get())

                val staleOwner = pick()
                rule.runOnIdle { fixture.cyclePrimaryOwner() }
                result(staleOwner, uri)
                rule.runOnIdle { assertTrue(fixture.draftIs("manual draft")) }
                assertEquals(0, opened.get())

                val malformed = Uri.parse("content://fixture.example/invalid.png")
                shadowOf(activity.contentResolver).registerInputStream(malformed, ByteArrayInputStream(byteArrayOf(1, 2, 3)))
                result(pick(), malformed)
                val warning = app.getString(XrayR.string.xr_qr_unavailable)
                rule.waitUntil(5_000) { rule.onAllNodesWithText(warning).fetchSemanticsNodes().isNotEmpty() }
                rule.runOnIdle { assertTrue(fixture.draftIs("manual draft")) }

                result(pick(), uri)
                rule.waitUntil(5_000) { fixture.draftIs(catalog.syntheticSource) }
                assertEquals(1, opened.get())
                rule.runOnIdle { assertFalse(fixture.hasPreview) }
                val masked = rule.onNode(SemanticsMatcher.keyIsDefined(SemanticsProperties.Password))
                    .fetchSemanticsNode().config[SemanticsProperties.EditableText].text
                assertEquals(catalog.syntheticSource.length, masked.length)
                assertFalse(masked.contains(catalog.syntheticSource))
                assertEquals(0, catalog.fetches)
                assertEquals(0, catalog.writes)
                assertTrue(catalog.untouched)
                assertTrue(catalog.sessionIdle)

                button(XrayR.string.xr_preview_action).performScrollTo().assertIsEnabled().performClick()
                rule.waitUntil(5_000) {
                    rule.onAllNodesWithText(app.getString(XrayR.string.xr_import))
                        .fetchSemanticsNodes().isNotEmpty()
                }
                rule.runOnIdle { assertTrue(fixture.hasPreview) }
                button(XrayR.string.xr_import).assertIsDisplayed()
                assertEquals(0, catalog.fetches)
                assertEquals(0, catalog.writes)
                assertNull(shadowOf(app).nextStartedService)
            } finally {
                controller.pause().stop().destroy()
            }
        } finally {
            app.unregisterActivityLifecycleCallbacks(observer)
        }
    }
}
