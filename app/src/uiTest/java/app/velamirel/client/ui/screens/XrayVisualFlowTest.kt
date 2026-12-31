package app.velamirel.client.ui.screens

import android.app.Activity
import android.app.Application
import android.os.Bundle
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import app.velamirel.xraylab.HeldRecoveryUiFixture
import app.velamirel.xraylab.R as XrayR
import app.velamirel.xraylab.XrayActivity
import app.velamirel.xraylab.installHubFixture
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** Fixture with an empty isolated catalog. No import and no tunnel. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w390dp-h844dp-port-xhdpi")
class XrayVisualFlowTest {
    @get:Rule val rule = createAndroidComposeRule<XrayActivity>()

    private fun assertSecure(page: String, expected: Boolean) {
        rule.runOnIdle {
            assertEquals(page, expected, rule.activity.window.attributes.flags and FLAG_SECURE != 0)
        }
    }

    @Test fun standaloneCatalogTabsAllowScreenshots() {
        for (id in listOf(XrayR.string.xd_home, XrayR.string.xr_sources, XrayR.string.xd_servers)) {
            val label = rule.activity.getString(id)
            val tab = rule.onNode(hasText(label) and isSelectable())
            if (id != XrayR.string.xd_home) tab.performClick()
            tab.assertIsDisplayed().assertIsSelected()
            assertSecure(label, false)
        }
    }

    @Test fun importIsSecureUntilBackToCatalog() {
        rule.onNodeWithText(rule.activity.getString(XrayR.string.xd_add)).assertIsEnabled().performClick()
        val title = rule.activity.getString(XrayR.string.xr_new_import)
        rule.onAllNodesWithText(title).onFirst().assertIsDisplayed()
        assertSecure(title, true)
        rule.runOnIdle { rule.activity.onBackPressedDispatcher.onBackPressed() }
        val home = rule.activity.getString(XrayR.string.xd_home)
        rule.onNode(hasText(home) and isSelectable()).assertIsDisplayed().assertIsSelected()
        assertSecure(home, false)
    }

    @Test fun heldXrayContinueRequestsOneRecheckFromStandaloneAndKeepsStop() {
        lateinit var held: HeldRecoveryUiFixture
        rule.runOnIdle { held = HeldRecoveryUiFixture() }
        try {
            val initial = held.rechecks
            fun text(id: Int) = rule.activity.getString(id)
            fun button(id: Int) = rule.onNode(hasText(text(id)) and hasClickAction())

            button(XrayR.string.xa_continue).performScrollTo().assertIsDisplayed().assertIsEnabled().performClick()
            rule.runOnIdle { org.junit.Assert.assertEquals(initial + 1, held.rechecks) }
            rule.onNodeWithText(text(XrayR.string.xa_connected)).assertDoesNotExist()
            button(XrayR.string.xr_stop).assertIsDisplayed().assertIsEnabled()

            rule.runOnIdle { held.publish(total = 0) }
            rule.onNodeWithText(text(XrayR.string.xa_no_source)).performScrollTo().assertIsDisplayed()
            button(XrayR.string.xa_continue).assertDoesNotExist()
            button(XrayR.string.xr_stop).assertIsEnabled()

            rule.runOnIdle { held.stop() }
            button(XrayR.string.xa_continue).assertDoesNotExist()
            rule.runOnIdle { org.junit.Assert.assertEquals(initial + 1, held.rechecks) }
        } finally {
            rule.runOnIdle { held.close() }
        }
    }

    @Test fun addAndBack() {
        rule.onNodeWithText("Добавить профиль или подписку").assertIsEnabled().performTouchInput { click() }
        rule.onAllNodesWithText("Добавить профиль").onFirst().assertIsDisplayed()
        rule.runOnIdle { rule.activity.onBackPressedDispatcher.onBackPressed() }
        rule.onNodeWithText("Только Xray").assertIsSelected()
    }

    @Test fun emptyCatalogNavigation() {
        rule.onNodeWithText("Только Xray").assertIsDisplayed()
        rule.capture("xray")
        for (label in listOf("Подписки", "Серверы", "Главная")) {
            rule.onNode(hasText(label) and hasClickAction()).assertIsEnabled().performTouchInput { click() }
            rule.waitForIdle()
            if (label != "Главная") rule.onAllNodesWithText(label).assertCountEquals(2)
        }
        rule.onNodeWithText("DPI + Xray").performClick()
        rule.onNodeWithText("Применить").assertIsNotEnabled()
        rule.onNodeWithText("Отмена").performClick()
        rule.onNodeWithText("Только Xray").assertIsSelected()
    }
}

/** Standalone dashboard with an explicitly injected catalog; no import, DNS, HTTP or tunnel. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "en-rUS-w390dp-h844dp-port-xhdpi")
class XrayStandalonePagingTest {
    @get:Rule val rule = createEmptyComposeRule()

    @Test fun manualPagesAndLastConfirmationJump() {
        val app = RuntimeEnvironment.getApplication()
        val fixture = object : Application.ActivityLifecycleCallbacks {
            override fun onActivityPreCreated(activity: Activity, savedInstanceState: Bundle?) {
                if (activity is XrayActivity) {
                    installHubFixture(activity, profileCount = 101, confirmedProfileNumber = 101)
                }
            }

            override fun onActivityCreated(activity: Activity, state: Bundle?) = Unit
            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityResumed(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        }
        app.registerActivityLifecycleCallbacks(fixture)
        try {
            ActivityScenario.launch(XrayActivity::class.java).use {
                fun button(text: String) = rule.onNode(hasText(text) and hasClickAction())
                fun server(host: String) = rule.onNode(hasText(host, substring = true) and isSelectable())

                button("Servers").assertIsEnabled().performTouchInput { click() }
                rule.waitUntil(5_000) {
                    rule.onAllNodesWithText("1–100 of 101").fetchSemanticsNodes().isNotEmpty()
                }
                button("Previous").assertIsNotEnabled()
                button("Next").assertIsEnabled().performClick()
                rule.onNodeWithText("101–101 of 101").assertIsDisplayed()
                server("pager-101.example").assertIsDisplayed().assertIsNotSelected()
                button("Next").assertIsNotEnabled()

                button("Show selected").assertIsEnabled().performClick()
                rule.onNodeWithText("1–100 of 101").assertIsDisplayed()
                server("rome.example").assertIsDisplayed().assertIsSelected()
                rule.onNode(SemanticsMatcher.keyIsDefined(androidx.compose.ui.semantics.SemanticsActions.ScrollToIndex))
                    .performScrollToIndex(0)
                button("Select server #101").performScrollTo().assertIsEnabled().performClick()
                rule.onNodeWithText("101–101 of 101").assertIsDisplayed()
                server("pager-101.example").assertIsDisplayed().assertIsSelected()
            }
        } finally {
            app.unregisterActivityLifecycleCallbacks(fixture)
        }
    }
}
