package app.velamirel.client.ui.screens

import android.app.Activity
import android.app.Application
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import app.velamirel.xraylab.Subscriptions
import app.velamirel.xraylab.XrayActivity
import app.velamirel.xraylab.installHubFixture
import app.velamirel.xraylab.rememberXrayHub
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "en-rUS-w390dp-h844dp-port-xhdpi")
class XrayCatalogCapacityUiTest {
    @get:Rule val rule = createEmptyComposeRule()

    @Test fun standaloneSubscriptionsShowsSlotsAndRetainedProfileCapacity() {
        val app = RuntimeEnvironment.getApplication()
        val fixture = object : Application.ActivityLifecycleCallbacks {
            override fun onActivityPreCreated(activity: Activity, state: Bundle?) {
                if (activity is XrayActivity) installHubFixture(activity, profileCount = 8)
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
                rule.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
                assertCapacity()
            }
        } finally {
            app.unregisterActivityLifecycleCallbacks(fixture)
        }
    }

    @Test fun mainHubSubscriptionsShowsTheSameCapacity() {
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        try {
            val owner = controller.get()
            installHubFixture(owner, profileCount = 8)
            owner.setContent {
                MaterialTheme {
                    rememberXrayHub(visible = true, active = false)?.Subscriptions(
                        back = {}, servers = {}, add = {}, manage = {}, diagnostics = {}, description = "",
                    )
                }
            }
            assertCapacity()
        } finally {
            controller.pause().stop().destroy()
        }
    }

    private fun assertCapacity() {
        rule.waitUntil(5_000) {
            rule.onAllNodesWithText("Source slots: 2 / 8 · Active unique profiles: 8").fetchSemanticsNodes().isNotEmpty()
        }
        rule.onNodeWithText("Source slots: 2 / 8 · Active unique profiles: 8").assertIsDisplayed()
        rule.onNodeWithText("Stored profiles: 3 / 256 · Active: 3").assertIsDisplayed()
    }
}
