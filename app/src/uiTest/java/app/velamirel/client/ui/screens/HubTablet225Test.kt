package app.velamirel.client.ui.screens

import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import app.velamirel.xraylab.R as XrayR
import app.velamirel.xraylab.Routes
import app.velamirel.xraylab.Servers
import app.velamirel.xraylab.Subscriptions
import app.velamirel.xraylab.installHubFixture
import app.velamirel.xraylab.rememberXrayHub
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "ru-rRU-w1280dp-h819dp-land-mdpi")
class HubTablet225Test {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    @Test fun tablet() = checkWideHub()

    @Test @Config(qualifiers = "ru-rRU-w960dp-h540dp-land-television-mdpi")
    fun television() = checkWideHub()

    private fun checkWideHub() {
        rule.runOnIdle { installHubFixture(rule.activity) }
        val routes = mutableStateOf(false)
        val feeds = mutableStateOf(false)
        rule.setContent {
            MaterialTheme {
                val hub = rememberXrayHub(visible = true, active = false)
                when {
                    routes.value -> hub?.Routes(mixed = false, back = {}, diagnostics = {}, description = "", applied = {})
                    feeds.value -> hub?.Subscriptions(back = {}, servers = { feeds.value = false },
                        add = {}, manage = {}, diagnostics = {}, description = "")
                    else -> hub?.Servers(back = {}, subscriptions = { feeds.value = true }, diagnostics = {}, description = "")
                }
            }
        }
        val servers = hasText(".example", substring = true) and isSelectable()
        rule.waitUntil(5_000) { rule.onAllNodes(servers).fetchSemanticsNodes().isNotEmpty() }
        assertColumns(rule.onNodeWithTag("hub_tab_servers").assertIsSelected(), rule.onAllNodes(servers).onFirst())
        val subscriptions = rule.onNodeWithTag("hub_tab_subscriptions")
        subscriptions.performClick().assertIsSelected()
        assertColumns(subscriptions, rule.onNodeWithText("first.example", substring = true))
        rule.runOnIdle { routes.value = true }
        assertColumns(rule.onNodeWithText(rule.activity.getString(XrayR.string.hub_routing)),
            rule.onNodeWithText(rule.activity.getString(XrayR.string.hub_full)))
    }

    private fun assertColumns(left: SemanticsNodeInteraction, right: SemanticsNodeInteraction) {
        val panel = left.assertIsDisplayed().fetchSemanticsNode().boundsInRoot
        val item = right.assertIsDisplayed().fetchSemanticsNode().boundsInRoot
        check(panel.right < item.left) { "Expected separate columns, got $panel and $item" }
    }
}
