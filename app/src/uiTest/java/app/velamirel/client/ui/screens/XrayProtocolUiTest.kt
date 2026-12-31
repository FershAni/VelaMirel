package app.velamirel.client.ui.screens

import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.text.TextLayoutResult
import app.velamirel.xraylab.Servers
import app.velamirel.xraylab.Subscriptions
import app.velamirel.xraylab.R as XrayR
import app.velamirel.xraylab.installHubFixture
import app.velamirel.xraylab.rememberXrayHub
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "en-rUS-w390dp-h844dp-port-xhdpi")
class XrayProtocolUiTest {
    @get:Rule val rule = createEmptyComposeRule()

    @Test fun mixedRefreshShowsEachProtocolWithoutCredentials() {
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        try {
            val owner = controller.get()
            val id = "00000000-0000-4000-8000-000000000002"
            installHubFixture(owner, extraFeedLines = listOf(
                "ss://aes-256-gcm:test-marker@ss.example:443",
                "hy2://test-marker@quic.example:443",
                "vmess://$id@one.example:80?type=tcp&security=none&encryption=auto",
                "vmess://$id@two.example:443?type=ws&security=tls&encryption=auto",
                "trojan://test-marker@three.example:443?type=tcp&security=tls",
            ))
            owner.setContent {
                MaterialTheme {
                    val hub = rememberXrayHub(visible = true, active = false)
                    val servers = remember { mutableStateOf(false) }
                    if (servers.value) {
                        hub?.Servers(back = {}, subscriptions = {}, diagnostics = {}, description = "")
                    } else {
                        hub?.Subscriptions(back = {}, servers = { servers.value = true }, add = {},
                            manage = {}, diagnostics = {}, description = "")
                    }
                }
            }
            fun await(text: String) {
                rule.waitUntil(5_000) { rule.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }
                rule.waitForIdle()
            }
            await("Refresh all")
            rule.onNodeWithText("Refresh all").assertIsEnabled().performClick()
            await("Subscriptions updated · 2 of 2")
            // The refresh notice and the reloaded catalog are delivered independently.
            val capacity = owner.getString(XrayR.string.xr_catalog_capacity, 2, 8, 6)
            await(capacity)
            rule.onNodeWithText(capacity).assertIsDisplayed()
            val list = rule.onNode(SemanticsMatcher.keyIsDefined(SemanticsActions.ScrollToIndex))
            rule.onNodeWithTag("hub_tab_servers").assertIsEnabled().performClick()
            await("VLESS · TCP · TLS")
            for (label in listOf(
                "VLESS · TCP · TLS", "Shadowsocks · TCP/UDP", "Hysteria 2 · QUIC",
                "VMess · TCP · AEAD without TLS", "VMess · WS · TLS", "Trojan · TCP · TLS",
            )) {
                list.performScrollToNode(hasText(label))
                val text = rule.onNodeWithText(label, useUnmergedTree = true).performScrollTo().assertIsDisplayed()
                text.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { read ->
                    val layouts = mutableListOf<TextLayoutResult>()
                    val fetched = read(layouts)
                    // Compose can report the parent width for the paragraph. Measure the rendered lines.
                    check(fetched && layouts.any { label in it.layoutInput.text.text } && layouts.all { layout ->
                        !layout.didOverflowHeight && layout.lineCount > 0 &&
                            layout.getLineEnd(layout.lineCount - 1) == layout.layoutInput.text.length &&
                            (0 until layout.lineCount).all { line ->
                                !layout.isLineEllipsized(line) &&
                                    layout.getLineRight(line) - layout.getLineLeft(line) <= layout.size.width + 1f
                            }
                    }) {
                        "Protocol label '$label' fetched=$fetched, " + layouts.joinToString { layout ->
                            val widths = (0 until layout.lineCount).map { line ->
                                layout.getLineRight(line) - layout.getLineLeft(line)
                            }
                            "text='${layout.layoutInput.text.text}', size=${layout.size}, lineWidths=$widths, " +
                                "paragraph=${layout.multiParagraph.width}x${layout.multiParagraph.height}, " +
                                "overflow=${layout.didOverflowWidth}/${layout.didOverflowHeight}"
                        }
                    }
                }
                rule.onNodeWithText("test-marker", substring = true).assertDoesNotExist()
                rule.onNodeWithText(id, substring = true).assertDoesNotExist()
            }
        } finally {
            controller.pause().stop().destroy()
        }
    }
}
