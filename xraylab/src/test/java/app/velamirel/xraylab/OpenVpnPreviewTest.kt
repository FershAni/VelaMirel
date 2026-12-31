package app.velamirel.xraylab

import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

class OpenVpnPreviewTest {
    private fun inspect(text: String, explicit: Boolean = false) =
        inspectOpenVpn(text.trimIndent().encodeToByteArray(), explicit)

    @Test fun explicitExtensionIsNotRequiredAndNothingSensitiveIsReturned() {
        val source = """
            ; ignored
            client
            dev tun
            proto udp6
            remote edge.example 1194
            remote other.example 443 tcp4 # secondary
            ca "another folder/file.crt"
            auth-user-pass
        """.trimIndent()
        val result = inspect("\uFEFF" + source.replace("\n", "\r\n"))
        assertEquals(OpenVpnPreview(2, "TCP+UDP", needsFiles = true, credentials = true), result)
        assertFalse(result.toString().contains("example"))
        assertFalse(result.toString().contains("folder"))
    }

    @Test fun inlineDataCannotInjectServersOrSubscriptions() {
        val result = inspect("""
            client
            remote host.example 443 tcp
            <ca>
            demo
            </ca>
            <key>
            remote ignored.example 123 udp
            https://ignored.example/one
            auth-user-pass ignored.file
            </key>
            <auth-user-pass>
            placeholder
            placeholder
            </auth-user-pass>
        """)
        assertEquals(OpenVpnPreview(1, "TCP", needsFiles = false, credentials = true), result)
    }

    @Test fun transportOverridesAndConnectionBlocksDoNotBleedIntoEachOther() {
        val result = inspect("""
            --client
            --proto udp
            <connection>
            remote first.example 443
            proto tcp6-client
            </connection>
            <connection>
            remote second.example 1194
            </connection>
        """)
        assertEquals(OpenVpnPreview(2, "TCP+UDP", false, false), result)
        assertEquals("TCP", inspect("proto udp\nremote host.example 443 tcp")?.transport)
    }

    @Test fun localReferencesAreOnlyFlaggedAndNeverResolved() {
        assertEquals(
            OpenVpnPreview(1, "UDP", true, true),
            inspect("remote edge.example 1194 udp\nauth-user-pass ../../missing", explicit = true),
        )
        assertEquals(
            OpenVpnPreview(1, "TCP", true, false),
            inspect("client\nremote edge.example 443 tcp\ntls-crypt-v2 missing-file"),
        )
    }

    @Test fun noFallbackToTxtWhenAProfileContainsBareLinks() {
        val result = inspect("""
            https://example.test/first
            client
            dev tun
            remote vpn.example 1194 udp
            https://example.test/second
        """)
        assertEquals(OpenVpnPreview(1, "UDP", false, false), result)
        assertEquals(
            OpenVpnPreview(1, "", false, false),
            inspect("remote edge.example 1194\nhttps://ignored.example/list"),
        )
    }

    @Test fun malformedOrMislabeledProfilesFailClosed() {
        for (text in listOf(
            "client\ndev tun\nhttps://ignored.example/list",
            "client\nremote",
            "client\nremote host.example 65536",
            "client\nremote host.example 443 invalid",
            "client\nremote host.example\nca",
            "client\nremote host.example\n<cert>\ndemo\n</key>",
            "client\nremote host.example\n<connection>\nremote edge.example",
            "client\nremote host.example\u0000",
        )) {
            val error = assertThrows(IOException::class.java) { inspect(text) }
            assertFalse(error.toString().contains("example"))
        }
        assertThrows(IOException::class.java) { inspect("https://example.test/test", explicit = true) }
        assertThrows(IOException::class.java) { inspect("", explicit = true) }
        assertThrows(IOException::class.java) {
            inspectOpenVpn("client\nremote vpn.example\n".encodeToByteArray() + 0xff.toByte(), true)
        }
    }

    @Test fun ordinarySubscriptionsAreLeftForTheirOwnParser() {
        for (text in listOf(
            "# client\n; dev tun\nhttps://example.test/feed#remote",
            "vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls",
            "aHR0cHM6Ly9leGFtcGxlLnRlc3Q=",
            """{"client":true, "remote":"edge.example", "proto":"tcp"}""",
            "https://example.test/one\nhttps://example.test/two",
            "user list\nclient list\nhttps://example.test/two",
        )) assertNull(inspect(text))
    }
}
