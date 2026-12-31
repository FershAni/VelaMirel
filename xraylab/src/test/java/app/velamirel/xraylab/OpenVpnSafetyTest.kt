package app.velamirel.xraylab

import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class OpenVpnSafetyTest {
    private val remote = "client\nremote vpn.example 1194 udp\n"

    private fun reject(text: String) {
        for (explicit in listOf(false, true)) {
            val error = assertThrows(IOException::class.java) {
                inspectOpenVpn(text.encodeToByteArray(), explicit)
            }
            assertNull(error.message)
        }
    }

    @Test fun executableDirectivesAndIncludesAreRefusedInClientProfiles() {
        for (line in listOf(
            "up local-hook", "--DOWN local-hook", "route-pre-down local-hook",
            "tls-verify local-hook", "tls-crypt-v2-verify local-hook",
            "setenv opt plugin module", "'plugin' module", "script-security 2",
            "management 127.0.0.1 9000", "config other.ovpn", "iproute local-hook",
            "log-append local.log", "auth-user-pass-verify local-hook via-file",
        )) reject(remote + line)
        reject("<connection>\nremote edge.example 443 tcp\n--plugin module\n</connection>")
    }

    @Test fun dangerousOrBrokenDirectivesCannotExposeLinksToTheTextReader() {
        val link = "https://ignored.example/source"
        reject("plugin local-module\n$link")
        reject("<verify-hash>\n$link\n</verify-hash>")
        reject("<connection>\n$link")
        reject("<unknown>\n$link\n</unknown>")
    }

    @Test fun incompleteFileDirectivesCannotUnlockHiddenSubscriptionUrls() {
        val link = "https://ignored.example/source"
        reject("ca [inline]\n$link")
        reject("auth-user-pass credentials.file\n$link")
        reject("tls-crypt-v2 credentials.file\n$link")
    }

    @Test fun quotedOptionalAndManagementOptionsAreRecognizedInBothReaders() {
        for (line in listOf(
            "'setenv' opt plugin local-module",
            """--setenv "opt" --up local-hook""",
            """--"plugin" local-module""",
            "\uFEFFsetenv opt --management-client",
        )) {
            reject(remote + line)
            assertEquals(true, isOpenVpnDirective(line))
        }
    }

    @Test fun referencesNeedANonEmptyMatchingInlineBlockInTheSameScope() {
        reject(remote + "ca [inline]")
        reject(remote + "ca [inline]\n<cert>\nplaceholder\n</cert>")
        reject(remote + "ca [inline]\n<ca>\n \n</ca>")
        reject(remote + "<ca>\nplaceholder\u0000\n</ca>")
        reject(remote + "<ca>\nplaceholder\n</cert>\n</ca>")
        reject("ca [inline]\n<connection>\nremote vpn.example\n<ca>\nplaceholder\n</ca>\n</connection>")
    }

    @Test fun commentsAndInlinePayloadAreOpaqueAndNeverRunAsDirectives() {
        val data = remote + """
            # plugin ignored
            ; up ignored
            script-security 1
            ca [inline]
            <ca>
            up ignored
            </ca>
            <http-proxy-user-pass>
            placeholder
            placeholder
            </http-proxy-user-pass>
        """.trimIndent()
        assertEquals(OpenVpnPreview(1, "UDP", false, true), inspectOpenVpn(data.encodeToByteArray(), false))
    }

    @Test fun proxyCredentialFilesAreCountedWithoutResolvingThem() {
        val data = remote + "http-proxy-user-pass ../missing"
        assertEquals(OpenVpnPreview(1, "UDP", true, true), inspectOpenVpn(data.encodeToByteArray(), true))
    }
}
