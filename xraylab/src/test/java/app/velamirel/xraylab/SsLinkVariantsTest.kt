package app.velamirel.xraylab

import com.google.gson.JsonParser
import java.net.URLEncoder
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SsLinkVariantsTest {
    private val peer = "ss.example:8388"
    // The first two triples produce '/' and '+' in standard Base64. %3D is literal password text.
    private val marker = "zz?zz~%3D+/@:пароль"

    @Test fun legacyAcceptsEscapedPaddingAndOneOuterSlashWithoutChangingCredentials() {
        for (suffix in listOf("", "1", "12")) {
            val password = marker + suffix
            val user = "aes-128-gcm:$password"
            val source = "$user@$peer".encodeToByteArray()
            val standard = Base64.encode(source)
            assertTrue('/' in standard && '+' in standard)
            val expected = checkNotNull(Vless.parseLine("ss://${Base64.UrlSafe.encode(user.encodeToByteArray())}@$peer"))
            val links = buildSet {
                for (encoded in listOf(standard, Base64.UrlSafe.encode(source))) {
                    for (token in listOf(encoded, encoded.trimEnd('='), encoded.replace("=", "%3d"), URLEncoder.encode(encoded, "UTF-8"))) {
                        for (end in listOf("", "/", "?", "/?#label")) add("ss://$token$end")
                    }
                }
            }
            val report = parseSubscriptionReport(links.joinToString("\n"))
            assertEquals(listOf(expected), report.profiles)
            assertEquals(mapOf(ImportReason.DUPLICATE to links.size - 1), report.counts)
            val restored = checkNotNull(Vless.parseStoredLine(report.profiles.single().subscriptionLink()))
            assertEquals(expected, restored)
            val settings = JsonParser.parseString(restored.config("192.0.2.1")).asJsonObject
                .getAsJsonArray("outbounds").single().asJsonObject.getAsJsonObject("settings")
            assertEquals(password, settings.get("password").asString)
        }
    }

    @Test fun emptyQueryIsNeutralForPlainAndBase64UserInfo() {
        val plain = "ss://aes-128-gcm:${URLEncoder.encode(marker, "UTF-8")}@$peer"
        val expected = checkNotNull(Vless.parseLine(plain))
        for (link in listOf(plain, expected.subscriptionLink())) {
            assertEquals(expected, Vless.parseLine("$link?"))
            assertEquals(expected, readTxtImport("$link/?#test".byteInputStream()).profiles.single())
            assertNull(Vless.parseLine("$link/?&"))
            assertEquals(ImportReason.SS_PLUGIN, Vless.classifyLine("$link/?plugin=unsupported").reason)
        }
    }

    @Test fun malformedLegacyPayloadsDoNotBecomeUsableByTrimmingOrRepeatedDecoding() {
        val encoded = Base64.encode("aes-128-gcm:demo1@demo.example:443".encodeToByteArray())
        assertTrue(encoded.endsWith('='))
        val invalidUtf8 = "aes-128-gcm:".encodeToByteArray() + byteArrayOf(-1) + "@$peer".encodeToByteArray()
        for (bad in listOf(
            "$encoded//", "$encoded/path", "$encoded%2F", "$encoded/=", "$encoded/?extra=value",
            encoded.replace("=", "%253D"), encoded.replace("=", "%3"), encoded + "=",
            Base64.encode(invalidUtf8) + "/", Base64.encode("aes-128-gcm:test@127.0.0.1:8388".encodeToByteArray()) + "/",
        )) assertNull(Vless.parseLine("ss://$bad"))
    }
}
