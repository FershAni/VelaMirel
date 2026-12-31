package app.velamirel.xraylab

import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class VlessUriAliasTest {
    private val base = "vless://00000000-0000-4000-8000-000000000001@edge.example:443?"
    private val tls = base + "security=tls"
    private val dummy = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)
        .encode(ByteArray(32) { it.toByte() })

    @Test fun matchingUriAndConfigurationNamesPersistAsOneCanonicalProfile() {
        val pairs = listOf(
            "$tls&type=grpc&serviceName=Test&sni=front.example&fp=firefox" to
                "$tls&network=grpc&serviceName=Test&serverName=front.example&fingerprint=firefox&insecure=0",
            "${base}security=reality&sni=front.example&pbk=$dummy&sid=f1&spx=%2Fdocs" to
                "${base}security=reality&serverName=front.example&publicKey=$dummy&shortId=F1&spiderX=%2Fdocs",
            "$tls&type=ws&path=%2Fchat" to
                "$tls&network=websocket&path=%2Fchat&pcs=&ech=&vcn=&insecure=false",
        )
        for ((canonical, extended) in pairs) {
            val expected = checkNotNull(Vless.parseLine(canonical))
            val actual = checkNotNull(Vless.parseLine(extended))
            assertEquals(expected, actual)
            assertEquals(expected.subscriptionLink(), actual.subscriptionLink())
            val restored = checkNotNull(Vless.parseStoredLine(Vless.compact(listOf(actual))))
            assertEquals(expected.config("192.0.2.1"), restored.config("192.0.2.1"))
            assertFalse(restored.config("192.0.2.1").contains("allowInsecure"))
            val body = "$extended\n$canonical"
            val preview = readTxtImport(body.byteInputStream())
            assertEquals(1, preview.duplicates)
            assertEquals(listOf(expected), preview.profiles)
            assertEquals(listOf(expected), SubscriptionHttp.read(Base64.encode(body.encodeToByteArray()).byteInputStream()))
        }
    }

    @Test fun duplicatesAreRejectedAfterDecodingRegardlessOfOrderOrEqualValue() {
        for (pair in listOf(
            "network=tcp&type=tcp", "fp=chrome&fingerprint=chrome",
            "server%4Eame=edge.example&sni=other.example", "publicKey=$dummy&pbk=$dummy",
            "sid=&shortId=", "spiderX=/&spx=/", "insecure=true&allowInsecure=0", "pcs=&pcs=",
        )) {
            for (query in listOf(pair, pair.split('&').reversed().joinToString("&"))) {
                assertEquals(ImportReason.MALFORMED, Vless.classifyLine("$tls&$query").reason)
            }
        }
    }

    @Test fun aliasesCannotDisableChecksOrDiscardActiveRequirements() {
        for (field in listOf("insecure=1", "insecure=true", "fingerprint=unsafe", "serverName=fromMitm")) {
            assertEquals(ImportReason.UNSAFE, Vless.classifyLine("$tls&$field").reason)
        }
        for (field in listOf(
            "insecure=maybe", "fingerprint=unknown", "network=unknown", "publicKey=$dummy",
            "shortId=0a", "spiderX=/", "ech=active", "pcs=hash", "vcn=other.example",
            "ech=%20", "serverName=", "serverName=bad%0Aname", "extra=%7B%7D",
        )) assertNull(Vless.parseLine("$tls&$field"))
        val reality = "${base}security=reality&publicKey=$dummy&serverName=front.example"
        for (field in listOf("shortId=f", "spiderX=%2F..", "pcs=", "vcn=", "ech=")) {
            assertNull(Vless.parseLine("$reality&$field"))
        }
    }
}
