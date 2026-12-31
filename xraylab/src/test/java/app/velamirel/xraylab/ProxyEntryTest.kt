package app.velamirel.xraylab

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import java.net.URLEncoder
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxyEntryTest {
    private val user = Base64.UrlSafe.encode("aes-256-gcm:fixture-marker".encodeToByteArray()).trimEnd('=')
    private val ss = "ss://$user@ss.example:443"
    private val hy = "hy2://fixture-marker@hy.example:443/?sni=front.example"
    private val links = listOf(ss, hy, ss.replaceFirst("ss:", "ShadowSocks:"), hy.replaceFirst("hy2:", "Hysteria2:"))

    private fun encode(value: String) = URLEncoder.encode(value, "UTF-8")

    @Test fun wrappedProfilesAndAliasesMatchAcrossLocalAndRemoteLists() {
        val expected = listOf(ss, hy).map { checkNotNull(Vless.classifyLine(it).profile) }
        val entries = links.flatMap {
            listOf(
                it, "happ://add/$it", "v2raytun://import/$it", "hiddify://import/$it#label",
                "hiddify://install-proxy?url=$it", "hiddify://install-proxy?name=title&url=${encode(it)}",
            )
        }
        val duplicates = entries.size - expected.size
        val json = entries.joinToString(",", "[", "]") { "\"$it\"" }
        for (body in listOf(entries.joinToString("\r\n"), json)) {
            for (text in listOf(body, Base64.UrlSafe.encode(body.encodeToByteArray()).trimEnd('='))) {
                val local = readProfileDocument(text.byteInputStream()).batch
                assertEquals(expected, local.profiles)
                assertTrue(local.sources.isEmpty())
                assertEquals(duplicates, local.duplicates)
                assertEquals(0, local.skipped)
                val remote = readSubscriptionReport(text.byteInputStream(), -1, verifyRemainder = true)
                assertEquals(expected, remote.profiles)
                assertEquals(mapOf(ImportReason.DUPLICATE to duplicates), remote.counts)
                assertFalse("fixture-marker" in remote.toString())
            }
        }
    }

    @Test fun profileAndSubscriptionCommandsStaySeparateAndNeverNest() {
        val feed = "https://feed.example/list"
        val commands = listOf(
            "clash://install-config?url=${encode(ss)}",
            "sing-box://import-remote-profile?url=${encode(hy)}",
            "hiddify://install-proxy?url=${encode(feed)}",
            "hiddify://install-proxy?url=${encode("happ://add/$hy")}",
            "happ://add/hiddify://import/$ss",
        )
        val body = commands.joinToString("\n")
        val local = readTxtImport(body.byteInputStream())
        assertTrue(local.profiles.isEmpty())
        assertTrue(local.sources.isEmpty())
        assertEquals(commands.size, local.skipped)
        val remote = parseSubscriptionReport("$body\nhiddify://import/$feed\n$ss")
        assertEquals(listOf(Vless.classifyLine(ss).profile), remote.profiles)
        assertEquals(commands.size + 1, remote.skipped.size)
    }

    @Test fun qrAndShareKeepOriginalDraftForExplicitPreview() {
        for (link in listOf(ss, hy)) {
            val code = QRCodeWriter().encode(link, BarcodeFormat.QR_CODE, 300, 300)
            val pixels = IntArray(300 * 300) { if (code[it % 300, it / 300]) 0xff000000.toInt() else -1 }
            val qr = decodeQrDraft(300, 300, pixels)
            val share = sharedDraft("android.intent.action.SEND", "text/plain") { link }
            for (draft in listOf(qr, share)) {
                assertEquals(link, draft)
                val batch = readProfileDocument(checkNotNull(draft).byteInputStream()).batch
                assertEquals(1, batch.profiles.size)
                assertTrue(batch.sources.isEmpty())
            }
        }
    }
}
