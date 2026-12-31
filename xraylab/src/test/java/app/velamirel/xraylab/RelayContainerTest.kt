package app.velamirel.xraylab

import java.io.IOException
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayContainerTest {
    private val id = "00000000-0000-4000-8000-000000000194"
    private val share = """{"v":"2","ps":"Узел","add":"vm.example","port":"443","id":"$id","aid":"0","net":"tcp","type":"none","tls":"tls","sni":"front.example"}"""
    private val vmess = "vmess://" + encode(share)
    private val trojan = "trojan://sample@tr.example:8443?security=tls&sni=front.example"

    private fun encode(text: String) = Base64.encode(text.encodeToByteArray())

    private fun checkReaders(text: String, kind: DocumentKind, protocols: List<String>): TxtImport {
        val local = readProfileDocument(text.byteInputStream())
        val remote = readSubscriptionReport(text.byteInputStream(), -1, verifyRemainder = true)
        assertEquals(kind, local.kind)
        assertTrue(local.batch.sources.isEmpty())
        assertEquals(protocols, local.batch.profiles.map { it.subscriptionLink().substringBefore("://") })
        assertEquals(local.batch.profiles, remote.profiles)
        assertEquals(local.batch.duplicates, remote.counts[ImportReason.DUPLICATE] ?: 0)
        assertEquals(local.batch.skipped + local.batch.duplicates, remote.total - remote.accepted)
        return local.batch
    }

    @Test fun standaloneV2rayNObjectAndArrayKeepTheSameProfilesAsShareLinks() {
        val minimal = """{"add":"vm.example","port":8080,"id":"$id"}"""
        val plain = checkReaders(minimal, DocumentKind.XRAY_JSON, listOf("vmess"))
        assertEquals(Vless.parse("vmess://$id@vm.example:8080?type=tcp&security=none&encryption=auto"), plain.profiles)
        val single = checkReaders(share, DocumentKind.XRAY_JSON, listOf("vmess"))
        assertEquals("vm.example", single.profiles.single().host)
        assertEquals(Vless.parse(vmess), single.profiles)
        val other = share.replace("\"443\"", "8443")
        val alias = share.replace("Узел", "Копия")
        for (body in listOf("[$share,$alias,$other]", encode("[$share,$alias,$other]"))) {
            val batch = checkReaders(body, DocumentKind.XRAY_JSON, listOf("vmess", "vmess"))
            assertEquals(listOf(443, 8443), batch.profiles.map { it.port })
            assertEquals(1, batch.duplicates)
            assertEquals(0, batch.skipped)
        }
    }

    @Test fun rawAndWrappedSharesDeduplicateAcrossTextBase64AndJsonLinks() {
        val links = listOf(vmess, trojan, "hiddify://import/$vmess", "hiddify://import/$trojan")
        val text = links.joinToString("\r\n")
        val json = links.joinToString(",", """{"links":[""", "]}") { "\"$it\"" }
        val expected = readTxtImport(text.byteInputStream())
        assertEquals(2, expected.duplicates)
        assertEquals(0, expected.skipped)
        for ((body, kind) in listOf(
            text to DocumentKind.TEXT,
            encode(text) to DocumentKind.BASE64,
            json to DocumentKind.JSON_LINKS,
            encode(json) to DocumentKind.JSON_LINKS,
        )) {
            assertEquals(expected, checkReaders(body, kind, listOf("vmess", "trojan")))
        }
    }

    @Test fun repeatedJsonFieldsInvalidateTheDocumentButOneBadShareOnlySkipsItsLine() {
        val duplicate = share.replace("\"tls\":\"tls\"", "\"tls\":\"\",\"tls\":\"tls\"")
        for (body in listOf(duplicate, "[$share,$duplicate]", encode("[$share,$duplicate]"))) {
            assertThrows(IOException::class.java) { readProfileDocument(body.byteInputStream()) }
            assertThrows(IOException::class.java) { parseSubscriptionReport(body) }
        }
        val invalid = "vmess://" + encode(duplicate)
        val batch = checkReaders("$invalid\nhiddify://import/$invalid\n$trojan", DocumentKind.TEXT, listOf("trojan"))
        assertEquals(2, batch.skipped)
        assertEquals(0, batch.duplicates)
    }

    @Test fun invalidObjectsNeverBecomeUsableThroughBase64OrHiddify() {
        for (invalid in listOf(
            share.replace(id, "placeholder"),
            share.replace("vm.example", "127.0.0.1"),
            share.replace("\"aid\":\"0\"", "\"aid\":\"1\""),
            share.dropLast(1) + ""","allowInsecure":true}""",
        )) {
            val array = checkReaders("[$invalid,$share]", DocumentKind.XRAY_JSON, listOf("vmess"))
            assertEquals(1, array.skipped)
            val link = "vmess://" + encode(invalid)
            val text = checkReaders("$link\nhiddify://import/$link\n$vmess", DocumentKind.TEXT, listOf("vmess"))
            assertEquals(2, text.skipped)
            assertEquals(array.profiles, text.profiles)
        }
    }

    @Test fun incompleteLinksAndNestedCommandsNeverCreateProfilesOrSources() {
        val invalid = listOf(
            "vmess://", "trojan://", "vmess://ignored.example", "trojan://ignored.example",
            "hiddify://import/hiddify://import/$vmess", "hiddify://import/$trojan&allowInsecure=1",
        )
        val text = (invalid + vmess + trojan).joinToString("\n")
        val batch = checkReaders(text, DocumentKind.TEXT, listOf("vmess", "trojan"))
        assertEquals(invalid.size, batch.skipped)
        assertEquals(0, batch.duplicates)
    }
}
