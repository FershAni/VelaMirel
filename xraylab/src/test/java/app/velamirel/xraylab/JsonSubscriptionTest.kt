package app.velamirel.xraylab

import com.google.gson.JsonParser
import java.io.ByteArrayInputStream
import java.io.IOException
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class JsonSubscriptionTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val link = "vless://$id@node.example:443?security=tls&sni=front.example"
    private val tls = """
        {"tag":"private-tag","protocol":"vless","settings":{"vnext":[
        {"address":"node.example","port":443,"users":[{"id":"$id","encryption":"none"}]}]},
        "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"front.example"}}}
    """.trimIndent().replace("\n", "")
    private val direct = """{"protocol":"freedom","tag":"other"}"""

    private fun group(vararg entries: String) = """{"outbounds":[${entries.joinToString(",")}]}"""

    @Test fun singleFieldLinkListsUseLocalConfirmationAndNeverChainDownloadedFeeds() {
        val source = "https://feed.example/list"
        val rows = """["$source#one","$link","$source#two","$link#copy"]"""
        val expected = parseSubscriptionReport(rows)
        val overview = SubscriptionOverview(SubscriptionCatalog())
        for (field in listOf("links", "urls", "profiles")) {
            val text = """{"$field":$rows}"""
            val local = readProfileDocument(text.byteInputStream())
            assertEquals(DocumentKind.JSON_LINKS, local.kind)
            assertEquals(Vless.parse(link), local.batch.profiles)
            assertEquals(listOf(source), local.batch.sources)
            assertEquals(2, local.batch.duplicates)
            assertEquals(ImportCapacity(1, listOf(0), 0, 0), overview.plan(local.batch))
            assertTrue(overview.sources.isEmpty())

            val remote = readSubscriptionReport(text.byteInputStream(), -1, verifyRemainder = true)
            assertEquals(expected, remote)
            assertEquals(Vless.parse(link), remote.profiles)
            val onlyUrl = """{"$field":["$source"]}"""
            assertEquals(1, overview.plan(readProfileDocument(onlyUrl.byteInputStream()).batch).newSources)
            assertThrows(IOException::class.java) { readSubscription(onlyUrl.byteInputStream(), -1) }
        }
    }

    @Test fun wrappedLinksRetainExpiryAndDuplicatePositionsThroughBase64() {
        val rows = """["$link","","$link#alias","#subscription-userinfo: expire=123"]"""
        val expected = parseSubscriptionReport(rows)
        val text = """{"profiles":$rows}"""
        for (body in listOf(text, Base64.Default.encode(text.encodeToByteArray()))) {
            val report = parseSubscriptionReport(body)
            assertEquals(expected, report)
            assertEquals(123L, report.expiresAtSeconds)
            assertTrue(SkippedLine(3, ImportReason.DUPLICATE) in report.skipped)
            assertTrue(readProfileDocument(body.byteInputStream()).batch.profiles.isEmpty())
        }
    }

    @Test fun configMetadataNeverTriggersLinkPreviewOrOverridesOutbounds() {
        val rows = """["https://feed.example/hidden","${link.replace("node.example", "other.example")}"]"""
        for (text in listOf(
            """{"links":$rows,"outbounds":[$tls]}""",
            """{"outbounds":[$tls],"urls":$rows}""",
            """{"profiles":[{"links":$rows}],"outbounds":[$tls]}""",
            """{"dns":{"links":$rows},"outbounds":[$tls]}""",
            """[{"links":$rows},${group(tls)}]""",
        )) {
            val local = readProfileDocument(text.byteInputStream())
            assertEquals(DocumentKind.XRAY_JSON, local.kind)
            assertTrue(local.batch.sources.isEmpty())
            assertEquals(Vless.parse(link), local.batch.profiles)
            assertEquals(parseSubscriptionReport(group(tls)), parseSubscriptionReport(text))
        }
    }

    @Test fun onlyExactRootKeysCanOfferSubscriptions() {
        val rows = """["https://feed.example/list","$link"]"""
        for (text in listOf(
            """{"Links":$rows}""", """{"items":$rows}""", """{"meta":{"profiles":$rows}}""",
            """{"urls":$rows,"links":$rows}""", """{"links":$rows,"version":1}""",
            """{"version":1,"profiles":$rows}""", """[{"links":$rows}]""",
        )) {
            val local = readProfileDocument(text.byteInputStream())
            assertTrue(local.batch.sources.isEmpty())
            assertTrue(local.batch.profiles.isEmpty())
            assertTrue(parseSubscriptionReport(text).profiles.isEmpty())
        }
        val disabled = readJsonSubscription("""{"links":$rows}""".byteInputStream(), -1, 0, allowLinks = false) {
            throw AssertionError("Unexpected link preview")
        }
        assertTrue(disabled.profiles.isEmpty())
    }

    @Test fun invalidWrappedLinkListsCannotReturnPartialProfilesOrSources() {
        val url = "https://feed.example/list"
        for (text in listOf(
            """{"links":["$url",["$link"]]}""", """{"urls":[["$url","$link"]]}""",
            """{"profiles":["$link",null]}""", """{"links":["$url",$tls]}""",
            """{"links":["$link\n$url"]}""", """{"links":["$link"],"links":["$url"]}""",
            """{"links":["$link"]}false""", """{"links":["$url","$link"]""",
        )) {
            val local = try { readProfileDocument(text.byteInputStream()) } catch (_: IOException) { null }
            assertTrue(local?.batch?.sources.isNullOrEmpty())
            assertTrue(local?.batch?.profiles.isNullOrEmpty())
            assertThrows(IOException::class.java) { readSubscription(text.byteInputStream(), -1) }
        }
    }

    @Test fun onlyValidatedProfilesReachStorageAndTheNativeConfiguration() {
        val source = """
            {
                "remarks":"private-label",
                "inbounds":[{"listen":"0.0.0.0","port":1234}],
                "dns":{"servers":["private-dns.example"]},
                "routing":{"rules":[{"outboundTag":"private-tag"}],"balancers":[{"tag":"private-group"}]},
                "burstObservatory":{"subjectSelector":["private-tag"]},
                "outbounds":[$direct,$tls]
            }
        """.trimIndent()
        val report = parseSubscriptionReport(source)
        assertTrue(report.json)
        assertEquals(2, report.total)
        assertEquals(1, report.accepted)
        assertEquals(listOf(SkippedLine(1, ImportReason.DIRECT_OUTBOUND)), report.skipped)
        assertEquals(Vless.parse(link), report.profiles)
        val compact = Vless.compact(report.profiles)
        val restored = Vless.parse(compact)
        assertEquals(report.profiles, restored)
        val config = restored.single().config("192.0.2.1")
        val root = JsonParser.parseString(config).asJsonObject
        assertEquals(setOf("log", "inbounds", "outbounds"), root.keySet())
        assertEquals(0, root["inbounds"].asJsonArray.size())
        val remote = root["outbounds"].asJsonArray.single().asJsonObject
        assertEquals("192.0.2.1", remote["settings"].asJsonObject["address"].asString)
        val stream = remote["streamSettings"].asJsonObject
        assertEquals("front.example", stream["tlsSettings"].asJsonObject["serverName"].asString)
        assertFalse("private-" in compact || "private-" in config)
        val diagnostic = "$report ${report.skipped} ${report.profiles}"
        for (marker in listOf(id, "node.example", "front.example", "private-")) assertFalse(marker in diagnostic)
    }

    @Test fun duplicatesSpanGroupsAndLabelsButNotDifferentCredentialsOrTlsIdentities() {
        val alias = tls.replace("private-tag", "another-tag")
        val otherUser = tls.replace(id, id.dropLast(1) + "2")
        val otherName = tls.replace("front.example", "second.example")
        val document = "[${group(tls, direct)},${group(alias, otherUser, otherName, tls)}]"
        val report = parseSubscriptionReport(document)
        assertTrue(report.json)
        assertEquals(6, report.total)
        assertEquals(3, report.accepted)
        assertEquals(listOf(
            SkippedLine(2, ImportReason.DIRECT_OUTBOUND),
            SkippedLine(3, ImportReason.DUPLICATE),
            SkippedLine(6, ImportReason.DUPLICATE),
        ), report.skipped)
        assertEquals(2, report.counts[ImportReason.DUPLICATE])
        assertEquals(3, report.copy(profiles = emptyList()).accepted)
        assertEquals(report.profiles, Vless.parse(Vless.compact(report.profiles)))
    }

    @Test fun oneLineSubscriptionExceedsTheLinkLimitAndSurvivesSplitUnicodeAndBom() {
        val entries = List(25) { tls.replace("private-tag", "название-$it") }
        val source = "\uFEFF \r\n" + group(*entries.toTypedArray())
        assertTrue(source.length > Vless.MAX_LINK)
        val input = object : ByteArrayInputStream(source.encodeToByteArray()) {
            override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(1, len))
        }
        val report = readSubscriptionReport(input, -1)
        assertEquals(parseSubscriptionReport(source), report)
        assertEquals(25, report.total)
        assertEquals(mapOf(ImportReason.DUPLICATE to 24), report.counts)
        assertEquals(Vless.parse(link), report.profiles)
    }

    @Test fun unsafeOrInvalidEntriesAreSkippedIndividually() {
        val invalid = listOf(
            tls.replace("node.example", "127.0.0.1"),
            tls.replace("node.example", "node.example:443?security=none#"),
            tls.replace("443", "65536"),
            tls.replace(id, "bad-id"),
            tls.replace("\"tls\"", "\"none\""),
            tls.replace("\"serverName\"", "\"allowInsecure\":true,\"serverName\""),
            tls.replace("front.example", "front.example&allowInsecure=1"),
            tls.replace("\"tcp\"", "\"grpc\""),
        )
        val source = group(*invalid.toTypedArray(), tls)
        val report = parseSubscriptionReport(source)
        assertEquals(invalid.size + 1, report.total)
        assertEquals(1, report.accepted)
        assertEquals((1..invalid.size).toList(), report.skipped.map { it.line })
        assertFalse(ImportReason.DUPLICATE in report.counts)
        assertEquals(Vless.parse(link), report.profiles)
        val rejected = group(*invalid.toTypedArray())
        assertTrue(parseSubscriptionReport(rejected).profiles.isEmpty())
        assertThrows(IOException::class.java) { readSubscription(rejected.byteInputStream(), -1) }
    }

    @Test fun profileLimitRetainsTheFirstUniqueProfilesAndStillValidatesTheTail() {
        val limit = Vless.MAX_PROFILES
        val entries = (1..(limit + 2)).map { tls.replace("443", it.toString()) }
        val source = group(entries.first(), *entries.toTypedArray(), direct)
        val report = readSubscriptionReport(source.byteInputStream(), -1)
        assertTrue(report.truncated)
        assertEquals(limit + 4, report.total)
        assertEquals(limit, report.accepted)
        assertEquals((1..limit).toList(), report.profiles.map { it.port })
        assertEquals(mapOf(
            ImportReason.DUPLICATE to 1,
            ImportReason.LIMIT to 2,
            ImportReason.DIRECT_OUTBOUND to 1,
        ), report.counts)
        assertThrows(IOException::class.java) { parseSubscriptionReport(source.dropLast(1)) }
    }

    @Test fun malformedJsonCannotReturnAPartialListOrExposeTheBody() {
        val valid = group(tls)
        val duplicate = tls.replace("\"port\":443", "\"port\":443,\"port\":80")
        val deep = "[".repeat(80) + "0" + "]".repeat(80)
        for (broken in listOf(
            valid.dropLast(1),
            "$valid $valid",
            "$valid private-trailer",
            """{"outbounds":[$tls],"outbounds":[]}""",
            group(tls, duplicate),
            """{"outbounds":[$tls],"routing":$deep}""",
        )) {
            val error = assertThrows(IOException::class.java) { parseSubscriptionReport(broken) }
            val diagnostic = error.stackTraceToString()
            for (marker in listOf(id, "node.example", "private-")) assertFalse(marker in diagnostic)
        }
    }

    @Test fun invalidUtf8AndIncompleteHttpBodiesCannotCommitAnEarlierGroup() {
        val valid = group(tls).encodeToByteArray()
        assertThrows(IOException::class.java) { readSubscriptionReport(valid.inputStream(), valid.size + 1L) }
        val invalid = "[${group(tls)},{\"remarks\":\"".encodeToByteArray() + 0xff.toByte() +
            "\",\"outbounds\":[]}]".encodeToByteArray()
        assertThrows(IOException::class.java) { readSubscriptionReport(invalid.inputStream(), -1) }
    }

    @Test fun existingTextAndBase64SubscriptionsStillUseLineNumbers() {
        val plain = "$link#label\n\n$link#copy"
        for (text in listOf(plain, Base64.Default.encode(plain.encodeToByteArray()))) {
            val report = parseSubscriptionReport(text)
            assertFalse(report.json)
            assertEquals(2, report.total)
            assertEquals(1, report.accepted)
            assertEquals(listOf(SkippedLine(3, ImportReason.DUPLICATE)), report.skipped)
        }
    }
}
