package app.velamirel.xraylab

import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SsSourceFormatTest {
    private val marker = "fixture-secret"
    private val user = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)
        .encode("aes-128-gcm:$marker".encodeToByteArray())

    private fun link(host: String) = "ss://$user@$host:8388"

    @Test fun labelledPlaceholdersAreCountedIndividuallyAcrossFeedFormats() {
        val good = link("1.example")
        val expected = checkNotNull(Vless.parseLine(good))
        val rows = (1..6).map { link("1") + "#private-label-$it" } + listOf(good, "$good#copy")
        val plain = rows.joinToString("\n")
        val wrapped = Base64.encode(plain.encodeToByteArray())
        val json = rows.joinToString(prefix = "[", postfix = "]") { "\"$it\"" }
        for (body in listOf(plain, wrapped, json)) {
            val report = parseSubscriptionReport(body)
            assertEquals(8, report.total)
            assertEquals(mapOf(ImportReason.SS_LABEL_ONLY to 6, ImportReason.DUPLICATE to 1), report.counts)
            assertEquals(listOf(expected), report.profiles)
            assertEquals(expected, Vless.parseStoredLine(Vless.compact(report.profiles)))
            val document = readProfileDocument(body.byteInputStream())
            assertEquals(report.profiles, document.batch.profiles)
            assertEquals(1, document.batch.duplicates)
            assertEquals(6, document.batch.skipped)
            assertEquals(mapOf(ImportReason.SS_LABEL_ONLY to 6), document.textReasons)
            val summary = "$report ${report.skipped} $document ${document.textReasons}"
            for (raw in listOf(marker, user, "1.example", "private-label", "ss://", wrapped)) {
                assertFalse(raw in summary)
            }
        }
    }

    @Test fun numericAddressesRequireBothAnExactOneAndANonemptyLabelForTheSpecialReason() {
        for (row in listOf(link("1"), link("1") + "#", link("0") + "#x", link("123") + "#x", link("2") + "#x")) {
            val parsed = Vless.classifyLine(row)
            assertNull(parsed.profile)
            assertEquals(ImportReason.SS_NUMERIC, parsed.reason)
        }
        assertEquals("1.example", Vless.parseLine(link("1.example") + "#x")?.host)
    }

    @Test fun jsonNumericTokensRemainDistinctFromQuotedDigits() {
        for ((value, reason) in listOf("1" to ImportReason.SS_NUMBER_FIELD, "\"1\"" to ImportReason.SS_NUMERIC)) {
            val fields = """"address":$value,"port":8388,"method":"aes-128-gcm","password":"$marker""""
            for (body in listOf(
                """{"protocol":"shadowsocks","settings":{$fields}}""",
                """{"protocol":"shadowsocks","settings":{"servers":[{$fields}]}}""",
                """{"type":"shadowsocks","server":$value,"server_port":8388,"method":"aes-128-gcm","password":"$marker"}""",
                """{"proxies":[{"type":"ss","server":$value,"port":8388,"cipher":"aes-128-gcm","password":"$marker"}]}""",
            )) {
                val report = parseSubscriptionReport(body)
                assertTrue(report.profiles.isEmpty())
                assertEquals(mapOf(reason to 1), report.counts)
                assertFalse(marker in report.toString())
            }
        }
    }
}
