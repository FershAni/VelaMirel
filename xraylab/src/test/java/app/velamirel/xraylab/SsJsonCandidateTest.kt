package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SsJsonCandidateTest {
    private val fields = """"method":"aes-128-gcm","password":"fixture""""
    private val valid = """"type":"ss","server":"edge.example","server_port":443,$fields"""

    private fun assertRejected(record: String, reason: ImportReason) {
        for (doc in listOf(record, "[$record]", """{"outbounds":[$record]}""")) {
            val report = parseSubscriptionReport(doc)
            assertEquals(1, report.total)
            assertTrue(report.profiles.isEmpty())
            assertEquals(mapOf(reason to 1), report.counts)
            val preview = readProfileDocument(doc.byteInputStream())
            assertEquals(DocumentKind.SING_BOX_JSON, preview.kind)
            assertEquals(report.counts, preview.report?.counts)
            assertTrue(preview.batch.profiles.isEmpty())
        }
    }

    @Test fun pluginOptionsKeepTheirReasonAcrossJsonContainers() {
        for (key in listOf("plugin-opts", "plugin_opts")) {
            assertRejected("""{$valid,"$key":{}}""", ImportReason.SS_PLUGIN)
        }
    }

    @Test fun missingServerIsCountedWithoutAcceptingAlternateFields() {
        assertRejected("""{"type":"shadowsocks",$fields}""", ImportReason.MALFORMED)
        assertRejected("""{"type":"ss","address":"edge.example","port":443,$fields}""", ImportReason.UNSUPPORTED_OPTION)
        assertRejected("""{$valid,"address":"other.example"}""", ImportReason.UNSUPPORTED_OPTION)
    }

    @Test fun onlyStandaloneRecordsContributeAlongsideAnOutboundGroup() {
        val report = parseSubscriptionReport("""[
            {"type":"metadata","method":"ignored"},
            {"type":"ss",$fields,"outbounds":[{$valid}]},
            {"type":"SS",$fields}
        ]""")
        assertEquals(2, report.total)
        assertEquals(1, report.accepted)
        assertEquals(listOf(SkippedLine(2, ImportReason.MALFORMED)), report.skipped)
    }
}
