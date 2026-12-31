package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Test

class JsonNumberImportTest {
    @Test fun invalidNumbersStayDistinctFromIntegerAndBooleanDefaults() {
        fun record(port: String = "443", level: String = "0", insecure: String = "false") = """
            {"protocol":"vless","settings":{"address":"node.example","port":$port,
             "id":"00000000-0000-4000-8000-000000000001","level":$level,"encryption":"none"},
             "streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":$insecure}}}
        """.trimIndent()

        val records = listOf(
            record(port = "443.0"), record(port = "4.43e2"), record(port = "4294967739"),
            record(level = "0.0"), record(level = "4294967296"),
            record(insecure = "0"), record(insecure = "0.1"), record(),
        )
        val report = parseSubscriptionReport("""{"outbounds":[${records.joinToString(",")}]}""")
        assertEquals(1, report.accepted)
        assertEquals(mapOf(ImportReason.MALFORMED to 5, ImportReason.UNSAFE to 2), report.counts)
    }
}
