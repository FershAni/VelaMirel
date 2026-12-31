package app.velamirel.xraylab

import com.google.gson.JsonParser
import java.net.URLEncoder
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FinalMaskTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val tls = "vless://$id@node.example:443?security=tls&sni=front.example"
    private val fragment = """{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","delay":"0-1","maxSplit":8}}"""
    private val header = """{"type":"header-custom","settings":{"clients":[[{"packet":"0102","type":"hex"}]]}}"""
    private fun mask(vararg items: String) = """{"tcp":[${items.joinToString(",")}]}"""
    private fun link(raw: String) = "$tls&fm=" + URLEncoder.encode(raw, "UTF-8")

    private fun checkRoundTrip(raw: String) {
        val uri = link(raw)
        val profile = checkNotNull(Vless.parseLine(uri))
        val outbound = """{"protocol":"vless","settings":{"address":"node.example","port":443,"id":"$id"},
            "streamSettings":{"security":"tls","tlsSettings":{"serverName":"front.example"},"finalmask":$raw}}"""
        assertTrue(profile.hasFinalMask)
        assertNotEquals(Vless.parseLine(tls), profile)
        assertEquals(profile, Vless.parse(outbound).single())
        assertEquals(profile, Vless.parse(Base64.encode(uri.encodeToByteArray())).single())
        assertEquals(profile, readTxtImport(uri.byteInputStream()).profiles.single())
        val stored = profile.subscriptionLink()
        assertTrue("&fm=" in stored)
        assertEquals(profile, Vless.parseStoredLine(stored))
        val config = JsonParser.parseString(profile.config("192.0.2.1")).asJsonObject
        val stream = config.getAsJsonArray("outbounds").single().asJsonObject.getAsJsonObject("streamSettings")
        assertEquals(JsonParser.parseString(raw), stream.get("finalmask"))
        assertEquals("front.example", stream.getAsJsonObject("tlsSettings").get("serverName").asString)
    }

    @Test fun fragmentSettingsReachNativeConfigWithoutChangingProfileIdentityOnReopen() {
        checkRoundTrip(mask(fragment))
        checkRoundTrip(mask("""{"type":"fragment","settings":{"packets":"1-2","lengths":[5,"10-20"],"delays":["1-5",0],"maxSplit":"4-6"}}"""))
        val same = """{ "tcp": [{"settings":{"maxSplit":8,"delay":"0-1","length":"10-20","packets":"tlshello"},"type":"fragment"}] }"""
        val first = link(mask(fragment))
        val different = first.replace("10-20", "20-30")
        val report = parseSubscriptionReport("$first\n${link(same)}\n$different\n$tls")
        assertEquals(3, report.accepted)
        assertEquals(mapOf(ImportReason.DUPLICATE to 1), report.counts)
    }

    @Test fun customHeadersRetainOrderAndNeverLeakInDiagnostics() {
        checkRoundTrip(mask(header, fragment))
        val settings = """{"clients":[[{"type":"str","packet":"private-marker +&="},{"rand":5,"randRange":"30-40","delay":1}]],
            "servers":[[{"packet":[0,1,2]},{"type":"base64","packet":"AQI="}]]}"""
        val raw = mask("""{"type":"header-custom","settings":$settings}""")
        checkRoundTrip(raw)
        val result = parseFinalMask(raw, "tcp")
        val report = parseSubscriptionReport(link(raw))
        assertFalse("private-marker" in "$result $report ${report.profiles}")
    }

    @Test fun rejectIgnoredOrDangerousParametersAndConflictingChains() {
        for (fields in listOf(
            """"length":0""", """"length":"-1"""", """"length":"10-2"""",
            """"lengths":[]""", """"lengths":[5,0]""", """"length":5,"lengths":[20]""",
            """"length":5,"delay":0,"delays":[1]""", """"length":1,"interval":"1-2","delay":"1-2"""",
            """"length":5,"delay":1001""", """"length":8,"maxSplit":-1""",
            """"length":1,"packets":1""", """"length":1,"packets":"0-2"""",
        )) {
            val raw = mask("""{"type":"fragment","settings":{$fields}}""")
            assertEquals(ImportReason.MASK_SETTINGS, Vless.classifyLine(link(raw)).reason)
        }
        for (raw in listOf(
            mask(fragment, fragment), mask(fragment, header),
            mask(header.replace("0102", "0x")), mask(header.replace("0102", "123")),
            mask(header.replace(""""packet":"0102"""", """"rand":513""")),
            mask(header.replace(""""packet":"0102"""", """"transform":{}""")),
            mask(header.replace(""""clients"""", """"errors"""")),
        )) {
            assertEquals(ImportReason.MASK_SETTINGS, parseFinalMask(raw, "tcp").reason)
        }
        val duplicate = mask(fragment.replace(""""maxSplit":8""", """"maxSplit":8,"max\u0053plit":10"""))
        assertEquals(ImportReason.MASK_INVALID, parseFinalMask(duplicate, "tcp").reason)
        assertEquals(ImportReason.MASK_INVALID, parseFinalMask(mask(fragment).replace(":8", ":8.5"), "tcp").reason)
    }

    @Test fun invalidUnicodeCannotBecomeAQuestionMarkInACustomHeader() {
        val raw = mask(header.replace("0102", """\uD800""").replace("hex", "str"))
        val outbound = """{"protocol":"vless","settings":{"address":"node.example","port":443,"id":"$id"},
            "streamSettings":{"security":"tls","finalmask":$raw}}"""
        assertEquals(mapOf(ImportReason.MASK_SETTINGS to 1), parseSubscriptionReport(outbound).counts)
    }

    @Test fun dormantQuicOptionsRoundTripOnTcpAndCannotEnableGlobalDebug() {
        checkRoundTrip("""{"quicParams":{}}""")
        assertTrue(checkNotNull(Vless.parseLine(link("""{"quicParams":{}}"""))).hasDormantQuic)
        checkRoundTrip("""{"tcp":[$fragment],"quicParams":{"debug":false,"congestion":"force-brutal",
            "bbrProfile":"aggressive","brutalUp":"1 Mbps","brutalDown":"2mbps","maxIncomingStreams":8,
            "initStreamReceiveWindow":16384,"keepAlivePeriod":60,"maxIdleTimeout":120,"disableGSO":true}}""")
        for (fields in listOf(
            """"debug":true""", """"debug":"false"""", """"maxIdleTimeout":121""",
            """"keepAlivePeriod":1""", """"maxIncomingStreams":7""", """"initConnectionReceiveWindow":1""",
            """"unknown":false""", """"brutalDown":"50 kbps"""", """"congestion":"force-brutal"""",
        )) {
            assertEquals(ImportReason.MASK_SETTINGS, parseFinalMask("""{"quicParams":{$fields}}""", "tcp").reason)
        }
        assertEquals(ImportReason.MASK_SETTINGS, parseFinalMask("""{"quicParams":{"congestion":"brutal"}}""", "xhttp").reason)
    }

    @Test fun fragmentDelayBudgetIncludesLastWriteAndRepeatedTailOfUnequalVectors() {
        fun reason(fields: String) = parseFinalMask(mask("""{"type":"fragment","settings":{$fields}}"""), "tcp").reason
        assertNull(reason(""""length":1,"delay":1000,"maxSplit":8"""))
        assertNull(reason(""""length":1,"delay":1000,"maxSplit":"3-9""""))
        assertNull(reason(""""lengths":[1,8192],"delays":[1000,1000]"""))
        assertNull(reason(""""length":1,"delay":"0-1""""))
        for (fields in listOf(
            """"length":1,"delay":1000,"maxSplit":9""", """"length":1,"delay":1""",
            """"lengths":[1024,1],"delays":[0,0,1]""", """"length":1,"delay":"0-2","maxSplit":"0-3"""",
        )) assertEquals(ImportReason.MASK_DELAY, reason(fields))
    }

    @Test fun slowFirstWriteIsWarnedAndPreservedWithoutRelaxingRepeatedWrites() {
        fun raw(packets: String) = mask("""{"type":"fragment","settings":{"packets":"$packets","length":"5-15","interval":"10-20"}}""")
        for (packets in listOf("tlshello", "1", "1-1")) {
            val profile = checkNotNull(Vless.parseLine(link(raw(packets))))
            assertTrue(profile.slowFirstWrite)
            assertEquals(profile, Vless.parseStoredLine(profile.subscriptionLink()))
            assertEquals(profile, Vless.parseLine(link(raw(packets).replace("interval", "delay"))))
        }
        assertFalse(checkNotNull(Vless.parseLine(link(mask(fragment)))).slowFirstWrite)
        assertEquals(ImportReason.MASK_DELAY, parseFinalMask(raw("1-2"), "tcp").reason)
        assertEquals(ImportReason.MASK_SETTINGS,
            parseFinalMask(raw("tlshello").replace("10-20", "1001"), "tcp").reason)
    }

    @Test fun intervalIsMappedToDelayAndRetainedAcrossReopen() {
        val canonical = mask(fragment)
        val legacy = canonical.replace("delay", "interval")
        val profile = checkNotNull(Vless.parseLine(link(legacy)))
        assertEquals(Vless.parseLine(link(canonical)), profile)
        assertEquals(profile, Vless.parseStoredLine(profile.subscriptionLink()))
        val outbound = """{"protocol":"vless","settings":{"address":"node.example","port":443,"id":"$id"},
            "streamSettings":{"security":"tls","tlsSettings":{"serverName":"front.example"},"finalmask":$legacy}}"""
        assertEquals(profile, Vless.parse(outbound).single())
        val stream = JsonParser.parseString(profile.config("192.0.2.1")).asJsonObject.getAsJsonArray("outbounds")
            .single().asJsonObject.getAsJsonObject("streamSettings")
        assertEquals(JsonParser.parseString(canonical), stream["finalmask"])
        assertEquals(ImportReason.MASK_SETTINGS,
            parseFinalMask(legacy.replace(""""interval":""", """"delays":[0],"interval":"""), "tcp").reason)
    }

    @Test fun invalidMixedChainsNeverFallBackToAnUnmaskedProfile() {
        for (type in listOf("filter", "proxy-protocol", "turn", "udphop", "xdns", "unknown")) {
            val raw = mask(fragment, """{"type":"$type","settings":{}}""")
            val parsed = Vless.classifyLine(link(raw))
            assertEquals(ImportReason.MASK_HANDLER, parsed.reason)
            assertNull(parsed.profile)
        }
        val mixed = """{"tcp":[$fragment],"udp":[{"type":"salamander"}]}"""
        assertEquals(ImportReason.MASK_TRANSPORT, parseFinalMask(mixed, "tcp").reason)
        assertEquals(ImportReason.MASK_TRANSPORT, parseFinalMask(mask(fragment), "quic").reason)
        assertEquals(ImportReason.UNSAFE, Vless.classifyLine(link(mask(fragment)) + "&allowInsecure=true").reason)
    }
}
