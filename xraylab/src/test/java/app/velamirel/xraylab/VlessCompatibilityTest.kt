package app.velamirel.xraylab

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.net.URLEncoder
import kotlin.io.encoding.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VlessCompatibilityTest {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val tls = "vless://$id@node.example:443?security=tls&sni=front.example"
    private val grpc = "$tls&type=grpc&serviceName=package.Service"
    private val xray = """"protocol":"vless","settings":{"address":"node.example","port":443,"id":"$id"}"""
    private val identity = """"security":"tls","tlsSettings":{"serverName":"front.example"}"""
    private val sing = """"type":"vless","server":"node.example","server_port":443,"uuid":"$id",
        "tls":{"enabled":true,"server_name":"front.example"}"""

    private fun outbound(profile: Profile): JsonObject {
        val restored = checkNotNull(Vless.parseStoredLine(Vless.compact(listOf(profile))))
        assertEquals(profile, restored)
        val config = JsonParser.parseString(restored.config("192.0.2.10")).asJsonObject
        val out = config.getAsJsonArray("outbounds").single().asJsonObject
        assertEquals("192.0.2.10", out.getAsJsonObject("settings")["address"].asString)
        return out
    }

    @Test fun grpcFromBothSchemasDeduplicatesAndSurvivesColdStartWithBinding() {
        val entries = """{"outbounds":[
            {$xray,"streamSettings":{$identity,"network":"grpc","grpcSettings":{"serviceName":"package.Service"}}},
            {$sing,"transport":{"type":"grpc","service_name":"package.Service"}}
        ]}"""
        val report = parseSubscriptionReport(entries)
        assertEquals(1, report.accepted)
        assertEquals(1, report.counts[ImportReason.DUPLICATE])
        val profile = report.profiles.single()
        assertEquals(profile, Vless.parseLine("$grpc&mode=gun"))
        assertEquals(profile, Vless.parseLine(grpc))
        val stream = outbound(profile).getAsJsonObject("streamSettings")
        assertEquals("grpc", stream["network"].asString)
        assertEquals(0, stream.getAsJsonObject("sockopt").size())
        assertEquals("front.example", stream.getAsJsonObject("tlsSettings")["serverName"].asString)
        val transport = stream.getAsJsonObject("grpcSettings")
        assertEquals("package.Service", transport["serviceName"].asString)
        assertFalse(transport["multiMode"].asBoolean)
        assertFalse(transport.has("path"))
        assertFalse(profile.toString().contains("package.Service"))
    }

    @Test fun grpcModesAuthorityAndCustomServiceRemainDistinctAcrossFormats() {
        val multi = "$grpc&mode=multi&authority=api.example"
        val links = "$grpc\n$grpc&mode=multi\n$multi\n$grpc&authority=api.example"
        assertEquals(4, Vless.parse(links).size)
        val settings = """"serviceName":"package.Service","authority":"api.example","multiMode":true"""
        val source = """{$xray,"streamSettings":{$identity,"network":"grpc","grpcSettings":{$settings}}}"""
        val profile = Vless.parse(source).single()
        assertEquals(profile, Vless.parseLine(multi))
        val transport = outbound(profile).getAsJsonObject("streamSettings").getAsJsonObject("grpcSettings")
        assertTrue(transport["multiMode"].asBoolean)
        assertEquals("api.example", transport["authority"].asString)
        val custom = checkNotNull(Vless.parseLine(grpc.replace("package.Service", "%2Fsvc%2Fmethod") + "&alpn=h2"))
        val stream = outbound(custom).getAsJsonObject("streamSettings")
        assertEquals("/svc/method", stream.getAsJsonObject("grpcSettings")["serviceName"].asString)
        assertEquals("h2", stream.getAsJsonObject("tlsSettings").getAsJsonArray("alpn").single().asString)
    }

    @Test fun grpcRealityKeepsIdentityWithoutForeignSocketOptions() {
        val dummy = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encode(ByteArray(32) { it.toByte() })
        val link = grpc.replace("security=tls", "security=reality&pbk=$dummy&sid=aa")
        val stream = outbound(checkNotNull(Vless.parseLine(link))).getAsJsonObject("streamSettings")
        assertEquals(dummy, stream.getAsJsonObject("realitySettings")["password"].asString)
        assertEquals(0, stream.getAsJsonObject("sockopt").size())
        assertFalse(stream.has("tlsSettings"))
        assertNull(Vless.parseLine("$link&flow=xtls-rprx-vision"))
    }

    @Test fun invalidGrpcOptionsCannotDowngradeToAnotherTransportOrReplaceBinding() {
        for (extra in listOf(
            "host=edge.example", "path=/x", "mode=auto", "mode=other", "mode=", "authority=a%2Fb", "authority=x%0d",
            "fp=android", "alpn=http%2F1.1", "allowInsecure=true", "flow=xtls-rprx-vision", "multiMode=true",
        )) assertNull(Vless.parseLine("$grpc&$extra"))
        assertNull(Vless.parseLine("$tls&type=grpc"))
        val empty = checkNotNull(Vless.parseLine("$tls&type=grpc&serviceName="))
        val json = """{$xray,"streamSettings":{$identity,"network":"grpc","grpcSettings":{"serviceName":""}}}"""
        assertEquals(empty, Vless.parse(json).single())
        val stream = outbound(empty).getAsJsonObject("streamSettings")
        assertEquals("grpc", stream["network"].asString)
        assertEquals("", stream.getAsJsonObject("grpcSettings")["serviceName"].asString)
        assertEquals(0, stream.getAsJsonObject("sockopt").size())
        assertEquals("front.example", stream.getAsJsonObject("tlsSettings")["serverName"].asString)
        for (service in listOf("..", "/single", "a%0Ab", "%2Fa%2F..", "a%3Fb", "a%7Cb", "%2Fa%2F%2Fz")) {
            assertNull(Vless.parseLine(grpc.replace("package.Service", service)))
        }
        assertNull(Vless.parseLine("$tls&serviceName=other"))
        assertNull(Vless.parseLine("$tls&type=ws&authority=a.example"))
        val config = """{"network":"grpc",$identity,"grpcSettings":{"serviceName":"example","multiMode":true}}"""
        for (bad in listOf(
            config.replace("true", "\"true\""),
            config.replace("\"multiMode\":true", "\"idle_timeout\":42"),
            config.replace("\"network\"", "\"sockopt\":{\"dialerProxy\":\"other\"},\"network\""),
        )) assertTrue(Vless.parse("""{$xray,"streamSettings":$bad}""").isEmpty())
        val singTransport = """{$sing,"transport":{"type":"grpc","service_name":"pkg.Service"}}"""
        assertTrue(Vless.parse(singTransport.replace("pkg.Service", "/custom/method")).isEmpty())
        assertTrue(Vless.parse(singTransport.replace("\"service_name\"", "\"idle_timeout\":\"1m\",\"service_name\"")).isEmpty())
    }

    @Test fun websocketAndXhttpAuthorityWithPortNeverChangeTheDialTarget() {
        val ws = """{$xray,"streamSettings":{$identity,"network":"ws","wsSettings":{"headers":{"HOST":"Edge.Example:8443"}}}}"""
        val singWs = """{$sing,"transport":{"type":"ws","headers":{"hOsT":["edge.example:8443"]}}}"""
        for (network in listOf("ws", "xhttp")) {
            val link = "$tls&type=$network&host=edge.example%3A8443"
            val profile = checkNotNull(Vless.parseLine(link))
            if (network == "ws") {
                assertEquals(profile, Vless.parse(ws).single())
                assertEquals(profile, Vless.parse(singWs).single())
            }
            val out = outbound(profile)
            assertEquals(443, out.getAsJsonObject("settings")["port"].asInt)
            val stream = out.getAsJsonObject("streamSettings")
            assertFalse(stream.has("sockopt"))
            assertEquals("edge.example:8443", stream.getAsJsonObject("${network}Settings")["host"].asString)
            assertEquals("front.example", stream.getAsJsonObject("tlsSettings")["serverName"].asString)
        }
        for (bad in listOf("host:", "host:0", "host:65536", "host:+42", "host:08", "a:b:443", ":443", "a%0db:443")) {
            assertNull(Vless.parseLine("$tls&type=ws&host=$bad"))
        }
        assertTrue(Vless.parse(ws.replace("\"HOST\"", "\"host\":\"other.example\",\"HOST\"")).isEmpty())
    }

    private fun withMask(json: String) = "$tls&fm=" + URLEncoder.encode(json, "UTF-8")
    private fun jsonWithMask(json: String) = """{$xray,"streamSettings":{$identity,"finalmask":$json}}"""

    @Test fun emptyFinalMaskSurvivesAllInputFormatsAsTheSameUnmodifiedProfile() {
        val plain = checkNotNull(Vless.parseLine(tls))
        for (mask in listOf(
            "{}", """{"tcp":[],"udp":[]}""", """{"udp":null,"tcp":[],"quicParams":null}""",
            "{\r\n\t\"tcp\": [\n\t],\r\n\t\"udp\": null,\n\t\"quicParams\": null\r\n}",
        )) {
            val link = withMask(mask)
            val profile = checkNotNull(Vless.parseLine(link))
            assertEquals(plain, profile)
            assertEquals(plain, Vless.parse(jsonWithMask(mask)).single())
            assertEquals(plain, readTxtImport(link.byteInputStream()).profiles.single())
            assertEquals(plain, Vless.parse(Base64.encode(link.encodeToByteArray())).single())
            assertEquals(mapOf(ImportReason.DUPLICATE to 1), parseSubscriptionReport("$link\n$tls").counts)
            assertFalse(profile.subscriptionLink().contains("fm="))
            assertFalse(outbound(profile).getAsJsonObject("streamSettings").has("finalmask"))
        }
    }

    @Test fun activeOrUnknownFinalMaskIsReportedWithoutDroppingTheOtherProfilesOrLeakingData() {
        for ((mask, expected) in listOf(
            """{"tcp":[{"type":"private-marker"}]}""" to ImportReason.MASK_HANDLER,
            """{"udp":[{}]}""" to ImportReason.MASK_TRANSPORT,
            """{"other":null}""" to ImportReason.MASK_UNKNOWN,
            """{"other":null,"tcp":[{}]}""" to ImportReason.MASK_UNKNOWN,
            """{"tcp":[{}],"unknown":[]}""" to ImportReason.MASK_UNKNOWN,
            """{"tcp":false}""" to ImportReason.MASK_INVALID,
            """{"tcp":[{},false]}""" to ImportReason.MASK_INVALID,
            """{"quicParams":[]}""" to ImportReason.MASK_INVALID,
            """{"tcp":1.5}""" to ImportReason.MASK_INVALID,
            """{"quicParams":2147483648}""" to ImportReason.MASK_INVALID,
            "[]" to ImportReason.MASK_INVALID, "null" to ImportReason.MASK_INVALID,
        )) {
            val mixed = parseSubscriptionReport(withMask(mask) + "\n" + tls)
            assertEquals(listOf(Vless.parseLine(tls)), mixed.profiles)
            assertEquals(listOf(SkippedLine(1, expected)), mixed.skipped)
            assertFalse(mixed.toString().contains("private-marker"))
            val structured = parseSubscriptionReport(jsonWithMask(mask))
            assertTrue(structured.profiles.isEmpty())
            assertEquals(mapOf(expected to 1), structured.counts)
        }
    }

    @Test fun finalMaskNeverOverridesValidationOrAcceptsAmbiguousInput() {
        for (raw in listOf("", """{"tcp":[],"tcp":[]}""", """{"tcp":[{}],"tcp":[]}""",
            "{}{}", """{"udp":[],}""", "[".repeat(900))) {
            assertEquals(ImportReason.MASK_INVALID, Vless.classifyLine(withMask(raw)).reason)
        }
        val neutral = withMask("{}")
        assertEquals(ImportReason.MASK_INVALID, Vless.classifyLine("$neutral&fm=%7B%7D").reason)
        assertEquals(ImportReason.MASK_INVALID, Vless.classifyLine("$neutral&%66m=%7B%7D").reason)
        assertEquals(ImportReason.MASK_INVALID, Vless.classifyLine("$tls&fm").reason)
        assertEquals(ImportReason.UNSAFE, Vless.classifyLine(withMask("{\u0000}")).reason)
        assertEquals(ImportReason.UNSAFE, Vless.classifyLine(neutral.replace("front.example", "edge.example%09")).reason)
        assertEquals(ImportReason.UNSAFE, Vless.classifyLine("$neutral&allowInsecure=true").reason)
        assertEquals(ImportReason.UNSUPPORTED_OPTION, Vless.classifyLine("$neutral&extra=1").reason)
    }

    @Test fun onlyExplicitlyDisabledLegacyMuxIsEquivalentToOmission() {
        val source = """{$xray,"mux":{"enabled":false},"streamSettings":{$identity}}"""
        val p = Vless.parse(source).single()
        assertEquals(p, Vless.parseLine(tls))
        assertFalse(outbound(p).has("mux"))
        assertEquals(p, Vless.parse("""{"outbounds":[$source]}""").single())
        for (bad in listOf("true", "null", "\"false\"", "false,\"concurrency\":8")) {
            assertTrue(Vless.parse(source.replace("false", bad)).isEmpty())
        }
    }
}
