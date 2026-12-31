package app.velamirel.xraylab

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class JsonCompatibility180Test {
    private val id = "00000000-0000-4000-8000-000000000001"
    private val xray = """"protocol":"vless","settings":{"address":"node.example","port":443,"id":"$id"}"""
    private val sing = """"type":"vless","server":"node.example","server_port":443,"uuid":"$id","tls":{"enabled":true}"""
    private val early = """"max_early_data":512,"early_data_header_name":"Sec-WebSocket-Protocol""""

    private fun stream(profile: Profile) = JsonParser.parseString(
        checkNotNull(Vless.parseStoredLine(profile.subscriptionLink())).config("192.0.2.1")
    ).asJsonObject.getAsJsonArray("outbounds").single().asJsonObject.getAsJsonObject("streamSettings")

    @Test fun singBoxHeaderEarlyDataMatchesNativeWsAndSurvivesPersistence() {
        val first = """{$sing,"transport":{"type":"ws","path":"/feed",$early}}"""
        val second = """{$xray,"streamSettings":{"security":"tls","network":"ws",
            "wsSettings":{"path":"/feed?ed=512","acceptProxyProtocol":false,"heartbeatPeriod":0}}}"""
        val report = parseSubscriptionReport("""{"outbounds":[$first,$second]}""")
        assertEquals(1, report.counts[ImportReason.DUPLICATE])
        val profile = report.profiles.single()
        val expected = Vless.parse("vless://$id@node.example:443?security=tls&type=ws&path=%2Ffeed%3Fed%3D512").single()
        assertEquals(expected, profile)
        assertEquals("/feed?ed=512", stream(profile)["wsSettings"].asJsonObject["path"].asString)
        val root = Vless.parse("""{$sing,"transport":{"type":"ws",$early}}""").single()
        assertEquals("/?ed=512", stream(root)["wsSettings"].asJsonObject["path"].asString)
    }

    @Test fun earlyDataCannotChangeModeOrOverrideExactPath() {
        for (fields in listOf(
            early.replace("512", "4097"), early.replace("512", "-1"), early.replace("512", "\"512\""),
            early.replace("512", "1.5"), early.replace("Sec-WebSocket-Protocol", "Other"),
            "$early,\"path\":\"/ws?ed=2\"", """"max_early_data":512""", """"early_data_header_name":"Sec-WebSocket-Protocol"""",
        )) assertTrue(Vless.parse("""{$sing,"transport":{"type":"ws",$fields}}""").isEmpty())
    }

    @Test fun nativeAlpnStringAndDisabledTransportDefaultsDeduplicate() {
        val defaults = """"alpn":"h2,http/1.1","disableSystemRoot":false,"enableSessionResumption":false,
            "pinnedPeerCertSha256":"","verifyPeerCertByName":"","echConfigList":"""""
        val first = """{$xray,"streamSettings":{"security":"tls","tlsSettings":{$defaults},
            "tcpSettings":{"acceptProxyProtocol":false}}}"""
        val second = """{$xray,"streamSettings":{"security":"tls","tlsSettings":{"alpn":["h2","http/1.1"]}}}"""
        val report = parseSubscriptionReport("[$first,$second]")
        assertEquals(1, report.counts[ImportReason.DUPLICATE])
        val restored = stream(report.profiles.single())
        assertEquals(listOf("h2", "http/1.1"), restored["tlsSettings"].asJsonObject["alpn"].asJsonArray.map { it.asString })
        for (invalid in listOf(
            first.replace("false", "true"), first.replace("h2,http/1.1", "h2,unknown"),
            first.replace("\"h2,http/1.1\"", "[\"h2,http/1.1\"]"),
            first.replace("\"pinnedPeerCertSha256\":\"\"", "\"pinnedPeerCertSha256\":\"pin\""),
            first.replace("\"echConfigList\":\"\"", "\"echConfigList\":\"active\""),
        )) assertTrue(Vless.parse(invalid).isEmpty())
    }

    @Test fun onlyOmittedEquivalentGrpcOptionsCanBeNormalized() {
        val config = """{$xray,"streamSettings":{"security":"tls","network":"grpc",
            "grpcSettings":{"serviceName":"svc","idle_timeout":0,"health_check_timeout":0,
            "permit_without_stream":false,"initial_windows_size":0,"user_agent":""}}}"""
        val profile = Vless.parse(config).single()
        assertEquals("svc", stream(profile)["grpcSettings"].asJsonObject["serviceName"].asString)
        assertEquals(1, parseSubscriptionReport(config.replace("false", "true")).counts[ImportReason.UNSUPPORTED_OPTION])
        for (bad in listOf(config.replace(":0", ":1"),
            config.replace(":0", ":\"0\""), config.replace("\"user_agent\":\"\"", "\"user_agent\":\"custom\""),
        )) assertTrue(Vless.parse(bad).isEmpty())
    }
}
