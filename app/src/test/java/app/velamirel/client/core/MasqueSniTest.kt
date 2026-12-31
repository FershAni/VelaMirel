package app.velamirel.client.core

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MasqueSniTest {
    private val names = MasqueSni.presets + listOf(null, "edge-1.example", "xn--e1afmkfd.xn--p1ai")

    @Test fun catalogContainsEveryProposedDomainOnceInItsRegion() {
        val russian = setOf(
            "ya.ru", "yandex.ru", "rutube.ru", "vk.ru", "vk.com", "mail.ru", "2gis.com", "max.ru",
            "telemost.yandex.ru", "ozon.ru", "gosuslugi.ru", "apteka.ru", "2gis.ru", "avito.ru",
            "auto.ru", "dzen.ru", "kinopoisk.ru", "hh.ru", "lenta.ru", "gazeta.ru", "championat.com",
            "live.vkvideo.ru", "vk.me", "web.max.ru", "yandex.com", "yandex.net", "fd.oneme.ru",
        )
        val foreign = setOf(
            "chatgpt.com", "www.apple.com", "www.google.com", "www.cloudflare.com", "cdn.jsdelivr.net",
            "cloudflare-dns.com", "example.org", "www.microsoft.com", "www.bing.com", "www.wikipedia.org",
            "aws.amazon.com", "deepseek.com", "cdnjs.cloudflare.com", "google.com", "googleapis.com",
        )
        assertEquals(27, MasqueSni.russian.size)
        assertEquals(15, MasqueSni.foreign.size)
        assertEquals(russian, MasqueSni.russian.toSet())
        assertEquals(foreign, MasqueSni.foreign.toSet())
        assertEquals(42, MasqueSni.presets.size)
        assertEquals(42, MasqueSni.presets.toSet().size)
        assertEquals(russian + foreign, MasqueSni.presets.toSet())
    }

    @Test fun presetsAndCustomNamesUseCanonicalHostnames() {
        for (preset in MasqueSni.presets) assertEquals(preset, MasqueSni.normalizeCustom(preset))
        assertEquals("edge-1.example", MasqueSni.normalizeCustom("  EdGe-1.EXAMPLE\t"))
        assertEquals("xn--e1afmkfd.xn--p1ai", MasqueSni.normalizeCustom("Пример.РФ"))
        assertEquals("xn--e1afmkfd.xn--p1ai", MasqueSni.normalizeCustom("xn--e1afmkfd.xn--p1ai"))
    }

    @Test fun invalidInputIsRejectedWithoutExtractingAHostname() {
        for (raw in listOf(
            "", "  ", "https://edge.example", "edge.example/path", "edge.example:443",
            "user@edge.example", "192.0.2.1", "2001:db8::1", "[2001:db8::1]:443",
            "localhost", ".example", "edge..example", "edge.example.", "edge.123",
            "-edge.example", "edge-.example", "a_b.example", "*.example", "a b.example",
            "xn--a.example", "a\u200Bb.example", "a\nb.example",
        )) {
            assertNull(raw, MasqueSni.normalizeCustom(raw))
        }
    }

    @Test fun labelAndTotalLengthLimitsApplyAfterIdnEncoding() {
        val label = "a".repeat(63)
        val longest = "$label.$label.$label.${"b".repeat(61)}"
        assertEquals(longest, MasqueSni.normalizeCustom(longest))
        assertNull(MasqueSni.normalizeCustom(longest + "b"))
        assertNull(MasqueSni.normalizeCustom("${label}a.example"))
        assertNull(MasqueSni.normalizeCustom("${"я".repeat(60)}.example"))
        assertNull(MasqueSni.normalizeCustom("$label.$label.$label.${"я".repeat(56)}"))
    }

    @Test fun h2RecoveryRequiresARequestForTheSameSniIncludingAutomaticMode() {
        assertTrue(MasqueSni.forceH2(true, "", ""))
        assertTrue(MasqueSni.forceH2(true, "Edge.EXAMPLE", "edge.example"))
        assertFalse(MasqueSni.forceH2(false, "ya.ru", "ya.ru"))
        assertFalse(MasqueSni.forceH2(false, "", ""))
        assertFalse(MasqueSni.forceH2(true, "ya.ru", "chatgpt.com"))
        assertFalse(MasqueSni.forceH2(true, "", "edge.example"))
        assertFalse(MasqueSni.forceH2(true, "edge.example", ""))
    }

    @Test fun errorsAllowOnlyShortAsciiCodesAndNeverEchoDomainOrMessage() {
        assertEquals("", MasqueSni.safeErrorCode(null))
        assertEquals("", MasqueSni.safeErrorCode(""))
        for (code in listOf("0", "HTTP3_Timeout-1", "x".repeat(64))) {
            assertEquals(code, MasqueSni.safeErrorCode(code))
        }
        for (code in listOf("x".repeat(65), " ", " eof", "edge.example", "tls:failed", "error\n", "сбой")) {
            assertEquals("other", MasqueSni.safeErrorCode(code))
        }
    }

    @Test fun automaticAddressKeepsSniAcrossH3HintsNativeRetryAndH2Fallback() {
        val hint = "192.0.2.7"
        for (sni in names) {
            val base = start(sni, "http3")
            for (source in listOf("quic", "history")) {
                val preferred = MasqueEndpointAttempt(hint, source).payload(base, "http3")
                assertWire(preferred, sni, "http3", v4 = hint)
            }
            val native = MasqueEndpointAttempt()
            assertWire(native.payload(base, "http3"), sni, "http3")
            assertWire(native.payload(base, "http2"), sni, "http2")
            assertWire(native.payload(start(sni, "http2"), "http2"), sni, "http2")
        }
    }

    @Test fun explicitAddressAndSniSurviveBothTransportsAndH2Fallback() {
        val native = MasqueEndpointAttempt()
        for (sni in names) {
            for ((v4, v6) in listOf("192.0.2.9" to null, null to "2001:db8::9")) {
                val h3 = start(sni, "http3", v4, v6)
                assertWire(native.payload(h3, "http3"), sni, "http3", v4, v6)
                assertWire(native.payload(h3, "http2"), sni, "http2", v4, v6)
                val h2 = start(sni, "http2", v4, v6)
                assertWire(native.payload(h2, "http2"), sni, "http2", v4, v6)
            }
        }
    }

    @Test fun dnsOverridesCannotReplaceOrSupplyTheTunnelName() {
        for (sni in names) {
            assertWire(start(sni, "http3", ai = true), sni, "http3")
            assertWire(start(sni, "http3", warp = "https://warp.example/dns-query"), sni, "http3")
            assertWire(start(sni, "http3", provider = "https://provider.example/dns-query"), sni, "http3")
        }
    }

    private fun start(
        sni: String?, transport: String, v4: String? = null, v6: String? = null,
        ai: Boolean = false, warp: String? = null, provider: String? = null,
    ) = MasqueConfigBuilder.buildStartPayload(
        transport = transport, ipPolicy = "auto", allowLan = false,
        customEndpointV4 = v4, customEndpointV6 = v6, sni = sni,
        warpOverrideUrl = warp, providerUrl = provider, aiDotSni = "dns.example",
        aiSplitEnabled = ai, gameDnsEnabled = false, youtubeEuDoh = false, customSmartDomains = emptyList(),
    )

    private fun assertWire(
        payload: MasqueStartConfigPayload, sni: String?, transport: String, v4: String? = null, v6: String? = null,
    ) {
        val json = JsonParser.parseString(MasqueConfigBuilder.buildConfigJson(payload)).asJsonObject
        assertEquals(sni, payload.sni)
        assertEquals(sni, json.get("sni")?.asString)
        assertEquals(transport, json.get("transport").asString)
        assertEquals(v4, json.get("customEndpointV4")?.asString)
        assertEquals(v6, json.get("customEndpointV6")?.asString)
    }
}
