package app.velamirel.client.core

import app.velamirel.client.settings.VelaBackupManager
import app.velamirel.client.settings.VelaTuningSettings
import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MasqueAddressTest {
    private fun parse(fields: String) = VelaBackupManager.parseBackupJson(
        """{"app":"velamirel","schemaVersion":1,"settings":$fields}""",
    )

    private fun export(tuning: VelaTuningSettings) = VelaBackupManager.encodeBackupJson(
        tuning, TunnelRoutingMode.FULL_WARP_MASQUE, DpiPreset.MOBILE_LTE, autopilotEnabled = false,
    )

    @Test
    fun explicitMasqueAddressSurvivesRestoreWithAnIndependentAwgPort() {
        val parsed = parse(
            """{"warpEndpointPreset":"custom","customWarpEndpoint":"192.0.2.1:1014",
               "masqueEndpoint":"[2001:db8::4]:443","masqueTransport":"http2","masqueSni":"vpn.example"}""",
        )
        assertTrue(parsed.ok)
        val restored = VelaBackupManager.planRestore(parsed, VelaTuningSettings(), isMobile = true).tuning
        val fields = JsonParser.parseString(export(restored)).asJsonObject.getAsJsonObject("settings")
        assertEquals("192.0.2.1:1014", fields.get("customWarpEndpoint").asString)
        assertEquals("custom", fields.get("warpEndpointPreset").asString)
        assertEquals("http2", fields.get("masqueTransport").asString)
        assertEquals("vpn.example", fields.get("masqueSni").asString)
        assertTrue(fields.has("masqueEndpoint"))
        assertEquals("2001:db8::4", fields.get("masqueEndpoint").asString)
    }

    @Test
    fun invalidMasqueAddressRejectsTheEntireBackup() {
        for (invalid in listOf(" ", "192.0.2.1:1014", "[2001:db8::4]:80", "server.example", "256.0.0.1")) {
            val parsed = parse("""{"masqueTransport":"http2","masqueEndpoint":"$invalid"}""")
            assertFalse(invalid, parsed.ok)
            assertEquals("masqueEndpoint", parsed.invalidField)
            assertEquals(0, parsed.importedKeys)
        }
    }

    @Test
    fun newFieldsRejectContainersAndCoercionBeforeApplyingOtherSettings() {
        val common = listOf("{}", "[]", "1", "0")
        val malformed = mapOf(
            "masqueEndpoint" to common + listOf("true", "false"),
            "telegramWebViaAwg" to common + listOf("\"true\"", "\"false\"", "\"\""),
        )
        for ((key, values) in malformed) {
            for (raw in values) {
                val parsed = parse("""{"masqueTransport":"http2","$key":$raw}""")
                assertFalse("$key=$raw", parsed.ok)
                assertEquals(key, parsed.invalidField)
                assertEquals(0, parsed.importedKeys)
            }
        }
    }

    @Test
    fun telegramWebOptionRoundTripsAsBooleanAndSurvivesOlderPartialBackups() {
        assertFalse(VelaTuningSettings().telegramWebViaAwg)
        for (enabled in listOf(true, false)) {
            val source = VelaTuningSettings(telegramWebViaAwg = enabled, masqueEndpoint = "192.0.2.1")
            val encoded = export(source)
            val settings = JsonParser.parseString(encoded).asJsonObject.getAsJsonObject("settings")
            val flag = settings.getAsJsonPrimitive("telegramWebViaAwg")
            assertTrue(flag.isBoolean)
            assertEquals(enabled, flag.asBoolean)
            val parsed = VelaBackupManager.parseBackupJson(encoded)
            assertTrue(parsed.ok)
            assertEquals(enabled, parsed.telegramWebViaAwg)
            val current = source.copy(telegramWebViaAwg = !enabled)
            val restored = VelaBackupManager.planRestore(parsed, current, isMobile = true).tuning
            assertEquals(enabled, restored.telegramWebViaAwg)
            assertEquals(source.masqueEndpoint, restored.masqueEndpoint)
            val old = parse("""{"masqueTransport":"http3"}""")
            val partial = VelaBackupManager.planRestore(old, restored, isMobile = false).tuning
            assertEquals(enabled, partial.telegramWebViaAwg)
        }
    }

    @Test
    fun oldBackupMigratesOnlyAnActiveMasqueCompatibleAddress() {
        val cases = listOf(
            """{"warpEndpointPreset":"162.159.198.1:443"}""" to "162.159.198.1",
            """{"warpEndpointPreset":"custom","customWarpEndpoint":"[2001:db8::4]:443"}""" to "2001:db8::4",
            """{"warpEndpointPreset":"custom","customWarpEndpoint":"192.0.2.1:1014"}""" to "",
            """{"warpEndpointPreset":"auto","customWarpEndpoint":"192.0.2.1:443"}""" to "",
        )
        for ((fields, expected) in cases) {
            val parsed = parse(fields)
            assertTrue(fields, parsed.ok)
            val restored = VelaBackupManager.planRestore(parsed, VelaTuningSettings(), isMobile = false).tuning
            assertEquals(fields, expected, restored.masqueEndpoint)
        }
    }

    @Test
    fun partialBackupPreservesManualAddressButExplicitAutoWinsOverLegacyPreset() {
        val manual = VelaTuningSettings(
            warpEndpointPreset = "162.159.198.1:443",
            masqueEndpoint = "192.0.2.2",
            masqueTransport = "http3",
            masqueSni = "vpn.example",
        )
        val partial = parse("""{"masqueTransport":"http2"}""")
        val changed = VelaBackupManager.planRestore(partial, manual, isMobile = false).tuning
        assertEquals("192.0.2.2", changed.masqueEndpoint)
        assertEquals("http2", changed.masqueTransport)
        val automatic = manual.copy(masqueEndpoint = "")
        val parsed = VelaBackupManager.parseBackupJson(export(automatic))
        assertTrue(parsed.ok)
        val restored = VelaBackupManager.planRestore(parsed, manual, isMobile = true).tuning
        assertEquals("", restored.masqueEndpoint)
        assertEquals(manual.warpEndpointPreset, restored.warpEndpointPreset)
        assertEquals(manual.masqueSni, restored.masqueSni)
        assertEquals(manual.masqueTransport, restored.masqueTransport)
    }

    @Test
    fun normalizedAddressesReachTheCorrectNativeAddressFamily() {
        for (raw in listOf("192.0.2.2", "192.0.2.2:443")) {
            val address = requireNotNull(MasqueAddress.normalize(raw))
            assertEquals("192.0.2.2", address)
            assertEquals(address to null, MasqueConfigBuilder.sanitizeMasqueEndpoints(address))
        }
        for (raw in listOf("2001:db8::4", "[2001:db8::4]:443")) {
            val address = requireNotNull(MasqueAddress.normalize(raw))
            assertEquals("2001:db8::4", address)
            assertEquals(null to address, MasqueConfigBuilder.sanitizeMasqueEndpoints(address))
        }
    }

    @Test
    fun manualMasqueResultsDoNotBiasAutoOrAnotherAddressAndPreserveAwgHistory() {
        val provider = DiagnosticProvider("a".repeat(64), "Carrier", true)
        val manual = VelaTuningSettings(masqueEndpoint = "192.0.2.1")
        val session = DiagnosticSession(true, 7L, 2L, 2L, TunnelRoutingMode.FULL_WARP_MASQUE)
        val stamp = DiagnosticStamp(provider, session, 0L, ProtocolHistory.options(manual))
        val ok = ProbeChannelStatus(true, 85)
        val report = NetworkTestReport(
            link = ProbeLink(123L, 4L, ProbeTransport.MOBILE),
            dpi = ok, awg = ok.copy(handshakeOnly = true), quic = ok,
            http2 = ok.copy(detail = "warp_dns_reply"), recommendedMode = null, reasonKey = "",
        )
        val window = ProtocolWindow()
        val now = 1_800_000_000_000L
        ProtocolHistory.summarize(window, stamp, manual, now, "", report, true, AwgObservation(AwgTrafficState.NO_DATA))
        fun history(settings: VelaTuningSettings) = ProtocolHistory.previous(window, provider, settings, now)
        assertTrue(history(manual).endsWith("awg_handshake=1/1 quic=1/1 h2_dns=1/1"))
        for (address in listOf("", "192.0.2.2")) {
            val other = manual.copy(masqueEndpoint = address)
            assertFalse(ProtocolHistory.options(manual) == ProtocolHistory.options(other))
            assertEquals(ProtocolHistory.awgScope(manual), ProtocolHistory.awgScope(other))
            assertTrue(history(other).endsWith("awg_handshake=1/1 quic=0/0 h2_dns=0/0"))
        }
        assertTrue(history(manual.copy(warpEndpointPreset = "188.114.96.2:859"))
            .endsWith("awg_handshake=0/0 quic=1/1 h2_dns=1/1"))
    }
}
