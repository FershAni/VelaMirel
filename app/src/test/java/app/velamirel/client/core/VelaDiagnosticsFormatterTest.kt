package app.velamirel.client.core

import app.velamirel.client.warp.WarpUiState
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VelaDiagnosticsFormatterTest {

    @Test
    fun redactsIdentityJsonAndPrivateKeysWithoutBreakingSafeFields() {
        val leaked = """[07:09:36.415] [APP/masque] registerFree ok; inspect={"ok":true,"identityJson":"{\"private_key\":\"MHcCAQEEIAncv/M5IZrmwLUvLHNMnCo6HQ8eDaVu/h1JTi8L50X0oAoGCCqGSM49AwEHoUQDQg"""
        val clean = VelaDiagnosticsFormatter.redactSensitiveLogLine(leaked)
        assertFalse("private_key material must not survive: $clean", clean.contains("MHcCAQEE"))
        assertFalse("raw key fragment must not survive: $clean", clean.contains("IAncv/M5"))
        assertTrue("redaction marker missing: $clean", clean.contains("[REDACTED]"))
        assertTrue("non-sensitive prefix preserved: $clean", clean.contains("registerFree ok"))

        val kvLine = "err token=supersecret123 privateKey=MIGHAgEAabcd== presharedKey=AAAA1111BBBB2222== ok=true"
        val cleanKv = VelaDiagnosticsFormatter.redactSensitiveLogLine(kvLine)
        assertFalse(cleanKv.contains("supersecret123"))
        assertFalse(cleanKv.contains("MIGHAgEAabcd"))
        assertFalse(cleanKv.contains("AAAA1111BBBB2222"))
        assertTrue(cleanKv.contains("token=[REDACTED]"))
        assertTrue(cleanKv.contains("privateKey=[REDACTED]"))
        assertTrue(cleanKv.contains("presharedKey=[REDACTED]"))
        assertTrue(cleanKv.contains("ok=true"))
    }

    @Test
    fun redactsDohQueryTokensBearerAndLicense() {
        val urlLine = "doh url=https://dns.example/dns-query?token=abc123&key=xyz789&dns=AAABAA"
        val cleanUrl = VelaDiagnosticsFormatter.redactSensitiveLogLine(urlLine)
        assertFalse(cleanUrl.contains("abc123"))
        assertFalse(cleanUrl.contains("xyz789"))
        assertTrue(cleanUrl.contains("token=[REDACTED]"))
        assertTrue(cleanUrl.contains("key=[REDACTED]"))
        assertTrue(cleanUrl.contains("dns=AAABAA"))

        val authLine = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig license=AAAA-BBBB-CCCC"
        val cleanAuth = VelaDiagnosticsFormatter.redactSensitiveLogLine(authLine)
        assertFalse(cleanAuth.contains("eyJhbGciOiJIUzI1NiJ9"))
        assertFalse(cleanAuth.contains("AAAA-BBBB-CCCC"))
        assertTrue(cleanAuth.contains("[REDACTED]"))
    }

    private fun report(sni: String, warp: WarpUiState = WarpUiState(), logs: List<String> = emptyList()) =
        VelaDiagnosticsFormatter.buildReport(
            device = DeviceReportInfo(
                manufacturer = "Test",
                brand = "Test",
                model = "Model",
                deviceCode = "dev",
                androidRelease = "15",
                sdkInt = 35,
                securityPatch = "2026-01-01",
                osSkin = "Stock",
                buildDisplay = "BUILD",
                primaryAbi = "arm64-v8a",
                appId = "app.velamirel.client",
                appVersion = "1.0.0-alpha4",
                generatedAt = "2026-12-19 00:00:00 +0300",
            ),
            coreInfo = null,
            masqueReady = true,
            vpnActive = true,
            isMobileNetwork = false,
            networkKey = "wifi_1",
            tuning = app.velamirel.client.settings.VelaTuningSettings(
                masqueSni = sni,
                warpEndpointPreset = "auto",
                customWarpEndpoint = "1.2.3.4:500",
            ),
            tunSnap = null,
            warpState = warp,
            autopilotState = app.velamirel.client.autopilot.AutopilotUiState(),
            dpiState = app.velamirel.client.dpi.DpiProxyUiState(),
            tgState = app.velamirel.client.tg.TelegramProxyState(),
            logs = logs,
        )

    @Test
    fun callEvidenceIsExplicitlyLimitedToPacketObservations() {
        val noTrace = report("", logs = listOf("telegram_test mtproto=CONNECTED call_route=AWG"))
        assertTrue(noTrace.contains("Звонки Telegram: качество не проверялось"))
        assertFalse(noTrace.contains("Наблюдения UDP"))
        val trace = "call_udp path=masque kind=telegram_dc out=3 back=1 rejected=0"
        val withTrace = report("", logs = listOf(trace))
        assertTrue(withTrace.contains("Наблюдения UDP"))
        assertTrue(withTrace.contains("IPv4 и IPv6"))
        assertTrue(withTrace.contains("TURN send/data"))
        assertTrue(withTrace.contains("без привязки к конкретному звонку"))
        assertTrue(withTrace.contains(trace))
        assertTrue(withTrace.contains("качество не проверялось"))
    }

    @Test
    fun reportsAutomaticSniAndOmitsInactiveCustomEndpoint() {
        val report = report("")
        assertTrue("expected [AUTO-DIAGNOSIS] header in report: $report", report.contains("[AUTO-DIAGNOSIS]"))
        assertTrue("masqueSni=auto" in report)
        assertTrue("expected auto endpoint when preset != custom: $report", report.contains("endpoint=auto"))
        assertFalse("stale custom endpoint must not leak when preset=auto: $report", report.contains("1.2.3.4:500"))
    }

    private fun reportWithMasqueError(sni: String, previous: String) =
        report(
            sni,
            WarpUiState(
                runtimeMode = TunnelRoutingMode.FULL_WARP_MASQUE,
                lastError = "connection failed for $previous",
                masqueStatus = MasqueStatusSnapshot(
                    phase = "error", transport = "http3",
                    errorCode = "TLS_ERROR:$previous", errorMessage = "handshake failed for ${previous.uppercase()}:443",
                ),
            ),
            logs = listOf(
                "[APP/masque] poll result tx=http3 err=TLS_ERROR/$previous",
                "[00:01:02.345] [APP/masque] H3 QUIC fatal error (TLS_ERROR/$previous) -> switching to HTTP/2",
                "[APP/masque] starting tx=http2 sni=auto",
                "[APP/dpi] error for other.example",
            ),
        )

    @Test
    fun reportsManualSniWithoutRepeatingItInMasqueErrorsOrLogs() {
        val sni = "custom.sni.example"
        val report = reportWithMasqueError(sni, sni)
        assertTrue("masqueSni=manual" in report)
        assertFalse(report.contains(sni, ignoreCase = true))
        assertTrue("connection failed for [REDACTED]" in report)
        assertTrue("TLS_ERROR:[REDACTED]" in report)
        assertTrue("handshake failed for [REDACTED]:443" in report)
        assertTrue("poll result tx=http3 err=TLS_ERROR/[REDACTED]" in report)
    }

    @Test
    fun switchingToAnotherSniOrAutoStillHidesPreviousMasqueErrors() {
        val previous = "old-2.sni.example"
        for (next in listOf("next.example", "")) {
            val report = reportWithMasqueError(next, previous)
            assertFalse(report.contains(previous, ignoreCase = true))
            assertTrue("connection failed for [REDACTED]" in report)
            assertTrue("handshake failed for [REDACTED]:443" in report)
            assertTrue("poll result tx=http3 err=TLS_ERROR/[REDACTED]" in report)
            assertTrue("[00:01:02.345] [APP/masque] H3 QUIC fatal error (TLS_ERROR/[REDACTED])" in report)
            assertTrue("[APP/masque] starting tx=http2 sni=auto" in report)
            assertTrue("[APP/dpi] error for other.example" in report)
        }
    }
}
