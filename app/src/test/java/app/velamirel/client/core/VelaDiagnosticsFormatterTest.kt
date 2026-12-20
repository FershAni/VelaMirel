package app.velamirel.client.core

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
    fun redactsDohQueryTokensBearerLicenseAndShowsMasqueSni() {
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

        val report = VelaDiagnosticsFormatter.buildReport(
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
                masqueSni = "custom.sni.example",
                warpEndpointPreset = "auto",
                customWarpEndpoint = "1.2.3.4:500",
            ),
            tunSnap = null,
            warpState = app.velamirel.client.warp.WarpUiState(),
            autopilotState = app.velamirel.client.autopilot.AutopilotUiState(),
            dpiState = app.velamirel.client.dpi.DpiProxyUiState(),
            tgState = app.velamirel.client.tg.TelegramProxyState(),
            logs = emptyList(),
        )
        assertTrue("expected masqueSni in report: $report", report.contains("masqueSni=custom.sni.example"))
        assertTrue("expected auto endpoint when preset != custom: $report", report.contains("endpoint=auto"))
        assertFalse("stale custom endpoint must not leak when preset=auto: $report", report.contains("1.2.3.4:500"))
    }
}
