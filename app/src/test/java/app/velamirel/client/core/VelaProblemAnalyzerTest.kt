package app.velamirel.client.core

import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.autopilot.autopilotStoreKey
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.warp.CustomAwgSummary
import app.velamirel.client.warp.WarpUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.Locale
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.xpath.XPathFactory

class VelaProblemAnalyzerTest {

    @Test
    fun whitelistDiagnosticTitleAcceptsAnalyzerDetailInBothLocales() {
        val report = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(
                appListType = "whitelist",
                excludedPackages = (1..4).map { "example.app$it" }.toSet(),
            ),
            tunSnap = null,
            warpState = WarpUiState(),
            autopilotState = AutopilotUiState(),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(),
            logs = emptyList(),
        )
        val detail = report.findings.single { it.code == ProblemCode.APP_WHITELIST_ACTIVE }.detail
        assertEquals("4", detail)
        val parser = DocumentBuilderFactory.newInstance().newDocumentBuilder()
        val xpath = XPathFactory.newInstance().newXPath()
        for ((folder, locale) in listOf("values" to Locale.ENGLISH, "values-ru" to Locale.forLanguageTag("ru"))) {
            val strings = parser.parse(File("src/main/res/$folder/strings.xml"))
            val template = xpath.evaluate("/resources/string[@name='diag_app_whitelist_title']", strings)
            assertTrue(folder, String.format(locale, template, detail).contains("4"))
        }
    }

    @Test
    fun storeKeySeparatesLinksRebootsAndStandalone() {
        val wifi = autopilotStoreKey(2, 41L, mobile = false, vpn = true)
        assertEquals(wifi, autopilotStoreKey(2, 41L, mobile = false, vpn = true))
        assertTrue(wifi != autopilotStoreKey(2, 42L, mobile = false, vpn = true))
        assertTrue(wifi != autopilotStoreKey(3, 41L, mobile = false, vpn = true))
        assertTrue(wifi != autopilotStoreKey(2, 41L, mobile = true, vpn = true))
        assertTrue(wifi != autopilotStoreKey(2, 41L, mobile = false, vpn = false))
        assertEquals("default", autopilotStoreKey(-1, 41L, mobile = false, vpn = true))
        assertEquals("default", autopilotStoreKey(2, null, mobile = false, vpn = true))
    }

    @Test
    fun dnsFailureDoesNotResurfaceAnOldWhitelistMessage() {
        val result = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(),
            tunSnap = null,
            warpState = WarpUiState(),
            autopilotState = AutopilotUiState(
                enabled = true,
                snapshot = AutopilotStatusSnapshot(state = "inconclusive", diagnosis = "dns_failed"),
            ),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(),
            logs = listOf("autopilot: regional_whitelist detected", "autopilot: dns_failed"),
            batteryUnrestricted = true,
            oemAggressiveBgKiller = false,
        )
        assertTrue(result.findings.none { it.code == ProblemCode.REGIONAL_WHITELIST })
    }

    @Test
    fun unavailableBatteryReadingIsNotARestriction() {
        val report = VelaProblemAnalyzer.analyze(
            vpnActive = true, tuning = VelaTuningSettings(), tunSnap = null,
            warpState = WarpUiState(), autopilotState = AutopilotUiState(),
            dpiState = DpiProxyUiState(), tgState = TelegramProxyState(),
            logs = emptyList(), batteryUnrestricted = null, oemAggressiveBgKiller = true,
        )
        assertTrue(report.findings.none { it.code == ProblemCode.BATTERY_RESTRICTED })
        assertTrue("batteryRestricted=unknown" in VelaProblemAnalyzer.formatSummaryHeader(report))
    }

    @Test
    fun acknowledgedBatteryWarningIsHiddenWithoutChangingAndroidStatus() {
        val result = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(),
            tunSnap = null,
            warpState = WarpUiState(),
            autopilotState = AutopilotUiState(),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(),
            logs = emptyList(),
            batteryUnrestricted = false,
            oemAggressiveBgKiller = true,
            batteryWarningAcknowledged = true,
        )
        assertTrue(result.batteryRestricted)
        assertTrue(result.findings.none { it.code == ProblemCode.BATTERY_RESTRICTED })
    }

    @Test
    fun countsOnlyDistinctRecentSystemCrashRecords() {
        val now = 1_790_000_000_000L
        val crash = "[APP/lifecycle] previous_process_exit reason=crash code=4 timestamp_ms=${now - 1000}"
        val logs = listOf(
            crash,
            crash,
            "[APP/lifecycle] previous_process_exit reason=native_crash code=5 timestamp_ms=${now - 2000}",
            "[APP/lifecycle] previous_process_exit reason=crash code=4 timestamp_ms=${now - 90_000_000}",
            "[APP/lifecycle] previous_process_exit reason=package_updated code=16 timestamp_ms=${now - 4000}",
            "[APP/lifecycle] previous_process_exit reason=crash code=4 timestamp_ms=${now + 4000}",
        )
        assertEquals(2, VelaProblemAnalyzer.countRecentCrashes(logs, now))
    }

    @Test
    fun scanLogSignalsAggregatesAllKnownFailurePatterns() {
        val logs = listOf(
            "vela-tun: upstream fail dst=172.217.117.4:443 sni=youtubei.googleapis.com err=timeout",
            "vela-tun: upstream fail dst=176.59.127.15:443 sni=rr1---sn.googlevideo.com err=reset",
            "vela-tun: upstream fail dst=176.59.127.15:443 sni=www.youtube.com err=reset",
            "vela-tun: cascade exhausted dst=1.2.3.4:443",
            "masque: H3 QUIC mid-session stall detected -> switching to HTTP/2",
            "vela-awg: all AWG endpoints failed on cell_1",
            "vela-awg: UDP unreachable after 16 endpoints; continuing AWG endpoint rotation",
            "masque err: code=TUNNEL_CLOSED | msg=the CONNECT-IP tunnel closed",
            "autopilot: regional_whitelist detected",
            "[APP/tg_proxy] heartbeat detected dead listener; reviving",
            "[MIRRLY] ws timeout on DC2",
        )
        val s = VelaProblemAnalyzer.scanLogSignals(logs)
        assertEquals(3, s.ytFails)
        assertEquals(4, s.upstreamFails)
        assertEquals(1, s.masqueH3Blackholes)
        assertEquals(2, s.awgUnreachable)
        assertEquals(1, s.regionalWhitelistLogs)
        assertEquals(2, s.tgErrors)
    }

    @Test
    fun analyzerDetectsAllRulesAndReturnsHealthyWhenClean() {
        val clean = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(tgHttp80Enabled = false, appListType = "blacklist"),
            tunSnap = TunTelemetrySnapshot(running = true, awgConnected = true),
            warpState = WarpUiState(mode = TunnelRoutingMode.HYBRID_WARP_SPLIT),
            autopilotState = AutopilotUiState(enabled = true),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(running = false),
            logs = emptyList(),
            strictPrivateDnsHost = null,
            batteryUnrestricted = true,
        )
        assertEquals(listOf(ProblemCode.ALL_HEALTHY), clean.findings.map { it.code })
        assertTrue(VelaProblemAnalyzer.formatSummaryHeader(clean).contains("[OK] ALL_HEALTHY"))

        val complex = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(
                tgHttp80Enabled = true,
                appListType = "whitelist",
                excludedPackages = setOf("com.google.android.youtube"),
            ),
            tunSnap = TunTelemetrySnapshot(
                running = true,
                dpiZeroEof = 4,
                dpiThrottled16kb = 3,
                awgConnected = false,
            ),
            warpState = WarpUiState(
                mode = TunnelRoutingMode.DPI_ONLY,
            ),
            autopilotState = AutopilotUiState(
                enabled = false,
                snapshot = AutopilotStatusSnapshot(diagnosis = "regional_whitelist"),
            ),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(running = true),
            logs = listOf(
                "masque: H3 QUIC data blackhole detected -> switching to HTTP/2",
                "vela-tun: upstream fail dst=172.217.117.4:443 sni=googlevideo.com err=timeout",
                "vela-tun: upstream fail dst=172.217.117.4:443 sni=googlevideo.com err=timeout",
                "vela-tun: upstream fail dst=172.217.117.4:443 sni=googlevideo.com err=timeout",
                "vela-tun: upstream fail dst=172.217.117.4:443 sni=googlevideo.com err=timeout",
            ),
            strictPrivateDnsHost = "dns.adguard-dns.com",
            batteryUnrestricted = false,
            oemAggressiveBgKiller = true,
        )
        val codes = complex.findings.map { it.code }.toSet()
        assertTrue(ProblemCode.REGIONAL_WHITELIST in codes)
        assertTrue(ProblemCode.STRICT_PRIVATE_DNS in codes)
        assertTrue(ProblemCode.BATTERY_RESTRICTED in codes)
        assertTrue(ProblemCode.MASQUE_H3_STALL !in codes)
        assertTrue(ProblemCode.AUTOPILOT_OFF_DPI_FAIL in codes)
        assertTrue(ProblemCode.YOUTUBE_GGC_THROTTLE in codes)
        assertTrue(ProblemCode.APP_WHITELIST_ACTIVE in codes)
        val header = VelaProblemAnalyzer.formatSummaryHeader(complex)
        assertTrue(header.contains("[AUTO-DIAGNOSIS]"))
        assertTrue(header.contains("[ERR] REGIONAL_WHITELIST"))
        assertTrue(header.contains("ytFails=4"))

        // Custom profile failure vs AWG endpoint failure + TG errors in full WARP
        val customAwg = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(customAwgConfigEnabled = true, tgHttp80Enabled = false),
            tunSnap = TunTelemetrySnapshot(running = true, awgConnected = false),
            warpState = WarpUiState(
                mode = TunnelRoutingMode.FULL_WARP_AWG,
                customAwgSummary = CustomAwgSummary(label = "MyAWG", endpoint = "198.51.100.1:51820"),
            ),
            autopilotState = AutopilotUiState(enabled = false),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(running = true),
            logs = listOf("[APP/tg_proxy] error starting listener", "vela-awg: UDP unreachable after 3 endpoints"),
        )
        assertTrue(customAwg.findings.any { it.code == ProblemCode.CUSTOM_AWG_FAIL })
        assertTrue(customAwg.findings.any { it.code == ProblemCode.TG_BYPASS_IN_WARP })

        val unreachable = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(customAwgConfigEnabled = false, tgHttp80Enabled = false),
            tunSnap = TunTelemetrySnapshot(running = true, warpMode = "full_tunnel", awgConnected = false, awgEscalatedH2 = true),
            warpState = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_AWG),
            autopilotState = AutopilotUiState(enabled = false),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(running = false),
            logs = emptyList(),
        )
        assertTrue(unreachable.findings.any {
            it.code == ProblemCode.AWG_UNREACHABLE && it.action == ProblemAction.OPEN_WARP_SETTINGS
        })

        val masqueTunnelClosed = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(tgHttp80Enabled = false),
            tunSnap = TunTelemetrySnapshot(running = true, awgConnected = false),
            warpState = WarpUiState(
                mode = TunnelRoutingMode.FULL_WARP_MASQUE,
                masqueStatus = MasqueStatusSnapshot(
                    phase = "error",
                    transport = "http3",
                    errorCode = "TUNNEL_CLOSED",
                    errorMessage = "the CONNECT-IP tunnel closed",
                ),
            ),
            autopilotState = AutopilotUiState(enabled = false),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(running = false),
            logs = emptyList(),
        )
        val masqueFinding = masqueTunnelClosed.findings.first { it.code == ProblemCode.MASQUE_H3_STALL }
        assertEquals(ProblemSeverity.ERROR, masqueFinding.severity)
        assertTrue(masqueFinding.detail.contains("err=TUNNEL_CLOSED"))

        // winnie pooh scenario: stale Beeline errors before handover must not pollute healthy Wi-Fi session
        val wifiAfterHandover = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(tgHttp80Enabled = false, appListType = "blacklist"),
            tunSnap = TunTelemetrySnapshot(running = true, awgConnected = true, dpiHandshakeOk = 13, dpiZeroEof = 0),
            warpState = WarpUiState(mode = TunnelRoutingMode.HYBRID_WARP_SPLIT),
            autopilotState = AutopilotUiState(enabled = true),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(running = false),
            logs = listOf(
                "[19:16:50.023] [ERR] vela-tun: upstream fail dst=172.217.115.4:443 sni=youtubei.googleapis.com err=timeout",
                "[19:16:55.071] [ERR] vela-tun: upstream fail dst=172.217.115.4:443 sni=youtubei.googleapis.com err=timeout",
                "[19:17:00.383] [ERR] vela-tun: upstream fail dst=172.217.115.4:443 sni=youtubei.googleapis.com err=timeout",
                "[19:17:03.199] [ERR] vela-tun: upstream fail dst=142.251.157.17:443 sni=redirector.googlevideo.com err=timeout",
                "[19:17:44.051] [APP/masque] H3 QUIC fatal error (TUNNEL_CLOSED) -> switching to HTTP/2",
                "[20:03:17.762] [APP/vpn] tun0 established (masque=false v4=172.16.0.2)",
                "[20:03:20.432] [INFO] autopilot: winner label=flowseal_multirec_split",
            ),
        )
        assertEquals(listOf(ProblemCode.ALL_HEALTHY), wifiAfterHandover.findings.map { it.code })

        // Recovered MASQUE connected on HTTP/2 suppresses stale H3 blackhole warning
        val masqueRecovered = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(tgHttp80Enabled = false),
            tunSnap = TunTelemetrySnapshot(running = true, awgConnected = true),
            warpState = WarpUiState(
                mode = TunnelRoutingMode.FULL_WARP_MASQUE,
                masqueStatus = MasqueStatusSnapshot(
                    phase = "connected",
                    transport = "http2",
                ),
            ),
            autopilotState = AutopilotUiState(enabled = false),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(running = false),
            logs = listOf(
                "[19:17:44.051] [APP/masque] H3 QUIC fatal error (TUNNEL_CLOSED) -> switching to HTTP/2",
            ),
        )
        assertEquals(listOf(ProblemCode.ALL_HEALTHY), masqueRecovered.findings.map { it.code })

        // Alexey scenario: HttpUpgradeRejected / OpenWorkerCircuit triggers TG_BYPASS_IN_WARP
        val tgCircuitUnderMasque = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(tgHttp80Enabled = false),
            tunSnap = TunTelemetrySnapshot(running = true, awgConnected = true),
            warpState = WarpUiState(
                mode = TunnelRoutingMode.FULL_WARP_MASQUE,
                masqueStatus = MasqueStatusSnapshot(phase = "connected", transport = "http3"),
            ),
            autopilotState = AutopilotUiState(enabled = false),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(running = true),
            logs = listOf(
                "[20:03:28.020] [INFO] Recovery HttpUpgradeRejected -> OpenWorkerCircuit scope=kws2.havegreatday.co.uk level=1",
                "[20:03:30.168] [INFO] Recovery HttpUpgradeRejected -> OpenWorkerCircuit scope=kws2.fixtelega.co.uk level=1",
            ),
        )
        assertTrue(tgCircuitUnderMasque.signals.tgErrors >= 2)
        assertTrue(tgCircuitUnderMasque.findings.any { it.code == ProblemCode.TG_BYPASS_IN_WARP })

        // Hybrid YouTube->AWG failover active suppresses YOUTUBE_GGC_THROTTLE
        val ytFailoverSuppressed = VelaProblemAnalyzer.analyze(
            vpnActive = true,
            tuning = VelaTuningSettings(tgHttp80Enabled = false),
            tunSnap = TunTelemetrySnapshot(running = true, warpMode = "selective_split", awgConnected = true),
            warpState = WarpUiState(mode = TunnelRoutingMode.HYBRID_WARP_SPLIT),
            autopilotState = AutopilotUiState(enabled = true),
            dpiState = DpiProxyUiState(),
            tgState = TelegramProxyState(running = false),
            logs = listOf(
                "[20:06:13.412] [ERR] vela-tun: upstream fail dst=172.217.117.4:443 sni=youtubei.googleapis.com",
                "[20:06:14.412] [ERR] vela-tun: upstream fail dst=172.217.117.4:443 sni=youtubei.googleapis.com",
                "[20:06:15.412] [ERR] vela-tun: upstream fail dst=172.217.117.4:443 sni=youtubei.googleapis.com",
                "[20:06:16.032] [INFO] vela-tun: hybrid YouTube->AWG failover enabled (TSPU blocked DPI; RU apps stay direct)",
            ),
        )
        assertTrue(ytFailoverSuppressed.findings.none { it.code == ProblemCode.YOUTUBE_GGC_THROTTLE })
    }

    @Test
    fun scanLogSignalsCatchesMirrlyRequestGlobalResetAndInteractivePowerTelemetryCapsScreenOn() {
        val sig = VelaProblemAnalyzer.scanLogSignals(
            listOf(
                "[23:45:09.100] [WARN] [mirrly] Recovery TlsReset -> RequestGlobalReset scope=kws2.fixtelega.co.uk level=3",
                "[23:46:01.000] [WARN] [mirrly] reason-aware recovery exhausted",
            ),
        )
        assertEquals(2, sig.tgErrors)

        // Screen-ON normal thermal caps 1850 mA / 41 C so :1443 is never starved into SEVERE QoS Level 2
        val (capTemp, capUa) = app.velamirel.client.tg.VelaTelegramProxyController.sanitizeInteractivePowerTelemetry(
            screenOn = true,
            thermalStatus = 1,
            tempTenthsC = 410,
            rawMicroAmps = -1_850_000,
        )
        assertEquals(380, capTemp)
        assertEquals(-900_000, capUa)

        // Screen-OFF and severe OS thermal throttling pass through unmodified
        val (offTemp, offUa) = app.velamirel.client.tg.VelaTelegramProxyController.sanitizeInteractivePowerTelemetry(
            screenOn = false,
            thermalStatus = 0,
            tempTenthsC = 410,
            rawMicroAmps = -1_850_000,
        )
        assertEquals(410, offTemp)
        assertEquals(-1_850_000, offUa)

        val (sevTemp, sevUa) = app.velamirel.client.tg.VelaTelegramProxyController.sanitizeInteractivePowerTelemetry(
            screenOn = true,
            thermalStatus = 3,
            tempTenthsC = 450,
            rawMicroAmps = -1_850_000,
        )
        assertEquals(450, sevTemp)
        assertEquals(-1_850_000, sevUa)
    }
}
