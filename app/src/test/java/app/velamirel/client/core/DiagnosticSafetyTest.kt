package app.velamirel.client.core

import app.velamirel.client.autopilot.AutopilotUiState
import app.velamirel.client.dpi.DpiProxyUiState
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.warp.WarpUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticSafetyTest {
    @Test fun probeGenerationUsesTheSharedClockAndChecksVpnHandleAndTransport() {
        val wifi = ProbeLink(19, 8, ProbeTransport.WIFI)
        assertTrue(wifi.matchesVpnNetwork(19, "wifi_19", sharedGeneration = 8))
        assertFalse(wifi.matchesVpnNetwork(19, "wifi_19", sharedGeneration = 9))
        assertFalse(wifi.matchesVpnNetwork(null, "wifi_19", sharedGeneration = 8))
        assertFalse(wifi.matchesVpnNetwork(20, "wifi_19", sharedGeneration = 8))
        assertFalse(wifi.matchesVpnNetwork(19, "cell_19", sharedGeneration = 8))
        assertFalse(wifi.copy(handle = 0).matchesVpnNetwork(0, "wifi_0", sharedGeneration = 8))
    }

    @Test fun probeDiscardsAnOldOwnerAndCancelledOrInactiveStrategies() {
        val wifi = ProbeLink(19, 2, ProbeTransport.WIFI)
        val snap = AutopilotStatusSnapshot(state = "active", networkKey = "wifi_19_b3_vpn", synthesizedArgs = "automatic")
        val live = AutopilotUiState(snapshot = snap)
        assertEquals("automatic", live.liveProbeArgs(wifi, vpn = true, socks = false))
        assertEquals("", live.liveProbeArgs(wifi, vpn = false, socks = true))
        assertEquals("", live.liveProbeArgs(wifi, vpn = false, socks = false))
        assertEquals("", live.copy(enabled = false).liveProbeArgs(wifi, true, false))
        for (state in listOf("idle", "probing", "offline", "inconclusive")) {
            assertEquals("", live.copy(snapshot = snap.copy(state = state)).liveProbeArgs(wifi, true, false))
        }
        val socks = live.copy(snapshot = snap.copy(networkKey = "wifi_19_b30_standalone"))
        assertEquals("automatic", socks.liveProbeArgs(wifi, false, true))
        assertEquals("", socks.liveProbeArgs(wifi, true, true))
    }

    @Test fun probeAndDiagnosticsRequireTheSameNetworkKey() {
        val wifi = ProbeLink(19, 2, ProbeTransport.WIFI)
        for (key in listOf("wifi_1", "wifi_190_b3_vpn", "wifi_19_broken_vpn", "cell_19_b3_vpn", "default")) {
            val live = AutopilotUiState(snapshot = AutopilotStatusSnapshot(
                state = "active", networkKey = key, synthesizedArgs = "wrong",
            ))
            assertEquals("", live.liveProbeArgs(wifi, true, false))
            assertEquals(AutopilotStatusSnapshot(), live.forNetwork(wifi.networkKey).snapshot)
        }
        assertEquals("cell_19", wifi.copy(transport = ProbeTransport.MOBILE).networkKey)
        assertEquals(null, wifi.copy(transport = ProbeTransport.OTHER).networkKey)
    }

    @Test fun ethernetUsesTheWiredVpnHandleAndDoesNotBorrowWifiEvidence() {
        val cable = ProbeLink(42, 3, ProbeTransport.ETHERNET)
        assertTrue(cable.matchesVpnNetwork(42, "wifi_42", 3))
        assertFalse(cable.matchesVpnNetwork(19, "wifi_19", 3))
        val old = AutopilotStatusSnapshot(networkKey = "wifi_19_b3_vpn", state = "active", synthesizedArgs = "old")
        val live = AutopilotUiState(enabled = true, snapshot = old)
        assertEquals("", live.liveProbeArgs(cable, true, false))
        assertEquals("old", live.copy(snapshot = old.copy(networkKey = "wifi_42_b3_vpn")).liveProbeArgs(cable, true, false))
        val text = report(transport = ProbeTransport.ETHERNET, netKey = "wifi_42", snapshot = old)
        assertTrue(text.contains("Ethernet (LAN) | net=wifi_42"))
    }

    private fun report(
        logs: List<String> = emptyList(),
        limit: Int = Int.MAX_VALUE,
        transport: ProbeTransport? = ProbeTransport.WIFI,
        netKey: String = "wifi_19",
        vpnActive: Boolean = true,
        tuning: VelaTuningSettings = VelaTuningSettings(),
        warp: WarpUiState = WarpUiState(),
        snapshot: AutopilotStatusSnapshot = AutopilotStatusSnapshot(),
        tun: TunTelemetrySnapshot? = null,
    ) = VelaDiagnosticsFormatter.buildReport(
        device = DeviceReportInfo(
            "Test", "Test", "Model", "device", "11", 30, "patch", "Stock", "build",
            "arm64-v8a", "app.velamirel.client", "1.0.1", "now",
        ),
        coreInfo = null,
        masqueReady = true,
        vpnActive = vpnActive,
        isMobileNetwork = false,
        networkKey = netKey,
        tuning = tuning,
        tunSnap = tun,
        warpState = warp,
        autopilotState = AutopilotUiState(snapshot = snapshot),
        dpiState = DpiProxyUiState(),
        tgState = TelegramProxyState(),
        logs = logs,
        batteryUnrestricted = false,
        batteryWarningAcknowledged = true,
        physicalTransport = transport,
        logLimit = limit,
    )

    @Test fun decisionAndHealthBelongOnlyToTheCurrentAutomaticDpiSession() {
        val snapshot = AutopilotStatusSnapshot(
            state = "active", networkKey = "wifi_19_b3_vpn",
            decisionAction = "kept", decisionReason = "check_incomplete", runtimeHealth = "data_stalls",
            historyScope = "provider", historySamples = 3, historyRating = 42, historyFailures = 1,
            ispAsn = "private_provider_id",
        )
        for (mode in TunnelRoutingMode.entries) {
            val automatic = mode == TunnelRoutingMode.DPI_ONLY || mode == TunnelRoutingMode.HYBRID_WARP_SPLIT
            for (limit in listOf(10, Int.MAX_VALUE)) {
                val text = report(snapshot = snapshot, warp = WarpUiState(mode = mode), limit = limit)
                assertFalse("private_provider_id" in text)
                assertEquals(automatic, "scope=provider | rating=42/100 | checks=3 | failed=1" in text)
                assertEquals(automatic, "action=kept | reason=check_incomplete | runtimeHealth=data_stalls" in text)
            }
        }
        val dpi = WarpUiState(mode = TunnelRoutingMode.DPI_ONLY)
        val mixed = report(snapshot = snapshot.copy(decisionReason = "untrusted"), warp = dpi)
        assertTrue("runtimeHealth=data_stalls" in mixed)
        assertTrue("hs=- | bps=-" in mixed)
        assertFalse("untrusted" in mixed || "action=kept" in mixed)
        val other = report(snapshot = snapshot, warp = dpi, netKey = "cell_19", transport = ProbeTransport.MOBILE)
        assertFalse("runtimeHealth" in other || "scope=provider" in other)
        val old = report(snapshot = snapshot.copy(state = "probing", fromCache = true), warp = dpi)
        assertFalse("runtimeHealth" in old || "scope=provider" in old)
        val escalated = report(snapshot = snapshot.copy(state = "warp_recommended"), warp = dpi)
        assertTrue("runtimeHealth=data_stalls" in escalated)
        assertFalse("action=kept" in escalated)
    }

    @Test fun masqueReportsNativeBytesAndDnsOnceInPreviewAndExport() {
        for ((transport, tag) in listOf("http2" to "masque_h2", "http3" to "masque_h3")) {
            val warp = WarpUiState(
                mode = TunnelRoutingMode.FULL_WARP_AWG, runtimeMode = TunnelRoutingMode.FULL_WARP_MASQUE,
                awgConnected = true, masqueEnrolled = true,
                masqueStatus = MasqueStatusSnapshot(
                    phase = "connected", transport = transport, txBytes = 349, rxBytes = 997, smartDnsQueries = 19,
                ),
            )
            val mirror = TunTelemetrySnapshot(
                running = true, warpMode = tag, awgConnected = true, awgHandshakes = 1,
                awgTxBytes = 349, awgRxBytes = 997, dnsQueries = 19, awgEscalatedH2 = transport == "http2",
            )
            val oldAwg = mirror.copy(warpMode = "full_tunnel", awgRxBytes = 889)
            for (tun in listOf(mirror, oldAwg, null)) {
                val file = report(warp = warp, tun = tun)
                val preview = report(warp = warp, tun = tun, limit = VelaDiagnosticsFormatter.PREVIEW_LINES)
                assertEquals(file.substringBefore("[Журнал событий"), preview.substringBefore("[Журнал событий"))
                assertTrue("байты MASQUE=↑349 B / ↓997 B" in file)
                assertEquals(1, file.lines().count { "↑349 B / ↓997 B" in it })
                assertTrue("masqueId=да" in file && "MASQUE DNS" in file && "q=19" in file)
                for (stale in listOf("Байты AWG", "Байты DPI", "Пакеты TUN", "TUN потоки", "TUN DPI",
                    "awgUp=", "h2Esc=", "Статистика   : запросов=", "889 B")) {
                    assertFalse(stale, stale in file)
                }
            }
        }
    }

    @Test fun masqueStartupAndStoppedVpnDoNotPublishOldTraffic() {
        val awg = TunTelemetrySnapshot(running = true, warpMode = "full_tunnel", awgTxBytes = 741)
        val masque = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_MASQUE)
        val waiting = report(warp = masque, tun = awg)
        assertTrue("MASQUE       : ожидание данных" in waiting)
        assertFalse("741 B" in waiting || "байты MASQUE=" in waiting || "awgUp=" in waiting)
        val stopped = report(
            vpnActive = false, tun = awg,
            warp = masque.copy(mode = TunnelRoutingMode.FULL_WARP_AWG, masqueStatus = MasqueStatusSnapshot(txBytes = 798)),
        )
        assertFalse("741 B" in stopped || "798 B" in stopped || "Пакеты TUN" in stopped || "awgUp=" in stopped)
    }

    @Test fun awgHandshakeDnsPayloadAndFreshTcpDataAreSeparateObservations() {
        val live = TunTelemetrySnapshot(
            running = true, warpMode = "full_tunnel", awgConnected = true, awgHandshakes = 3,
            awgSampleNetwork = "cell_7", awgRxBytes = 1200, dnsQueries = 5, dnsRttMs = 10,
        )
        fun evidence(tun: TunTelemetrySnapshot, vararg lines: String) = report(
            logs = lines.toList(), transport = ProbeTransport.MOBILE, netKey = "cell_7", tun = tun,
            warp = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_AWG),
        ).lineSequence().single { it.startsWith("Туннель ") }
        val empty = evidence(live, "vela-awg: awg_path gen=7 session=1 dns_syn_ack=1 dns_udp=0 dns_tcp=0")
        assertTrue("рукопожатие=подтверждено | DNS=неизвестно | RX=неизвестно" in empty)
        val dns = "vela-awg: awg_path gen=7 session=1 dns_syn_ack=1 dns_udp=1 dns_tcp=0"
        assertTrue("DNS=данные с порта 53 | RX=неизвестно" in evidence(live, dns))
        assertTrue("DNS=неизвестно" in evidence(live, dns, "vela-awg: connected via next"))
        val data = live.copy(awgTcpDataPackets = 2L, awgTcpDataAgeMs = 30_000L)
        assertTrue("RX=TCP за 30 с" in evidence(data))
        assertTrue("RX=неизвестно" in evidence(data.copy(awgTcpDataAgeMs = 30_001L)))
        assertTrue("RX=неизвестно" in evidence(data.copy(awgIssueAgeMs = 20, awgIssueCount = 1)))
        assertTrue("рукопожатие=неизвестно | DNS=неизвестно | RX=неизвестно" in
            evidence(data.copy(awgSampleNetwork = "cell_6"), dns))
    }

    @Test fun masqueNeedsCurrentSessionEvidenceForDnsAndData() {
        val snapshot = MasqueStatusSnapshot(
            phase = "connected", transport = "http2", txBytes = 60, rxBytes = 100, smartDnsQueries = 21,
        )
        fun evidence(status: MasqueStatusSnapshot, vararg lines: String) = report(
            logs = lines.toList(),
            warp = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_MASQUE, masqueStatus = status),
        ).lineSequence().single { it.startsWith("Туннель ") }
        val dns = "masque_dns upstream=reply fin=after_reply"
        val rx = "[APP/masque] endpoint_data=confirmed tx=http2"
        val noProof = "DNS=неизвестно | RX=неизвестно"
        assertTrue("рукопожатие=подтверждено | $noProof" in evidence(snapshot))
        assertTrue("DNS=ответ получен | RX=неизвестно" in evidence(snapshot, dns))
        assertTrue("DNS=неизвестно | RX=обмен подтверждён" in evidence(snapshot, rx))
        assertTrue(noProof in evidence(snapshot, dns, rx, "[APP/vpn] physical handover"))
        assertTrue(noProof in evidence(snapshot, dns, rx, "[APP/masque] tcp_dns tx=http2 bridge=rust"))
        assertTrue(noProof in evidence(snapshot.copy(reconnectCount = 1L), dns, rx))
        assertTrue(noProof in evidence(snapshot.copy(transport = "http3"), rx))
        assertTrue(noProof in evidence(snapshot.copy(phase = "error"), dns, rx))
    }

    @Test fun previousNetworkEscalationDoesNotReportAnAwgOutage() {
        val warp = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_AWG)
        val stale = TunTelemetrySnapshot(
            running = true, warpMode = "full_tunnel", awgEscalatedH2 = true, awgSampleNetwork = "cell_7",
        )
        assertFalse("AWG_UNREACHABLE" in report(warp = warp, tun = stale))
        val boundary = listOf("vela-awg: UDP unreachable after 3 endpoints", "[APP/vpn] physical handover")
        assertFalse("AWG_UNREACHABLE" in report(warp = warp, tun = stale.copy(awgSampleNetwork = "wifi_19"), logs = boundary))
        assertTrue("AWG_UNREACHABLE" in report(warp = warp, tun = stale, logs = boundary + boundary.first()))
    }

    @Test fun switchingBackFromMasqueIgnoresOldHttp2EscalationAndBytes() {
        val warp = WarpUiState(
            mode = TunnelRoutingMode.FULL_WARP_MASQUE, runtimeMode = TunnelRoutingMode.FULL_WARP_AWG,
            masqueStatus = MasqueStatusSnapshot(phase = "connected", transport = "http2", txBytes = 861),
        )
        val old = TunTelemetrySnapshot(running = true, warpMode = "masque_h2", awgTxBytes = 861, awgEscalatedH2 = true)
        val waiting = report(warp = warp, tun = old)
        assertFalse("861 B" in waiting || "h2Esc=" in waiting || "AWG_UNREACHABLE" in waiting)
        assertTrue("mode=full_warp_awg transport=n/a" in waiting)
        val awg = report(warp = warp, tun = old.copy(warpMode = "full_tunnel", awgTxBytes = 451))
        assertTrue("AWG_UNREACHABLE" in awg && "Байты AWG    : ↑451 B / ↓0 B" in awg)
        assertFalse("861 B" in awg)
    }

    @Test fun dpiHybridAndFullAwgKeepPacketsAndBytesSeparate() {
        val dpi = TunTelemetrySnapshot(running = true, tunRxPkts = 8, tunTxPkts = 11, txBytes = 67, rxBytes = 82)
        val hybrid = dpi.copy(warpMode = "selective_split", awgTxBytes = 349, awgRxBytes = 997)
        val awg = hybrid.copy(warpMode = "full_tunnel", txBytes = 0, rxBytes = 0)
        for ((mode, sample) in listOf(
            TunnelRoutingMode.DPI_ONLY to dpi,
            TunnelRoutingMode.HYBRID_WARP_SPLIT to hybrid,
            TunnelRoutingMode.FULL_WARP_AWG to awg,
        )) {
            val text = report(warp = WarpUiState(mode = mode), tun = sample)
            assertTrue("Пакеты TUN   : rx=8 | tx=11" in text)
            assertTrue("Байты DPI    : ↑${sample.txBytes} B / ↓${sample.rxBytes} B" in text)
            if (mode == TunnelRoutingMode.DPI_ONLY) {
                assertFalse("Байты AWG" in text || "awgUp=" in text)
            } else {
                assertTrue("Байты AWG    : ↑349 B / ↓997 B" in text)
            }
            assertFalse("байты MASQUE=" in text)
        }
    }

    @Test fun directQuicTelemetrySeparatesLateRepliesDataAndTcpHints() {
        val sample = requireNotNull(VelaNative.parseTunTelemetryJson(
            """{"running":true,"directQuicSent":9,"directQuicReply":8,"directQuicData":6,
                "directQuicTimeout":3,"directQuicFallback":2}"""
        ))
        for ((mode, tag) in listOf(
            TunnelRoutingMode.DPI_ONLY to "disabled",
            TunnelRoutingMode.HYBRID_WARP_SPLIT to "selective_split",
        )) {
            val text = report(warp = WarpUiState(mode = mode), tun = sample.copy(warpMode = tag))
            val line = text.lineSequence().single { it.startsWith("Прямой QUIC") }
            assertTrue("потоков=9" in line && "с ответом=8" in line && "получили ≥16 КиБ=6" in line)
            assertTrue("без ответа в срок=3" in line && "подсказок перейти на TCP=2" in line)
        }
        val dpi = WarpUiState(mode = TunnelRoutingMode.DPI_ONLY)
        assertFalse("Прямой QUIC" in report(warp = dpi, tun = sample, vpnActive = false))
        assertFalse("Прямой QUIC" in report(warp = dpi, tun = sample, transport = null))
        val awg = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_AWG)
        assertFalse("Прямой QUIC" in report(warp = awg, tun = sample.copy(warpMode = "full_tunnel")))
        val masque = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_MASQUE)
        assertFalse("Прямой QUIC" in report(warp = masque, tun = sample))
    }

    @Test fun legacyQuicDropsAreLocalPolicyOnly() {
        val legacy = VelaNative.parseTunTelemetryJson("""{"running":true,"droppedQuic":42}""")
        assertEquals(TunTelemetrySnapshot(running = true, droppedQuic = 42), legacy)
        val text = report(warp = WarpUiState(mode = TunnelRoutingMode.DPI_ONLY), tun = legacy)
        assertTrue("dropQuic=42 (пакеты UDP/443, отброшенные локальным правилом)" in text)
        assertFalse("Прямой QUIC" in text)
    }

    @Test fun previewAndExportShareCrashHistoryAndSignalWindow() {
        val now = System.currentTimeMillis()
        val logs = listOf(
            "[APP/lifecycle] previous_process_exit reason=crash code=4 timestamp_ms=$now",
            "upstream fail sni=www.youtube.com",
        ) + List(500) { "ordinary event" } + "upstream fail sni=i.ytimg.com" + List(145) { "new" }
        val preview = report(logs, VelaDiagnosticsFormatter.PREVIEW_LINES)
        val file = report(logs)
        assertEquals(file.substringBefore("[Журнал событий"), preview.substringBefore("[Журнал событий"))
        assertTrue(preview.contains("RECENT_APP_CRASHES (1)"))
        assertTrue(preview.contains("ytFails=0 upstreamFails=1"))
        assertTrue(preview.contains("batteryRestricted=true"))
        assertFalse(preview.contains("BATTERY_RESTRICTED"))
        assertFalse(preview.contains("ordinary event"))
        assertTrue(file.contains("ordinary event"))
    }

    @Test fun largePreviewDropsWholeRowsButFileKeepsThem() {
        val logs = listOf("earlier " + "x".repeat(150_000), "last event")
        val preview = report(logs, VelaDiagnosticsFormatter.PREVIEW_LINES)
        assertTrue(preview.contains("last event"))
        assertFalse(preview.contains("earlier"))
        assertTrue(report(logs).contains("earlier"))
    }

    @Test fun disconnectedAndOtherLinksNeverClaimWifiOrAnOldOperator() {
        val old = AutopilotStatusSnapshot(networkKey = "wifi_19_b3_vpn", ispAsn = "AS123", handshakeMs = 901)
        for (link in listOf(null, ProbeTransport.OTHER)) {
            val text = report(transport = link, snapshot = old, vpnActive = false)
            assertFalse(text.contains("Wi-Fi"))
            assertFalse(text.contains("wifi_19"))
            assertFalse(text.contains("AS123"))
            assertFalse(text.contains("hs=901ms"))
        }
        val mobile = report(transport = ProbeTransport.MOBILE, netKey = "cell_20", snapshot = old, vpnActive = false)
        assertTrue(mobile.contains("Мобильная | net=cell_20"))
        assertFalse(mobile.contains("AS123"))
        assertTrue(report(snapshot = old).contains("AS123"))
    }

    @Test fun recoveredNetworkDoesNotInheritAnOldVerdict() {
        val current = AutopilotStatusSnapshot(
            networkKey = "wifi_19_b3_vpn",
            diagnosis = "dpi_bypass_active",
            state = "locked",
        )
        val text = report(listOf("autopilot: regional_whitelist detected"), snapshot = current)
        assertFalse(text.contains("[ERR] REGIONAL_WHITELIST"))
        assertTrue(text.contains("whitelist=1"))
        val recovered = report(
            logs = listOf("all AWG endpoints failed"),
            warp = WarpUiState(mode = TunnelRoutingMode.FULL_WARP_AWG),
            tun = TunTelemetrySnapshot(running = true, warpMode = "full_tunnel", awgConnected = true),
        )
        assertFalse(recovered.contains("AWG_UNREACHABLE"))
        assertEquals(0, VelaProblemAnalyzer.scanLogSignals(listOf("""{"awgEscalatedH2":false}""")).awgUnreachable)
    }

    @Test fun runningModeAndConnectedMasqueTakePrecedenceOverOldErrors() {
        val text = report(
            logs = listOf("masque: fatal error TUNNEL_CLOSED"),
            warp = WarpUiState(
                mode = TunnelRoutingMode.FULL_WARP_AWG,
                runtimeMode = TunnelRoutingMode.FULL_WARP_MASQUE,
                masqueStatus = MasqueStatusSnapshot(phase = "connected", transport = "http2", errorCode = "TUNNEL_CLOSED"),
            ),
        )
        assertTrue(text.contains("mode=full_warp_masque transport=http2"))
        assertFalse(text.contains("MASQUE_H3_STALL"))
    }

    @Test fun aRecoveredMasqueTunnelIsNotAStallEvenAfterManyReconnects() {
        fun summary(phase: String, latency: Long) = report(
            warp = WarpUiState(
                mode = TunnelRoutingMode.FULL_WARP_MASQUE,
                masqueStatus = MasqueStatusSnapshot(
                    phase = phase, transport = "http3", reconnectCount = 8, dnsLatencyMs = latency,
                ),
            ),
        )
        val recovered = summary("connected", 51)
        assertFalse(recovered.contains("MASQUE_H3_STALL"))
        assertFalse(recovered.contains("MASQUE_DNS_SLOW"))
        val slow = summary("connected", 2800)
        assertTrue(slow.contains("MASQUE_DNS_SLOW"))
        assertFalse(slow.contains("MASQUE_H3_STALL"))
        assertTrue(summary("error", 0).contains("MASQUE_H3_STALL"))
    }

    @Test fun malformedOrLongQuotedValuesCannotOverflowOrRevealContent() {
        val longValue = "z".repeat(85_000) + "\\\"still hidden"
        val safe = VelaDiagnosticsFormatter.redactSensitiveLogLine(
            """begin {"identityJson":"$longValue","ok":true,"secret":"dummy"}"""
        )
        assertEquals("""begin {"identityJson":"[REDACTED]","ok":true,"secret":"[REDACTED]"}""", safe)
        val truncated = VelaDiagnosticsFormatter.redactSensitiveLogLine("""begin {"token":"$longValue""")
        assertEquals("begin {\"token\":\"[REDACTED]\"", truncated)
        val nested = VelaDiagnosticsFormatter.redactSensitiveLogLine("""begin {"identityJson":{"private_key":"dummy"}}""")
        assertFalse(nested.contains("dummy"))
    }

    @Test fun exportedEventsAndStrategyOmitCredentialsButRetainOrdinaryArguments() {
        val text = report(
            logs = listOf(
                "Cookie: session=dummyCookie; other=dummyOther",
                "X-Api-Key: dummyApi",
                """{"accessToken":"dummyAuth","refresh_token":"dummyRefresh"}""",
                "Proxy-Authorization: Token dummyHeader",
                "proxy=socks5://dummyUser:dummyPassword@example.test:1080",
            ),
            tuning = VelaTuningSettings(dpiCustomArgs = "--ttl 4 token=dummyArg"),
        )
        assertFalse(text.contains("dummy"))
        assertTrue(text.contains("--ttl 4"))
        assertTrue(text.contains("socks5://[REDACTED]@example.test:1080"))
    }
}
