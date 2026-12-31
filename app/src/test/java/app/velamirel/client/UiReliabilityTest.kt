package app.velamirel.client

import app.velamirel.client.core.CustomStrategyProbeResult
import app.velamirel.client.core.DomainProbeItem
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeChannelStatus
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.ProbeUnavailable
import app.velamirel.client.settings.VelaBackupManager
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.tg.RotationResult
import app.velamirel.client.tg.TelegramProxyState
import app.velamirel.client.tg.proxyLinkForPort
import app.velamirel.client.tg.rotateProxyKey
import app.velamirel.client.ui.screens.diagnosticSection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class UiReliabilityTest {
    @Test fun activeRotationRestartsAndUpdatesBothLinks() = runBlocking {
        val old = VelaSettingsStore.generateTgDdSecret()
        val fresh = VelaSettingsStore.generateTgDdSecret()
        assertTrue(fresh.matches(Regex("dd[0-9a-f]{32}")))
        assertNotEquals(old, fresh)
        var stored = old
        var state = TelegramProxyState(running = true, listenPort = 1443, secret = old)
        val result = rotateProxyKey(old, fresh, true, { stored = it; true }) {
            state = state.copy(secret = stored)
            state.secret == it
        }
        assertEquals(RotationResult.ACTIVE, result)
        for (port in listOf(1443, 1082, 1444, 1445)) {
            assertTrue(state.proxyLinkForPort(port)!!.endsWith("secret=$fresh"))
        }
    }

    @Test fun stoppedRotationOnlyPersists() = runBlocking {
        var stored = "old"
        val result = rotateProxyKey(stored, "new", false, { stored = it; true }) { error("unexpected restart") }
        assertEquals(RotationResult.SAVED, result)
        assertEquals("new", stored)
    }

    @Test fun failedRestartRecoversOldListener() = runBlocking {
        var stored = "old"
        val attempts = mutableListOf<String>()
        val result = rotateProxyKey(stored, "new", true, { stored = it; true }) {
            attempts += stored
            if (it == "new") error("failed start")
            true
        }
        assertEquals(listOf("new", "old"), attempts)
        assertEquals(RotationResult.RESTORED, result)
        assertEquals("old", stored)
    }

    @Test fun failedWriteRestoresMemoryAndDoesNotInterruptListener() = runBlocking {
        var stored = "old"
        var starts = 0
        assertEquals(RotationResult.RESTORED, rotateProxyKey(stored, "new", true,
            { stored = it; it == "old" }, { starts++; true }))
        assertEquals(0, starts)
        assertEquals("old", stored)
        assertEquals(RotationResult.ERROR, rotateProxyKey("old", "new", true, { true }, { false }))
    }

    @Test fun diagnosticFormatsAcceptTheActualStringArguments() {
        for (folder in listOf("values", "values-ru")) {
            val doc = javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(java.io.File("src/main/res/$folder/strings.xml"))
            val xpath = javax.xml.xpath.XPathFactory.newInstance().newXPath()
            for (id in listOf("diag_recent_crashes_title", "diag_private_dns_title", "diag_app_whitelist_title", "diag_cache_usage", "diag_cache_removed")) {
                val template = xpath.evaluate("/resources/string[@name='$id']", doc)
                assertTrue(String.format(java.util.Locale.US, template, "1234", "5678").contains("1234"))
            }
        }
    }

    @Test fun diagnosticsFailIndependentlyAndKeepPrivateDataOutOfErrors() {
        val errors = mutableListOf<String>()
        assertNull(diagnosticSection<String>("preview", { errors.add(it) }) { error("sensitive content") })
        assertEquals("ok", diagnosticSection("analysis", { errors.add(it) }) { "ok" })
        assertEquals(listOf("section=preview error=IllegalStateException"), errors)
        assertThrows(CancellationException::class.java) {
            diagnosticSection<Unit>("analysis", {}) { throw CancellationException() }
        }
    }

    @Test fun homePreferenceIsIndependentOfExpertAndLanSettings() {
        assertFalse(VelaTuningSettings(expertMode = true).showSocks5OnHome)
        fun parse(fields: String) = VelaBackupManager.parseBackupJson(
            """{"app":"velamirel","schemaVersion":1,"settings":{$fields}}"""
        )
        val parsed = parse(""""showSocks5OnHome":true,"lanProxyEnabled":false""")
        assertEquals(true, parsed.showSocks5OnHome)
        assertEquals(false, parsed.lanProxyEnabled)
        assertNull(parse(""""lanProxyEnabled":true""").showSocks5OnHome)
    }

    @Test fun oneDomainIsNotCompleteYoutubeAccess() {
        assertEquals("probe_error", NetworkModeProbe.domainPairStatus(null).detail)
        fun status(passed: Int, total: Int = 2) = NetworkModeProbe.domainPairStatus(
            CustomStrategyProbeResult(ok = true, domainsPassed = passed, domainsTotal = total, handshakeMs = 43)
        )
        assertTrue(status(2).ok)
        assertFalse(status(1).ok)
        assertEquals(1, status(1).domainsPassed)
        assertEquals(0, status(0).rttMs)
        assertEquals("probe_error", status(0, 0).detail)
    }

    @Test fun missingDomainRttDoesNotTurnTotalDurationIntoALatency() {
        val partial = CustomStrategyProbeResult(
            ok = false, domainsPassed = 1, domainsTotal = 2, totalMs = 3900L, handshakeMs = 84,
            domains = listOf(DomainProbeItem(host = "failed.example", ok = false, rttMs = 12)),
        )
        val handshake = NetworkModeProbe.domainPairStatus(partial)
        assertEquals(84, handshake.rttMs)
        assertEquals("dpi_handshake", handshake.detail)
        val duration = NetworkModeProbe.domainPairStatus(partial.copy(handshakeMs = 0))
        assertEquals(3900, duration.rttMs)
        assertEquals("dpi_total", duration.detail)
        val success = NetworkModeProbe.domainPairStatus(partial.copy(
            domains = partial.domains + DomainProbeItem(host = "ok.example", ok = true, rttMs = 115),
        ))
        assertEquals(115, success.rttMs)
        assertEquals("", success.detail)
        assertEquals("", NetworkModeProbe.domainPairStatus(partial.copy(domainsPassed = 0)).detail)
    }

    @Test fun separateTlsResultCannotMaskWarpIdentityFailure() {
        for (tls in listOf(ProbeChannelStatus(true, 23, "H2"), ProbeChannelStatus(false, 0, "timeout"))) {
            assertEquals(
                ProbeChannelStatus(false, 0, "warp_pin_mismatch"),
                NetworkModeProbe.http2Status(tls, "server_pin_mismatch"),
            )
        }
    }

    @Test fun staleAndDisconnectedNetworksInvalidateResults() {
        val wifi = ProbeLink(42, 3, ProbeTransport.WIFI)
        NetworkModeProbe.requireSameLink(wifi, wifi)
        for (next in listOf(null, wifi.copy(handle = 44), wifi.copy(generation = 4), wifi.copy(transport = ProbeTransport.MOBILE))) {
            assertThrows(ProbeUnavailable::class.java) { NetworkModeProbe.requireSameLink(wifi, next) }
        }
    }

    @Test fun authenticatedHttp2AndDnsHavePriorityOverSeparateTlsProbe() {
        val tls = ProbeChannelStatus(true, 92, "H2")
        assertEquals(tls, NetworkModeProbe.http2Status(tls, null))
        assertEquals(tls, NetworkModeProbe.http2Status(tls, "probe_unavailable"))
        val failed = ProbeChannelStatus(false, 0, "unreachable")
        val reply = NetworkModeProbe.http2Status(failed, "connected dns=reply dns_ms=47 fin=after_reply")
        assertEquals(ProbeChannelStatus(true, 47, "warp_dns_reply"), reply)
        assertEquals(ProbeChannelStatus(true, 0, "warp_connected"),
            NetworkModeProbe.http2Status(tls, "connected dns=unavailable dns_ms=980"))
        assertThrows(ProbeUnavailable::class.java) { NetworkModeProbe.http2Status(tls, "network_changed") }
    }

    @Test fun quicReplyMustMatchRequestAndContainVersions() {
        val request = ByteArray(23) { it.toByte() }
        val reply = ByteArray(27).apply {
            this[0] = 0xc0.toByte()
            this[5] = 8
            this[14] = 8
            request.copyInto(this, 6, 15, 23)
            request.copyInto(this, 15, 6, 14)
            this[26] = 1
        }
        assertTrue(NetworkModeProbe.isValidQuicVersionNegotiationReply(reply, 27, request))
        for (len in 0..26) assertFalse(NetworkModeProbe.isValidQuicVersionNegotiationReply(reply, len, request))
        reply[6] = 0
        assertFalse(NetworkModeProbe.isValidQuicVersionNegotiationReply(reply, 27, request))
        assertFalse(NetworkModeProbe.isValidQuicVersionNegotiationReply(ByteArray(88), 88))
    }
}
