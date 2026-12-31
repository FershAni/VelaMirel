package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoSetupSafetyTest {
    private val wifi = ProbeLink(42L, 3L, ProbeTransport.WIFI)
    private val full = ProbeChannelStatus(true, 50, domainsPassed = 2)
    private val failed = ProbeChannelStatus(false, 0, "timeout")
    private val handshake = ProbeChannelStatus(true, 40, handshakeOnly = true)

    private fun plan(
        tuning: VelaTuningSettings = VelaTuningSettings(),
        link: ProbeLink = wifi,
        youtube: ProbeChannelStatus = full,
        discord: ProbeChannelStatus = failed,
        awg: ProbeChannelStatus = failed,
        http2: ProbeChannelStatus = failed,
        telegram: ProbeChannelStatus = failed,
    ): AutoSetupProbePlan = VelaAutoSetupEngine.computePlan(
        isMobile = link.transport == ProbeTransport.MOBILE,
        youtubeDpi = youtube,
        discordDpi = discord,
        awg = awg,
        masqueH3 = failed,
        masqueH2 = http2,
        telegramDc = telegram,
        runetOk = true,
        tuning = tuning,
        link = link,
    )

    @Test fun appliedPreviewStillRejectsAnotherNetworkAfterSessionRestart() {
        val applied = plan()
        VelaAutoSetupEngine.requireCurrent(applied, wifi, applied = true)
        assertThrows(ProbeUnavailable::class.java) {
            VelaAutoSetupEngine.requireCurrent(applied, wifi.copy(generation = 4L), applied = true)
        }
    }

    @Test fun applyChecksNetworkIdentityGenerationTransportAndSlot() {
        val plan = plan()
        VelaAutoSetupEngine.requireCurrent(plan, wifi)
        for (now in listOf(null, wifi.copy(handle = 88L), wifi.copy(generation = 4L), wifi.copy(transport = ProbeTransport.MOBILE))) {
            val error = assertThrows(ProbeUnavailable::class.java) { VelaAutoSetupEngine.requireCurrent(plan, now) }
            assertTrue(error.changed)
        }
        assertThrows(ProbeUnavailable::class.java) { VelaAutoSetupEngine.requireCurrent(plan.copy(link = null), wifi) }
        assertThrows(ProbeUnavailable::class.java) { VelaAutoSetupEngine.requireCurrent(plan.copy(isMobile = true), wifi) }
    }

    @Test fun cableSharesTheWifiSlotButNotItsPendingResults() {
        val cable = wifi.copy(transport = ProbeTransport.ETHERNET)
        val current = VelaTuningSettings(
            modeSplitByNetwork = true,
            wifiRoutingMode = "dpi_only",
            mobileRoutingMode = "full_warp_awg",
        )
        val preview = plan(tuning = current, link = cable, youtube = failed, http2 = full)
        VelaAutoSetupEngine.requireCurrent(preview, cable)
        val applied = VelaAutoSetupEngine.buildAppliedTuning(current, TunnelRoutingMode.DPI_ONLY, preview)
        assertEquals("full_warp_masque", applied.wifiRoutingMode)
        assertEquals(current.mobileRoutingMode, applied.mobileRoutingMode)
        assertThrows(ProbeUnavailable::class.java) { VelaAutoSetupEngine.requireCurrent(preview, wifi) }
        assertThrows(ProbeUnavailable::class.java) {
            VelaAutoSetupEngine.requireCurrent(preview, cable.copy(generation = 4L))
        }
    }

    @Test fun oneOfTwoDomainsDoesNotBecomeAWorkingDpiPlan() {
        val partial = NetworkModeProbe.domainPairStatus(
            CustomStrategyProbeResult(ok = true, domainsTotal = 2, domainsPassed = 1),
        )
        val incomplete = plan(youtube = partial, discord = partial)
        assertNull(incomplete.recommendedMode)
        assertEquals("partial", incomplete.reasonKey)
        assertFalse(incomplete.recommendStandaloneTgProxy)
        assertEquals(TunnelRoutingMode.FULL_WARP_AWG, plan(youtube = partial, awg = handshake).recommendedMode)
        assertEquals("dpi_discord_only", plan(youtube = partial, discord = full).reasonKey)
    }

    private val site = DomainProbeItem("www.youtube.com", ok = true, rttMs = 82)
    private val preview = DomainProbeItem("i.ytimg.com", ok = true, rttMs = 56)
    private val cdn = DomainProbeItem("rr1---sn-a.googlevideo.com", ok = true, rttMs = 5)
    private val otherCdn = cdn.copy(host = "rr2---sn-b.googlevideo.com")

    private fun report(vararg hosts: DomainProbeItem) = CustomStrategyProbeResult(
        ok = hosts.any { it.ok },
        domainsTotal = hosts.size,
        domainsPassed = hosts.count { it.ok },
        domains = hosts.toList(),
    )

    @Test fun youtubeCountsOnlyTheRequiredPairRegardlessOfExtraHostsAndTheirOrder() {
        for ((result, servers) in listOf(
            report(site, preview) to YoutubeCdnChecks(0, 0),
            report(cdn, site, preview) to YoutubeCdnChecks(1, 1),
            report(otherCdn.copy(ok = false), preview, cdn, site) to YoutubeCdnChecks(1, 2),
            report(site, preview, cdn, otherCdn) to YoutubeCdnChecks(2, 2),
        )) {
            val status = NetworkModeProbe.youtubeDomainStatus(result)
            assertTrue(status.ok)
            assertEquals(2, status.domainsPassed)
            assertEquals(56, status.rttMs)
            assertEquals(servers, status.youtubeCdn)
            assertEquals(TunnelRoutingMode.DPI_ONLY, plan(youtube = status).recommendedMode)
        }
    }

    @Test fun allObservedVideoServersFailingMakesTheSuccessfulPairPartial() {
        for (result in listOf(
            report(site, preview, cdn.copy(ok = false)),
            report(site, preview, cdn.copy(ok = false), otherCdn.copy(ok = false)),
        )) {
            val status = NetworkModeProbe.youtubeDomainStatus(result)
            assertFalse(status.ok)
            assertTrue(status.partialDomainResponse)
            assertEquals(2, status.domainsPassed)
            assertEquals(YoutubeCdnChecks(0, result.domainsTotal - 2), status.youtubeCdn)
            assertNull(plan(youtube = status).recommendedMode)
            assertEquals("partial", plan(youtube = status).reasonKey)
            assertEquals(TunnelRoutingMode.FULL_WARP_AWG, plan(youtube = status, awg = handshake).recommendedMode)
        }
    }

    @Test fun videoServersCannotSubstituteForTheSiteOrThumbnails() {
        for (result in listOf(
            report(site.copy(ok = false), preview, cdn),
            report(site, preview.copy(ok = false), cdn, otherCdn),
            report(site.copy(ok = false), preview.copy(ok = false), cdn, otherCdn),
        )) {
            val status = NetworkModeProbe.youtubeDomainStatus(result)
            assertFalse(status.ok)
            assertTrue(status.partialDomainResponse)
            assertEquals(result.domains.count { it.ok && it.host in listOf(site.host, preview.host) }, status.domainsPassed)
            assertNull(plan(youtube = status).recommendedMode)
            assertEquals("partial", plan(youtube = status).reasonKey)
            assertEquals(TunnelRoutingMode.FULL_WARP_AWG, plan(youtube = status, awg = handshake).recommendedMode)
        }
    }

    @Test fun youtubeDoesNotReportACdnHandshakeAsPrimaryLatency() {
        val result = report(site.copy(rttMs = 0), preview.copy(ok = false), cdn)
            .copy(handshakeMs = 5, totalMs = 560)
        val status = NetworkModeProbe.youtubeDomainStatus(result)
        assertEquals(560, status.rttMs)
        assertEquals("dpi_total", status.detail)
        val failed = NetworkModeProbe.youtubeDomainStatus(
            report(site.copy(ok = false), preview.copy(ok = false), cdn.copy(ok = false)),
        )
        assertEquals(0, failed.domainsPassed)
        assertEquals(0, failed.rttMs)
        assertFalse(failed.partialDomainResponse)
        assertFalse(failed.ok)
    }

    @Test fun youtubeRejectsMissingDuplicateUnexpectedAndInconsistentDomainRows() {
        for (result in listOf(
            null, report(site, cdn), report(site, site.copy(host = "WWW.YouTube.COM."), cdn),
            report(site, preview, cdn.copy(host = "fakegooglevideo.com")),
            report(site, preview, cdn).copy(domainsPassed = 2),
            report(site, preview, cdn).copy(domainsTotal = 4),
            report(site, preview, cdn).copy(domains = emptyList()),
        )) {
            val status = NetworkModeProbe.youtubeDomainStatus(result)
            assertFalse(status.ok)
            assertNull(status.domainsPassed)
            assertEquals("probe_error", status.detail)
        }
        // Discord and other fixed pairs still reject extra rows.
        assertEquals("probe_error", NetworkModeProbe.domainPairStatus(report(site, preview, cdn)).detail)
    }

    @Test fun telegramTcpAloneNeverRecommendsAVpnMode() {
        val result = plan(youtube = failed, telegram = ProbeChannelStatus(true, 18, "tg_tcp"))
        assertNull(result.recommendedMode)
        assertEquals("telegram_only", result.reasonKey)
    }

    @Test fun authenticatedHttp2WorksEvenWhenPlatformTlsDidNot() {
        val confirmed = NetworkModeProbe.http2Status(failed, "connected dns=reply dns_ms=68")
        val chosen = plan(youtube = failed, http2 = confirmed)
        assertEquals(TunnelRoutingMode.FULL_WARP_MASQUE, chosen.recommendedMode)
        assertEquals("http2", chosen.recommendedMasqueTransport)
        assertEquals("warp_dns_reply", chosen.masqueH2.detail)
        assertEquals(68, chosen.masqueH2.rttMs)
    }

    @Test fun applyingAPlanPreservesDnsQuicAndTelegramChoices() {
        val base = VelaTuningSettings(
            dropQuicOn443 = false, dohEnabled = false, telegramSmartRouting = false,
            targetWarpSplitEnabled = false, modeSplitByNetwork = true, mobileRoutingMode = "full_warp_masque",
        )
        val plans = listOf(
            plan(base), plan(base, awg = handshake), plan(base, youtube = failed, awg = handshake),
            plan(base, youtube = failed, http2 = ProbeChannelStatus(true, 40, "H2")),
        )
        for (chosen in plans) {
            val result = VelaAutoSetupEngine.buildAppliedTuning(base, TunnelRoutingMode.FULL_WARP_AWG, chosen)
            assertFalse(result.dropQuicOn443)
            assertFalse(result.dohEnabled)
            assertFalse(result.telegramSmartRouting)
            assertEquals(chosen.recommendedMode == TunnelRoutingMode.HYBRID_WARP_SPLIT, result.targetWarpSplitEnabled)
            assertEquals(base.mobileRoutingMode, result.mobileRoutingMode)
            assertEquals(chosen.recommendedMode?.key, result.wifiRoutingMode)
        }
    }

    @Test fun strategyThatPassedTheProbeStaysActiveInItsSlot() {
        val current = VelaTuningSettings(
            dpiSplitByNetwork = true, dpiMobileManualStrategyActive = true, dpiMobileCustomArgs = "-s1",
        )
        val mobile = plan(current, wifi.copy(transport = ProbeTransport.MOBILE), awg = handshake)
        assertTrue(mobile.keepManualDpi)
        assertFalse(mobile.enableAutopilot)
        val applied = VelaAutoSetupEngine.buildAppliedTuning(current, TunnelRoutingMode.DPI_ONLY, mobile)
        assertTrue(applied.dpiMobileManualStrategyActive)
        assertEquals(current.dpiMobileCustomArgs, applied.dpiMobileCustomArgs)
        assertFalse(plan(current).keepManualDpi)
        assertTrue(plan(current).enableAutopilot)
    }

    @Test fun aFailedChannelDoesNotHideResultsAndCancellationPropagates() {
        val error = runBlocking { NetworkModeProbe.channelResult { error("service unavailable") } }
        assertFalse(error.ok)
        assertEquals("probe_error", error.detail)
        assertEquals(TunnelRoutingMode.DPI_ONLY, plan(awg = error).recommendedMode)
        assertThrows(CancellationException::class.java) {
            runBlocking { NetworkModeProbe.channelResult { throw CancellationException() } }
        }
    }
}
