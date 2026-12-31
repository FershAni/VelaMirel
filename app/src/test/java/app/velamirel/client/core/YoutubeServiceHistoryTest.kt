package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class YoutubeServiceHistoryTest {
    private val now = 1_800_000_000_000L
    private val link = ProbeLink(42L, 3L, ProbeTransport.WIFI)
    private val provider = DiagnosticProvider("a".repeat(64), "Example carrier", true)
    private val tuning = VelaTuningSettings()
    private val session = DiagnosticSession(true, 1L, 1L, 1L, TunnelRoutingMode.DPI_ONLY)
    private val skipped = ProbeChannelStatus(false, 0, "probe_error")
    private val site = DomainProbeItem("www.youtube.com", true)
    private val previews = DomainProbeItem("i.ytimg.com", true)
    private val cdn = DomainProbeItem("rr1.example.googlevideo.com", true)
    private val other = cdn.copy(host = "rr2.example.googlevideo.com")
    private val empty = ProtocolTrend(0, 0)
    private val pass = ProtocolTrend(1, 1)
    private val miss = ProtocolTrend(0, 1)

    private fun probe(vararg hosts: DomainProbeItem) = NetworkModeProbe.youtubeDomainStatus(
        CustomStrategyProbeResult(
            ok = hosts.any { it.ok },
            domainsPassed = hosts.count { it.ok },
            domainsTotal = hosts.size,
            domains = hosts.toList(),
        ),
    )

    private fun record(
        window: ProtocolWindow,
        dpi: ProbeChannelStatus,
        at: Long = now,
        network: DiagnosticProvider = provider,
        args: String = "test profile",
    ): ProtocolDiagnostics = ProtocolHistory.summarize(
        window, DiagnosticStamp(network, session, 0, ProtocolHistory.options(tuning, args)),
        tuning, at, args, NetworkTestReport(link, dpi, skipped, skipped, skipped, null, ""),
        false, AwgObservation(AwgTrafficState.NOT_ACTIVE),
    )

    @Test fun siteAndThumbnailsRemainDistinctWhenServersAreShuffled() {
        val window = ProtocolWindow()
        val first = record(window, probe(cdn, previews.copy(ok = false, error = "rst"), site))
        assertEquals(pass, first.youtubeSite)
        assertEquals(miss, first.youtubePreviews)
        assertEquals(pass, first.youtubeVideo)
        assertEquals(miss, first.dpi)
        val next = record(window, probe(previews, site.copy(ok = false, error = "conn_reset")))
        assertEquals(ProtocolTrend(1, 2), next.youtubeSite)
        assertEquals(ProtocolTrend(1, 2), next.youtubePreviews)
        assertEquals(pass, next.youtubeVideo)
    }

    @Test fun aPairOfVideoServersContributesAtMostOneResultPerRun() {
        val window = ProtocolWindow()
        val noVideo = record(window, probe(site, previews))
        assertEquals(empty, noVideo.youtubeVideo)
        assertEquals(pass, noVideo.dpi)
        val failed = cdn.copy(ok = false, error = "timeout", rttMs = 2400)
        assertEquals(pass, record(window, probe(site, previews, failed, other)).youtubeVideo)
        val allFailed = record(window, probe(site, previews, failed, other.copy(ok = false, error = "eof")))
        assertEquals(ProtocolTrend(1, 2), allFailed.youtubeVideo)
        assertEquals(ProtocolTrend(3, 3), allFailed.youtubeSite)
        assertEquals(ProtocolTrend(3, 3), allFailed.youtubePreviews)
        assertEquals(ProtocolTrend(2, 3), allFailed.dpi)
    }

    @Test fun unmeasuredChannelsAndInconclusiveVideoDoNotCountAsFailures() {
        val window = ProtocolWindow()
        for (error in listOf("", "timeout", "dns_failed", "skipped", "short_body_complete", "unknown")) {
            val unknown = previews.copy(ok = false, error = error)
            val status = probe(site, unknown, cdn.copy(ok = false, error = "rst"), unknown.copy(host = other.host))
            val history = record(window, status)
            assertEquals(empty, history.youtubePreviews)
            assertEquals(empty, history.youtubeVideo)
            assertEquals(empty, history.dpi)
        }
        assertEquals(ProtocolTrend(5, 5), record(window, skipped).youtubeSite)
        val old = window.encode()
        record(window, probe(site, site))
        record(window, probe(site, previews, other.copy(host = "example.org")))
        assertEquals(old, window.encode())
    }

    @Test fun restoresHashedOutcomesOnlyForTheSameProviderAndProfileUntilExpiry() {
        val window = ProtocolWindow()
        record(window, probe(site, previews, cdn))
        val encoded = window.encode()
        assertFalse(encoded.contains(provider.key))
        assertFalse(encoded.contains(provider.label))
        assertFalse(encoded.contains("test profile"))
        assertFalse(encoded.contains(cdn.host))
        assertTrue(encoded.lines().all { it.matches(Regex("[a-f0-9]{64} $now [01]")) })
        val restored = ProtocolWindow.decode(encoded, now)
        assertEquals(empty, record(restored, skipped, network = provider.copy(key = "b".repeat(64))).youtubeVideo)
        assertEquals(empty, record(restored, skipped, args = "other profile").youtubeSite)
        assertEquals(pass, record(restored, skipped, at = now + 86_400_000L).youtubeVideo)
        assertEquals(empty, record(restored, skipped, at = now + 86_400_001L).youtubeVideo)
        assertEquals("", restored.encode())
    }

    @Test fun unrecognizedWifiUsesOnlyItsCurrentGeneration() {
        val window = ProtocolWindow()
        val first = DiagnosticProvider.wifi(link, "", -1, null)
        val next = DiagnosticProvider.wifi(link.copy(generation = 4L), "", -1, null)
        assertFalse(first.persistent)
        assertEquals(pass, record(window, probe(site, previews), network = first).youtubeSite)
        assertEquals(empty, record(window, skipped, network = next).youtubeSite)
    }

    @Test fun sameNetworkRejectsChangedAutomaticArgsOrSplitPolicyBeforeSavingAndDisplaying() {
        val stamp = DiagnosticStamp(provider, session, 0, ProtocolHistory.options(tuning, "first profile"))
        assertTrue(stamp.options.matches(Regex("[a-f0-9]{64}")))
        stamp.requireOptions(tuning, "first profile")
        val replaced = assertThrows(ProbeUnavailable::class.java) {
            stamp.requireOptions(tuning, "second profile")
        }
        assertTrue(replaced.changed)
        val split = assertThrows(ProbeUnavailable::class.java) {
            stamp.requireOptions(tuning.copy(dpiSplitByNetwork = !tuning.dpiSplitByNetwork), "first profile")
        }
        assertTrue(split.changed)
    }
}
