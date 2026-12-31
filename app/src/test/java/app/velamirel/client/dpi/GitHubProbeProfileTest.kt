package app.velamirel.client.dpi

import app.velamirel.client.core.CustomStrategyProbeResult
import app.velamirel.client.core.DomainProbeItem
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GitHubProbeProfileTest {
    private val github = RemoteStrategyCatalog.domainsForProfile(StrategyProbeProfile.GITHUB, "other.example")

    @Test
    fun githubChecksTheSiteAndItsDependenciesWithoutYouTubeOrCustomHosts() {
        assertEquals(
            listOf(
                "github.com", "github.githubassets.com", "raw.githubusercontent.com",
                "avatars.githubusercontent.com", "api.github.com",
            ),
            github,
        )
        assertTrue(RemoteStrategyCatalog.checksTlsOnly(github))
        assertFalse(RemoteStrategyCatalog.checksTlsOnly(emptyList()))
        assertFalse(RemoteStrategyCatalog.checksTlsOnly(RemoteStrategyCatalog.FULL_PROBE_DOMAINS))
        assertFalse(RemoteStrategyCatalog.usesCustomDomainFallback(StrategyProbeProfile.GITHUB, ""))
    }

    @Test
    fun customInputDistinguishesAnInvalidListFromAValidLinkWithAQuery() {
        val custom = StrategyProbeProfile.CUSTOM
        val invalid = "not_a_host, .."
        assertTrue(RemoteStrategyCatalog.usesCustomDomainFallback(custom, invalid))
        assertEquals(RemoteStrategyCatalog.YOUTUBE_PROBE_DOMAINS, RemoteStrategyCatalog.domainsForProfile(custom, invalid))
        val pasted = "https://github.com?tab=repositories, https://github.com#start"
        assertFalse(RemoteStrategyCatalog.usesCustomDomainFallback(custom, pasted))
        assertEquals(listOf("github.com"), RemoteStrategyCatalog.domainsForProfile(custom, pasted))
        assertFalse(RemoteStrategyCatalog.usesCustomDomainFallback(custom, "www.youtube.com"))
    }

    @Test
    fun aFailedMainHostDoesNotCountAsSuccessWhenTheAssetsRespond() {
        val partial = CustomStrategyProbeResult(
            ok = true,
            pqTlsOk = true,
            domainsPassed = 4,
            domainsTotal = 5,
            domains = github.map {
                if (it == "github.com") DomainProbeItem(it, false, error = "dns_failed")
                else DomainProbeItem(it, true, true, 80)
            },
        )
        assertEquals(BatchTestStatus.PARTIAL, RemoteStrategyCatalog.probeStatus(github, partial))
        val report = RemoteStrategyCatalog.formatDomainProbeReport("Demo", "", partial)
        assertTrue(report.contains("github.com  0/1 (dns_failed)"))
        assertTrue(report.contains("github.githubassets.com  1/1"))
        assertTrue(report.contains("4/5"))
    }

    @Test
    fun extraDomainsFromRustDoNotHideAPartialFailure() {
        val requested = listOf("redirector.googlevideo.com", "github.com")
        val result = CustomStrategyProbeResult(ok = true, domainsPassed = 3, domainsTotal = 4)
        assertEquals(BatchTestStatus.PARTIAL, RemoteStrategyCatalog.probeStatus(requested, result))
    }

    @Test
    fun fullSuccessRanksBeforePartialResultsRegardlessOfLatency() {
        val entries = RemoteStrategyCatalog.parseCatalogText("-r1+s -s0+sm\n-r1+s -s0+s\n-o1 -r1+s")
        val items = listOf(3, 5, 4).mapIndexed { index, passed ->
            val result = CustomStrategyProbeResult(
                ok = true,
                pqTlsOk = true,
                domainsPassed = passed,
                domainsTotal = github.size,
                handshakeMs = passed * 50,
            )
            BatchStrategyTestState(entries[index], RemoteStrategyCatalog.probeStatus(github, result), result)
        }
        val sorted = RemoteStrategyCatalog.sortBatchResults(items)
        assertEquals(listOf(5, 4, 3), sorted.map { it.result?.domainsPassed })
        assertEquals(BatchTestStatus.OK_PQ, sorted.first().status)
        assertEquals(BatchTestStatus.FAILED, RemoteStrategyCatalog.probeStatus(github, null))
        assertEquals(BatchTestStatus.FAILED, RemoteStrategyCatalog.probeStatus(github, CustomStrategyProbeResult()))
    }
}
