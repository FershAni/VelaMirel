package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.net.InetAddress
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class ConnectivityEvidenceTest {
    private val path = CheckPath(42L, setOf("wifi", "v4"))
    private val link = BaselineLink(path, ipv4Available = true)
    private val ok = TransferSample(204, 0)
    private val data = TransferSample(200, CHECK_BYTES)
    private val timeout = TransferSample(0, 0, CheckFailure.TIMEOUT)
    private val dnsError = TransferSample(0, 0, CheckFailure.DNS)
    private val valid = EndpointResults(ok, data)
    private val partial = EndpointResults(ok, timeout)
    private val offline = EndpointResults(timeout, timeout)
    private fun before(first: EndpointResults, repeat: EndpointResults? = first) =
        NetworkBaseline(1L, link, 100L, first, repeat)

    private fun compare(
        baseline: NetworkBaseline?, after: EndpointResults = valid, current: Boolean = true,
        generation: Long = 1L, now: Long = 300L, network: CheckPath = path,
    ) = compareConnectivity(baseline, after, generation, network, current, now, 130L)

    @Test fun normalConnectionIsPreservedWithoutAClaimOfRestoration() {
        val baseline = before(valid)
        assertEquals(NetworkEnvironmentState.NORMAL, baseline.classification)
        val report = compare(baseline)
        assertTrue(report.verified)
        assertEquals(2, report.preservedCount)
        assertEquals(0, report.restoredCount)
        assertNull(report.restorationRatio)
    }

    @Test fun confirmedBaselineFailureHasAnExactDenominator() {
        val baseline = before(partial)
        assertEquals(NetworkEnvironmentState.PARTIALLY_AVAILABLE, baseline.classification)
        val restored = compare(baseline)
        assertEquals(1, restored.restoredCount)
        assertEquals(1, restored.preservedCount)
        assertEquals(1.0, restored.restorationRatio)
        assertTrue(restored.verified)
        val partly = compare(before(offline), partial)
        assertFalse(partly.verified)
        assertEquals(1, partly.restoredCount)
        assertEquals(1, partly.unchangedCount)
        assertEquals(0.5, partly.restorationRatio)
    }

    @Test fun switchedAvailabilityCannotHideDegradation() {
        val swapped = compare(before(partial), EndpointResults(timeout, data))
        assertEquals(1, swapped.degradedCount)
        assertEquals(1, swapped.restoredCount)
        assertFalse(swapped.verified)
        assertEquals(1, swapped.tunnelAvailableCount)
        assertFalse(compare(before(valid), offline).verified)
    }

    @Test fun oneFailedCheckIsNotEvidenceOfRestoration() {
        for (retry in listOf(null, valid)) {
            val result = compare(before(partial, retry))
            assertEquals(0, result.restoredCount)
            assertNull(result.restorationRatio)
        }
        assertEquals(NetworkEnvironmentState.UNSTABLE, before(partial, valid).classification)
    }

    @Test fun captiveOrRejectedBaselineBodyCannotBeCalledRestored() {
        for (error in listOf(
            TransferSample(401, 0, CheckFailure.HTTP), TransferSample(302, 0, CheckFailure.HTTP),
            TransferSample(503, 0, CheckFailure.HTTP), TransferSample(200, CHECK_BYTES, CheckFailure.CONTENT),
            TransferSample(200, 0, CheckFailure.CACHED), TransferSample(0, 0, CheckFailure.ROUTE),
        )) {
            val measurements = EndpointResults(ok, error)
            assertNull(compare(before(measurements)).restorationRatio)
            assertFalse(compare(null, measurements).verified)
        }
    }

    @Test fun postValidationDiagnosticsNeverRevealLinkDetails() {
        val baseline = before(partial)
        val text = baseline.diagnostic() + compare(baseline).diagnostic() + path.toString()
        assertFalse(text.contains("wifi"))
        assertFalse(text.contains("https://"))
        assertTrue(text.contains("restored=1"))
        assertTrue(text.contains("timeout=1"))
    }

    @Test fun healthAndComparisonStatusRemainDistinct() {
        assertEquals(ConnectivityStatus.ACCESS_PRESERVED, compare(before(valid)).connectionStatus)
        assertEquals(ConnectivityStatus.ACCESS_RESTORED, compare(before(offline)).connectionStatus)
        assertEquals(ConnectivityStatus.ACCESS_UNCHANGED, compare(before(offline), offline).connectionStatus)
        assertEquals(ConnectivityStatus.ACCESS_DEGRADED, compare(before(valid), partial).connectionStatus)
        assertEquals(ConnectivityStatus.VPN_VERIFIED_BASELINE_UNKNOWN, compare(null).connectionStatus)
        assertEquals(ConnectivityStatus.PARTIAL_CONNECTIVITY, compare(null, partial).connectionStatus)
        assertEquals(ConnectivityStatus.INTERNET_UNAVAILABLE, compare(null, offline).connectionStatus)
        assertEquals(ConnectivityStatus.ROUTE_UNVERIFIED, compare(null, current = false).connectionStatus)
    }

    @Test fun noBaselineAfterLockdownOrHandoverDoesNotBlockIndependentProof() {
        val baseline = before(offline)
        for (report in listOf(
            compare(null), compare(baseline, generation = 2L),
            compare(baseline, network = CheckPath(43L, path.signature)),
            compare(baseline, network = CheckPath(42L, setOf("wifi", "v6"))),
            compare(baseline, now = baseline.expiresAt), compare(baseline, now = 99L),
        )) {
            assertTrue(report.verified)
            assertEquals(0, report.restoredCount)
            assertNull(report.restorationRatio)
            assertNull(report.baselineTimestamp)
        }
    }

    @Test fun staleRouteCannotSupplySuccessOrRestoration() {
        val stale = compare(before(offline), current = false)
        assertFalse(stale.routeVerified)
        assertFalse(stale.verified)
        assertEquals(0, stale.tunnelAvailableCount)
        assertEquals(0, stale.restoredCount)
        assertNull(stale.restorationRatio)
    }

    @Test fun classifyDnsAndTimeoutSeparately() {
        val dns = before(EndpointResults(dnsError, dnsError))
        assertEquals(NetworkEnvironmentState.DNS_FAILURE, dns.classification)
        assertEquals(false, dns.dnsAvailable)
        assertEquals(true, before(partial).dnsAvailable)
        assertNull(before(offline).dnsAvailable)
        assertEquals(0, dns.timeoutCount)
        assertFalse(compare(dns, dns.endpointResults!!).dnsVerified)
        assertEquals(2, before(offline).timeoutCount)
        assertNotEquals(NetworkEnvironmentState.DNS_FAILURE, before(offline).classification)
    }

    @Test fun allFailedChecksDoNotInventACauseOrAnOperatorPolicy() {
        assertEquals(NetworkEnvironmentState.SEVERE_RESTRICTIONS, before(offline).classification)
        assertEquals(NetworkEnvironmentState.LIMITED_CONNECTIVITY,
            NetworkBaseline(1L, link.copy(validated = true), 10L, offline, offline).classification)
        assertEquals(NetworkEnvironmentState.LIMITED_CONNECTIVITY, before(offline, null).classification)
        assertEquals(NetworkEnvironmentState.UNKNOWN, NetworkBaseline(1L, link, 10L).classification)
        assertEquals(NetworkEnvironmentState.CONNECTING_NETWORK,
            NetworkBaseline(1L, link.copy(ipv4Available = false), 10L).classification)
        assertEquals(EvidenceConfidence.UNKNOWN, compare(null, current = false).validationConfidence)
        assertEquals(EvidenceConfidence.HIGH, compare(null).validationConfidence)
        assertEquals(EvidenceConfidence.LOW, compare(null, offline).validationConfidence)
    }

    @Test fun unsafeDirectPathsCannotIssueBaselineProbes() {
        assertTrue(link.mayProbe)
        val restricted = listOf(
            link.copy(lockdown = true), link.copy(lockdown = null), link.copy(vpn = true),
            link.copy(captivePortal = true), link.copy(ipv4Available = false), link.copy(path = null),
        )
        for (blocked in restricted) {
            assertFalse(blocked.mayProbe)
            assertEquals(0, compare(NetworkBaseline(1L, blocked, 100L, offline, offline)).restoredCount)
        }
        assertEquals(NetworkEnvironmentState.CAPTIVE_PORTAL,
            NetworkBaseline(1L, link.copy(captivePortal = true), 100L).classification)
        assertEquals(NetworkEnvironmentState.NO_NETWORK,
            NetworkBaseline(1L, link.copy(path = null), 100L).classification)
        assertTrue(link.copy(ipv4Available = false, ipv6Available = true, nat64 = true).mayProbe)
    }

    @Test fun statusLengthAndMimeAloneAreNotProof() {
        val payload = ByteArray(CHECK_BYTES) { ('a'.code + it % 26).toByte() }
        fun download(
            code: Int = 200, content: ByteArray = payload, type: String = "application/octet-stream",
            cached: Boolean = false, tls: Boolean = true,
        ) = inspectTransfer(ProofTarget.DOWNLOAD, code, ByteArrayInputStream(content), type, cached, tls)
        assertEquals(data, download())
        for (invalid in listOf(
            download(302), download(200, payload.copyOf(65)), download(200, payload.copyOf(CHECK_BYTES + 1)),
            download(type = "text/html"), download(cached = true), download(tls = false),
            download(content = ByteArray(CHECK_BYTES) { 48 }),
            download(content = payload.clone().apply { this[lastIndex] = 65 }),
        )) assertFalse(compare(null, EndpointResults(ok, invalid)).verified)
        assertFalse(compare(null, EndpointResults(
            inspectTransfer(ProofTarget.CONTROL, 204, ByteArrayInputStream(byteArrayOf(1)), null, false, true), data,
        )).verified)
    }

    @Test fun forbiddenDownloadIsNotADnsFailureOrProofOfConnectivity() {
        val denied = inspectTransfer(ProofTarget.DOWNLOAD, 403, "Denied".byteInputStream(), "text/html", false, true)
        val result = compare(null, EndpointResults(ok, denied))
        assertEquals(TransferSample(403, 0, CheckFailure.HTTP), denied)
        assertTrue(result.dnsVerified)
        assertEquals(1, result.tunnelAvailableCount)
        assertEquals(ConnectivityStatus.PARTIAL_CONNECTIVITY, result.connectionStatus)
        assertFalse(result.verified)
        assertTrue(result.diagnostic().contains("control=204/NONE body=403/HTTP rx=0"))
    }

    @Test fun exactProofAcrossUnevenReadsRequiresCurrentRouteAndBothTargets() {
        val alphabet = "abcdefghijklmnopqrstuvwxyz".repeat(1261).take(32768).toByteArray()
        val chunks = object : ByteArrayInputStream(alphabet) {
            override fun read(buffer: ByteArray, offset: Int, length: Int) =
                super.read(buffer, offset, minOf(101, length))
        }
        val body = inspectTransfer(ProofTarget.DOWNLOAD, 200, chunks, "application/octet-stream", false, true)
        val control = inspectTransfer(ProofTarget.CONTROL, 204, "".byteInputStream(), null, false, true)
        val pair = EndpointResults(control, body)
        val success = compare(before(valid), pair)
        assertTrue(success.verifiedOn(path))
        assertEquals(ConnectivityStatus.ACCESS_PRESERVED, success.connectionStatus)
        assertFalse(success.verifiedOn(CheckPath(43L, setOf("lte"))))
        assertFalse(compare(null, pair, current = false).verified)
        assertFalse(compare(null, EndpointResults(dnsError, body)).verified)
    }

    @Test fun onlyAcceptKnownNat64PrefixAndPublicEmbeddedAddress() {
        val prefix = InetAddress.getByName("64:ff9b::")
        val mapped = InetAddress.getByName("64:ff9b::808:808")
        assertTrue(diagnosticAddress(mapped, prefix))
        assertFalse(diagnosticAddress(mapped, null))
        assertFalse(diagnosticAddress(mapped, InetAddress.getByName("64:ff9b:1::")))
        assertFalse(diagnosticAddress(InetAddress.getByName("64:ff9b::7f00:1"), prefix))
        assertFalse(diagnosticAddress(InetAddress.getByName("64:ff9b::c0a8:101"), prefix))
        assertFalse(diagnosticAddress(InetAddress.getByName("::1"), prefix))
        assertTrue(diagnosticAddress(InetAddress.getByName("1.1.1.1"), prefix))
    }

    @Test fun emptyOrUnexpectedTunnelDnsCannotConfirmTheRoute() {
        val expected = listOf("1.1.1.1", "2606:4700:4700::1111").map(InetAddress::getByName)
        assertTrue(expectedTunnelDns(expected))
        assertTrue(expectedTunnelDns(expected.reversed()))
        assertFalse(expectedTunnelDns(emptyList()))
        assertFalse(expectedTunnelDns(expected + InetAddress.getByName("192.168.1.1")))
        assertFalse(expectedTunnelDns(listOf(InetAddress.getByName("8.8.8.8"))))
    }

    @Test fun monitorWritesOnlyFirstConfirmationAndSuccessfulRecovery() {
        val confirmations = ConfirmationWindow()
        assertFalse(confirmations.record(false, current = true))
        assertFalse(confirmations.record(true, current = false))
        assertTrue(confirmations.record(true, current = true))
        assertFalse(confirmations.record(true, current = true))
        assertFalse(confirmations.record(false, current = false))
        assertFalse(confirmations.record(true, current = true))
        assertFalse(confirmations.record(false, current = true))
        assertTrue(confirmations.record(true, current = true))
    }

    @Test fun monitoringWakesForTimerOrRecheckAndObeysParentCancellation() {
        val requests = MutableStateFlow(1L)
        runBlocking {
            withTimeout(2_000) {
                awaitTunnelRecheck(requests, 1L, 10L)
                requests.value = 2L
                awaitTunnelRecheck(requests, 1L, 60_000L)
            }
        }
        assertThrows(CancellationException::class.java) {
            runBlocking { withTimeout(20) { awaitTunnelRecheck(requests, 2L, 60_000L) } }
        }
    }
}
