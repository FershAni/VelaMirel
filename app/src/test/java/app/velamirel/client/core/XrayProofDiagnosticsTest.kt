package app.velamirel.client.core

import org.junit.Assert.*
import org.junit.Test

class XrayProofDiagnosticsTest {
    private val timedOut = "vpn stage=INTERNET_UNAVAILABLE route=true dns=false confidence=LOW baseline=false " +
        "control=0/TIMEOUT body=0/TIMEOUT rx=0 before=0 now=0 restored=0 preserved=0 degraded=0 unchanged=0 " +
        "total_ms=12000 timeout_phase_control=DNS timeout_phase_body=DNS"
    private val prefix = "[18:07:08.001] [APP/xray] "
    private val auto = prefix + "auto session=9 attempt=2 engine=xray "
    private val partial = "vpn stage=PARTIAL_CONNECTIVITY route=true dns=true confidence=MODERATE baseline=false " +
        "control=204/NONE body=403/HTTP rx=0 before=0 now=1 restored=0 preserved=0 degraded=0 unchanged=0 total_ms=417"

    @Test fun distinguishesFailedDownloadFromDnsFailureInManualAndAutomaticChecks() {
        val stalled = prefix + partial.replace("403/HTTP", "0/TIMEOUT")
        val suffix = " timeout_phase_body=HTTPS"
        assertEquals(XrayProofIssue.DownloadTimeout, latestXrayProofIssue(listOf(stalled + suffix)))
        assertNull(latestXrayProofIssue(listOf(stalled)))
        assertNull(latestXrayProofIssue(listOf(stalled + " timeout_phase_body=DNS")))
        assertNull(latestXrayProofIssue(listOf(prefix + partial + suffix)))
        assertEquals(XrayProofIssue.DownloadHttp(403), latestXrayProofIssue(listOf(auto + timedOut, prefix + partial)))
        val degraded = partial.replace("PARTIAL_CONNECTIVITY", "ACCESS_DEGRADED")
            .replace("baseline=false", "baseline=true").replace("before=0", "before=1").replace("degraded=0", "degraded=1")
        assertEquals(XrayProofIssue.DownloadHttp(503), latestXrayProofIssue(listOf(auto + degraded.replace("403", "503"))))
        assertEquals(XrayProofIssue.DownloadContent,
            latestXrayProofIssue(listOf(auto + partial.replace("403/HTTP rx=0", "200/CONTENT rx=32768"))))
    }

    @Test fun partialRequiresCompleteBoundRecordFromThisProcessAndNeverOutranksANewerResult() {
        val recorded = prefix + partial
        assertNull(latestXrayProofIssue(listOf(recorded), processStartIndex = 1))
        for (next in listOf(
            partial.replace("route=true", "route=false"),
            partial.replace("dns=true", "dns=false"),
            partial.replace("control=204/NONE", "control=0/TIMEOUT"),
            partial.replace("403/HTTP", "200/HTTP"),
            partial.replace("403/HTTP", "777/HTTP"),
            partial.substringBefore(" rx="),
            "$partial extra",
            "vpn stage=ROUTE_UNVERIFIED",
            "vpn stage=VPN_VERIFIED_BASELINE_UNKNOWN route=true dns=true confidence=HIGH baseline=false " +
                "control=204/NONE body=200/NONE rx=32768 before=0 now=2 restored=0 preserved=0 degraded=0 unchanged=0 total_ms=500",
        )) assertNull(next, latestXrayProofIssue(listOf(recorded, auto + next)))
    }

    @Test fun recognizesExactAppXrayProofAndIgnoresUnrelatedDiagnostics() {
        assertEquals(XrayProofIssue.DnsTimeout, latestXrayProofIssue(listOf(prefix + timedOut)))
        assertEquals(XrayProofIssue.DnsTimeout, latestXrayProofIssue(listOf(auto + timedOut,
            prefix + "auto session=9 attempt=2 stage=DNS", prefix + "check stage=DNS dns_ms=1",
            prefix + "vpn stage=CONFIRM_NOT_SAVED")))
    }

    @Test fun latestProofSuppressesEarlierNoteEvenWhenItCannotBeAttributed() {
        val real = auto + timedOut
        val later = listOf(
            timedOut.replace("timeout_phase_body=DNS", "timeout_phase_body=HTTPS"),
            timedOut.substringBefore(" timeout_phase_"),
            timedOut.replace("route=true", "route=false"),
            timedOut.replace("body=0/TIMEOUT", "body=0/DNS"),
            timedOut.replace("dns=false", "dns=true").replace("body=0/TIMEOUT", "body=200/NONE"),
            "vpn stage=FUTURE_PROOF route=true fields=unknown",
            "vpn stage=INTERNET_UNAVAILABLE",
        )
        for (next in later) assertNull(next, latestXrayProofIssue(listOf(real, prefix + next)))
        assertEquals(XrayProofIssue.DnsTimeout, latestXrayProofIssue(listOf(prefix + later.first(), real)))
    }

    @Test fun restoredPrefixNeverDrivesTheNoteAcrossLateInitEvictionOrClear() {
        val ring = DiagnosticLogRing(3)
        val oldProof = prefix + timedOut
        val other = prefix + "check stage=DNS"
        ring.append(other)
        ring.prependRestored(listOf("older tail", oldProof))
        val initial = ring.snapshotForAnalysis()
        assertEquals(listOf("older tail", oldProof, other), initial.logs)
        assertEquals(2, initial.processStartIndex)
        assertNull(latestXrayProofIssue(initial.logs, initial.processStartIndex))
        ring.append(other)
        val evicted = ring.snapshotForAnalysis()
        assertEquals(listOf(oldProof, other, other), evicted.logs)
        assertEquals(1, evicted.processStartIndex)
        assertNull(latestXrayProofIssue(evicted.logs, evicted.processStartIndex))
        ring.append(oldProof)
        val live = ring.snapshotForAnalysis()
        assertEquals(0, live.processStartIndex)
        assertEquals(XrayProofIssue.DnsTimeout, latestXrayProofIssue(live.logs, live.processStartIndex))
        ring.clear()
        assertEquals(DiagnosticLogSnapshot(emptyList(), 0), ring.snapshotForAnalysis())
        ring.append(oldProof)
        assertEquals(DiagnosticLogSnapshot(listOf(oldProof), 0), ring.snapshotForAnalysis())
    }

    @Test fun tagLookalikesEmbeddedRecordsAndUntrustedFieldsCannotTrigger() {
        for (bad in listOf(
            "[18:07:08.001] [WARN] " + auto + timedOut,
            auto.replace("[APP/xray]", "[APP/xray2]") + timedOut,
            auto.replace("engine=xray", "engine=warp") + timedOut,
            auto + "note: " + timedOut,
            auto + timedOut + " timeout_phase_body=HTTPS",
            auto + timedOut.replace("timeout_phase_control=DNS", "timeout_phase=DNS"),
            auto + timedOut + "\nextra",
        )) assertNull(bad, latestXrayProofIssue(listOf(bad)))
        assertNull(latestXrayProofIssue(emptyList()))
    }
}
