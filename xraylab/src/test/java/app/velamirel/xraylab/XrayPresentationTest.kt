package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class XrayPresentationTest {
    @Test fun expiryOfLastSourceLeavesStopAvailableWithoutADeadRetryButton() {
        val empty = AutoProgress(AutoStage.EXHAUSTED, holdingRoute = true)
        assertTrue(empty.needsSource)
        assertEquals(false, LabState.RUNNING.canRecheck(LiveState.LIMITED, empty))
        assertTrue(LabState.RUNNING.canRecheck(LiveState.LIMITED, empty.copy(total = 1)))
        assertTrue(LabState.RUNNING.connectionMessage(LiveState.LIMITED) != null)
    }

    @Test fun skippedLinesKeepOriginalPositionsAndFullCountsAfterProfilesAreDiscarded() {
        val report = ImportReport(
            profiles = emptyList(),
            total = 307,
            skipped = listOf(
                SkippedLine(2, ImportReason.DUPLICATE),
                SkippedLine(3, ImportReason.DUPLICATE),
                SkippedLine(5, ImportReason.MALFORMED),
                SkippedLine(9, ImportReason.DUPLICATE),
            ),
            counts = mapOf(
                ImportReason.UNSAFE to 1,
                ImportReason.MALFORMED to 2,
                ImportReason.DUPLICATE to 300,
                ImportReason.TOO_LONG to 0,
            ),
            truncated = false,
        )
        assertEquals(4, report.accepted)
        assertEquals(
            listOf(
                ImportDetail(ImportReason.DUPLICATE, 300, listOf("2–3, 9")),
                ImportDetail(ImportReason.MALFORMED, 2, listOf("5")),
                ImportDetail(ImportReason.UNSAFE, 1, emptyList()),
            ),
            report.details(),
        )
    }

    @Test fun combinedNoticesUseFormatNeutralLabelsAndDistinguishMaskFailures() {
        assertEquals(R.string.xr_entry_malformed, ImportReason.MALFORMED.labelRes(null))
        assertEquals(R.string.xr_json_too_long, ImportReason.TOO_LONG.labelRes(null))
        assertEquals(R.string.xr_catalog_limit, ImportReason.LIMIT.labelRes(null))
        assertEquals(R.string.xr_reason_happ_limited, ImportReason.HAPP_LIMITED.labelRes(null))
        assertEquals(R.string.xr_reason_happ_version, ImportReason.HAPP_VERSION.labelRes(null))
        assertEquals(R.string.xr_reason_happ_malformed, ImportReason.HAPP_MALFORMED.labelRes(null))
        for (json in listOf(false, true, null)) {
            assertEquals(R.string.xr_reason_final_mask, ImportReason.FINAL_MASK.labelRes(json))
            assertEquals(R.string.xr_reason_mask_invalid, ImportReason.MASK_INVALID.labelRes(json))
            assertEquals(R.string.xr_reason_mask_unknown, ImportReason.MASK_UNKNOWN.labelRes(json))
            assertEquals(ImportReason.entries.size, ImportReason.entries.map { it.labelRes(json) }.distinct().size)
        }
    }

    @Test fun jsonSummaryKeepsTotalsWhenTheProfileLimitIsBeyondTheNumberSample() {
        val report = ImportReport(
            profiles = emptyList(),
            total = 530,
            skipped = (2..257).map { SkippedLine(it, ImportReason.DUPLICATE) },
            counts = mapOf(ImportReason.DUPLICATE to 256, ImportReason.LIMIT to 18),
            truncated = true,
            json = true,
        )
        assertEquals(256, report.accepted)
        assertEquals(
            listOf(
                ImportDetail(ImportReason.DUPLICATE, 256, listOf("2–257")),
                ImportDetail(ImportReason.LIMIT, 18, emptyList()),
            ),
            report.details(),
        )
        assertEquals(R.string.xr_reason_limit, ImportReason.LIMIT.labelRes(report.json))
        assertEquals(R.string.xr_json_malformed, ImportReason.MALFORMED.labelRes(report.json))
        assertEquals(R.string.xr_json_too_long, ImportReason.TOO_LONG.labelRes(report.json))
        assertEquals(R.string.xr_reason_malformed, ImportReason.MALFORMED.labelRes(false))
        assertEquals(R.string.xr_reason_too_long, ImportReason.TOO_LONG.labelRes(false))
    }

    @Test fun longReportsKeepAllSampledNumbersAcrossRemoteFocusStops() {
        val reason = ImportReason.UNSUPPORTED_TRANSPORT
        val sample = (1..256).map { SkippedLine(it * 2, reason) }
        val report = ImportReport(emptyList(), 512, sample, mapOf(reason to 256), truncated = true)
        val parts = report.details().single().lines
        assertTrue(parts.all { it.split(", ").size <= 12 })
        assertEquals(sample.joinToString(", ") { it.line.toString() }, parts.joinToString(", "))
        assertEquals(256, report.accepted)
    }

    @Test fun staleChecksCannotConfirmAStoppedOrStartingTunnel() {
        for (state in LabState.entries) for (live in LiveState.entries) {
            val running = state == LabState.RUNNING
            assertEquals(
                running && live == LiveState.VERIFIED,
                state.connectionMessage(live) == R.string.xr_vpn_verified,
            )
            assertEquals(
                running && live in setOf(LiveState.VERIFIED, LiveState.LIMITED),
                state.canRecheck(live),
            )
            assertEquals(state == LabState.IDLE || state == LabState.ERROR, state.connectionMessage(live) == null)
        }
        assertEquals(R.string.xr_vpn_reconnecting, LabState.STARTING.connectionMessage(LiveState.RECONNECTING))
        assertEquals(R.string.xr_vpn_reconnecting, LabState.RUNNING.connectionMessage(LiveState.RECONNECTING))
        assertEquals(R.string.xr_vpn_checking, LabState.RUNNING.connectionMessage(LiveState.CHECKING))
        assertEquals(R.string.xr_vpn_limited, LabState.RUNNING.connectionMessage(LiveState.LIMITED))
        assertEquals(R.string.xr_running, LabState.RUNNING.connectionMessage(LiveState.IDLE))
    }
}
