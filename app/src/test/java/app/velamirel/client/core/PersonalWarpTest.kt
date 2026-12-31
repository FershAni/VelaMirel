package app.velamirel.client.core

import app.velamirel.client.settings.VelaTuningSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PersonalWarpTest {
    private val points = PersonalWarp.points
    private val outside = "192.0.2.1:500"
    private val auto = VelaTuningSettings()
    private val awg = TunnelRoutingMode.FULL_WARP_AWG

    @Test fun httpsWithoutDnsIsNeverRecommended() {
        val samples = listOf(WarpSample(points.first(), 19, 180))
        for (slot in WarpSlot.entries) {
            assertEquals(
                listOf(null, null),
                listOf(WarpCheck.QUICK, WarpCheck.FULL).map { PersonalWarp.best(slot, samples, it) },
            )
        }
    }

    @Test fun fullSelectionCanUseTheLastBuiltInPointOnBothNetworks() {
        val last = "162.159.193.1:4500"
        for (slot in WarpSlot.entries) {
            assertEquals(WarpProfile(slot, last), PersonalWarp.best(slot, listOf(WarpSample(last, 24, 178, 40)), WarpCheck.FULL))
        }
        assertEquals(14, points.size)
        assertEquals(points.size, points.distinct().size)
        assertEquals(points.take(4), WarpCheck.QUICK.endpoints)
        assertEquals(points, WarpCheck.FULL.endpoints)
    }

    @Test fun httpsResponseBeatsAFasterHandshakeAndManualChoiceIsStillPossible() {
        val fast = WarpSample(points.first(), 7)
        val delayed = WarpSample(points[3], 12, 100, 300)
        val verified = WarpSample(points.last(), 99, 215, 30)
        val samples = points.map { point ->
            when (point) {
                fast.endpoint -> fast
                delayed.endpoint -> delayed
                verified.endpoint -> verified
                else -> WarpSample(point, null)
            }
        }
        for (slot in WarpSlot.entries) {
            val candidate = PersonalWarp.best(slot, samples, WarpCheck.FULL)
            assertEquals(WarpProfile(slot, verified.endpoint), candidate)
            assertEquals(candidate, PersonalWarp.best(slot, samples.reversed(), WarpCheck.FULL))
            val state = PersonalWarpState(
                slot = slot, block = WarpBlock.NONE, check = WarpCheck.FULL,
                samples = samples, candidate = candidate,
            )
            assertEquals(WarpProfile(slot, fast.endpoint), PersonalWarp.choose(state, fast))
            assertNull(PersonalWarp.choose(state, fast.copy()))
        }
    }

    @Test fun fullCheckWithoutHttpsNeedsAnExplicitChoiceEvenWithFastHandshakes() {
        val samples = points.mapIndexed { i, point -> WarpSample(point, i + 1) }
        for (slot in WarpSlot.entries) {
            assertNull(PersonalWarp.best(slot, samples, WarpCheck.FULL))
            assertNull(PersonalWarp.best(slot, samples.take(4)))
            val state = PersonalWarpState(
                slot = slot, block = WarpBlock.NONE, check = WarpCheck.FULL, samples = samples,
            )
            val choice = samples.last()
            assertEquals(WarpProfile(slot, choice.endpoint), PersonalWarp.choose(state, choice))
            assertNull(PersonalWarp.choose(state, choice.copy()))
            assertNull(PersonalWarp.choose(state.copy(running = true), choice))
            assertNull(PersonalWarp.choose(state.copy(samples = samples.drop(1)), choice))
            assertNull(PersonalWarp.choose(state.copy(block = WarpBlock.MANUAL), choice))
        }
    }

    @Test fun quickCheckWithPartialEvidenceRequiresAManualChoiceAfterCompletion() {
        val samples = listOf(
            WarpSample(points[0], 10, 70), WarpSample(points[1], 9, dnsMs = 20),
            WarpSample(points[2], 12, 0, 7), WarpSample(points[3], 8, 41, -1),
        )
        assertFalse(samples.any { it.confirmed })
        for (slot in WarpSlot.entries) {
            assertNull(PersonalWarp.best(slot, samples))
            val state = PersonalWarpState(slot = slot, block = WarpBlock.NONE, samples = samples)
            val choice = samples.first()
            assertEquals(WarpProfile(slot, choice.endpoint), PersonalWarp.choose(state, choice))
            assertNull(PersonalWarp.choose(state.copy(running = true), choice))
            assertNull(PersonalWarp.choose(state.copy(samples = samples.dropLast(1)), choice))
        }
    }

    @Test fun evidenceIsLimitedToASuccessfulHandshakeWithTheRequestedPoint() {
        val endpoint = points[0]
        val result = VelaNative.AwgHandshakeProbeResult(true, endpoint, 19, httpMs = 180, dnsMs = 23)
        assertEquals(WarpSample(endpoint, 19, 180, 23), PersonalWarp.sample(endpoint, result))
        assertEquals(WarpSample(endpoint, 19, dnsMs = 23), PersonalWarp.sample(endpoint, result.copy(httpMs = 0)))
        assertEquals(WarpSample(endpoint, 19, 180), PersonalWarp.sample(endpoint, result.copy(dnsMs = 0)))
        for (invalid in listOf(result.copy(endpoint = points[1]), result.copy(ok = false), result.copy(rttMs = 0))) {
            assertEquals(WarpSample(endpoint, null), PersonalWarp.sample(endpoint, invalid))
        }
    }

    @Test fun combinedTimeThenRttThenBuiltInOrderDecideWithinPlan() {
        val samples = listOf(
            WarpSample(outside, 1, 1, 1),
            WarpSample(points.last(), 1, 2, 2),
            WarpSample(points[3], 12, 75, 25),
            WarpSample(points[0], 38, 40, 60),
            WarpSample(points[2], 1, 10, 91),
            WarpSample(points[1], 12, 90, 10),
        )
        for (slot in WarpSlot.entries) {
            assertEquals(WarpProfile(slot, points.last()), PersonalWarp.best(slot, samples, WarpCheck.FULL))
            val expected = WarpProfile(slot, points[1])
            assertEquals(expected, PersonalWarp.best(slot, samples))
            assertEquals(expected, PersonalWarp.best(slot, samples.reversed()))
        }
    }

    @Test fun failedOrUnknownPointsCannotProduceAProfile() {
        val failed = listOf(
            WarpSample(points[0], null),
            WarpSample(points[1], 0),
            WarpSample(points[2], -1),
            WarpSample(outside, 1),
        )
        assertNull(PersonalWarp.best(WarpSlot.WIFI, emptyList()))
        assertNull(PersonalWarp.best(WarpSlot.WIFI, failed))
    }

    @Test fun canSelectASlowerReplyButOnlyFromTheCurrentMeasurement() {
        val fast = WarpSample(points[0], 10)
        val slow = WarpSample(points[1], 70)
        for (slot in WarpSlot.entries) {
            val state = PersonalWarpState(
                slot = slot, block = WarpBlock.NONE, samples = listOf(fast, slow, WarpSample(points[2], null), WarpSample(points[3], null)),
                candidate = WarpProfile(slot, fast.endpoint),
            )
            val chosen = WarpProfile(slot, slow.endpoint)
            assertEquals(chosen, PersonalWarp.choose(state, slow))
            assertEquals(state.candidate, PersonalWarp.choose(state.copy(candidate = chosen), fast))
            // Same address and RTT from an earlier run must not count as a current result.
            assertNull(PersonalWarp.choose(state, slow.copy()))
            assertNull(PersonalWarp.choose(state, WarpSample(points[2], 15)))
        }
    }

    @Test fun manualChoiceRequiresBothTheCandidateAndTheSelectedPointToHaveValidReplies() {
        val good = WarpSample(points[0], 10)
        val state = PersonalWarpState(
            slot = WarpSlot.WIFI, block = WarpBlock.NONE,
            candidate = WarpProfile(WarpSlot.WIFI, good.endpoint),
        )
        for (bad in listOf(
            WarpSample(outside, 1), WarpSample(points[1], null),
            WarpSample(points[2], 0), WarpSample(points[3], -1),
        )) {
            val measured = state.copy(samples = listOf(good, bad))
            assertNull(PersonalWarp.choose(measured, bad))
            val invalid = measured.copy(candidate = WarpProfile(WarpSlot.WIFI, bad.endpoint))
            assertNull(PersonalWarp.choose(invalid, good))
        }
        val other = WarpSample(points[1], 12)
        assertNull(PersonalWarp.choose(state.copy(samples = listOf(other)), other))
    }

    @Test fun staleBlockedAndPendingSelectionsCannotChangeTheProposedProfile() {
        val sample = WarpSample(points[1], 20)
        val state = PersonalWarpState(
            slot = WarpSlot.MOBILE, block = WarpBlock.NONE,
            samples = listOf(WarpSample(points[0], 10, 80, 20), sample, WarpSample(points[2], null), WarpSample(points[3], null)),
            candidate = WarpProfile(WarpSlot.MOBILE, points[0]),
        )
        for (blocked in WarpBlock.entries.filterNot { it == WarpBlock.NONE }) {
            assertNull(PersonalWarp.choose(state.copy(block = blocked), sample))
        }
        assertNull(PersonalWarp.choose(state.copy(slot = null), sample))
        assertNull(PersonalWarp.choose(state.copy(slot = WarpSlot.WIFI), sample))
        assertNull(PersonalWarp.choose(state.copy(candidate = null), sample))
        assertNull(PersonalWarp.choose(state.copy(running = true), sample))
        assertNull(PersonalWarp.choose(state.copy(busy = true), sample))
    }

    @Test fun onlyLiveWifiAndCellularLinksHaveSlots() {
        val wifi = ProbeLink(42L, 3L, ProbeTransport.WIFI)
        assertEquals(WarpSlot.WIFI, PersonalWarp.slot(wifi))
        assertEquals(WarpSlot.MOBILE, PersonalWarp.slot(wifi.copy(transport = ProbeTransport.MOBILE)))
        assertNull(PersonalWarp.slot(null))
        assertNull(PersonalWarp.slot(wifi.copy(handle = 0)))
        assertNull(PersonalWarp.slot(wifi.copy(handle = -1)))
        assertNull(PersonalWarp.slot(wifi.copy(transport = ProbeTransport.ETHERNET)))
        assertNull(PersonalWarp.slot(wifi.copy(transport = ProbeTransport.OTHER)))
    }

    @Test fun hintsStayInTheCorrectNetworkSlotAndRequireAnAllowedPoint() {
        val wifi = WarpProfile(WarpSlot.WIFI, points.first())
        val mobile = WarpProfile(WarpSlot.MOBILE, points.last())
        assertEquals(wifi.endpoint, PersonalWarp.hint(auto, awg, "wifi_19", false, wifi))
        assertEquals(mobile.endpoint, PersonalWarp.hint(auto, awg, "cell_23", false, mobile))
        assertEquals("", PersonalWarp.hint(auto, awg, "wifi_19", false, mobile))
        assertEquals("", PersonalWarp.hint(auto, awg, "cell_23", false, wifi))
        assertEquals("", PersonalWarp.hint(auto, awg, "wifi_19", false, null))
        assertEquals("", PersonalWarp.hint(auto, awg, "wifi_19", false, wifi.copy(endpoint = outside)))
        assertEquals("", PersonalWarp.hint(auto, awg, "wifi_19", true, wifi))
        for (key in listOf("", "default", "wifi_", "wifi_0", "wifi_-1", "wifi_19_extra", "wifi_unknown")) {
            assertEquals(key, "", PersonalWarp.hint(auto, awg, key, false, wifi))
        }
    }

    @Test fun manualOverridesAndOtherModesNeverReceiveAnAwgHint() {
        val profile = WarpProfile(WarpSlot.WIFI, points.first())
        assertTrue(PersonalWarp.compatible(auto))
        for (tuning in listOf(
            auto.copy(customAwgConfigEnabled = true),
            auto.copy(warpEndpointPreset = points.last()),
            auto.copy(warpEndpointPreset = "custom", customWarpEndpoint = outside),
        )) {
            assertFalse(PersonalWarp.compatible(tuning))
            assertEquals("", PersonalWarp.hint(tuning, awg, "wifi_7", false, profile))
        }
        for (mode in TunnelRoutingMode.entries.filterNot { it == awg }) {
            assertEquals("", PersonalWarp.hint(auto, mode, "wifi_7", false, profile))
        }
    }
}
