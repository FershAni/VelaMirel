package app.velamirel.client.autopilot

import app.velamirel.client.core.AutopilotStatusSnapshot
import app.velamirel.client.core.DiagnosticProvider
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.forNetwork
import app.velamirel.client.core.liveProbeArgs
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AutopilotNetworkIdentityTest {
    private val wifi = ProbeLink(42L, 3L, ProbeTransport.WIFI)
    private val cell = wifi.copy(transport = ProbeTransport.MOBILE)

    @Test
    fun persistentWifiSurvivesReconnectionWithoutChangingTheLiveKeyContract() {
        fun resolve(link: ProbeLink, vpn: Boolean, ap: String = "12:34:56:78:90:ab") =
            AutopilotNetworkIdentity(link, vpn, 5, DiagnosticProvider.wifi(link, "salt", 1, ap))
        val first = resolve(wifi, true)
        val second = resolve(wifi.copy(handle = 58L, generation = 6L), true)
        assertTrue(first.profileTag.matches(Regex("p1:wifi:vpn:[a-f0-9]{64}")))
        assertEquals(first.profileTag, second.profileTag)
        assertEquals("wifi_42_b5_vpn", first.liveKey)
        assertNotEquals(first.liveKey, second.liveKey)
        assertNotEquals(first.profileTag, resolve(wifi, true, "12:34:56:78:90:ac").profileTag)
        val standalone = resolve(wifi, false)
        assertEquals(first.profileTag.replace(":vpn:", ":standalone:"), standalone.profileTag)
        val snapshot = AutopilotStatusSnapshot(state = "active", networkKey = standalone.liveKey, synthesizedArgs = "ok")
        val state = AutopilotUiState(snapshot = snapshot)
        assertEquals(snapshot, state.forNetwork(wifi.networkKey).snapshot)
        assertEquals("ok", state.liveProbeArgs(wifi, vpn = false, socks = true))
        assertEquals("", state.liveProbeArgs(wifi, vpn = true, socks = true))
    }

    @Test
    fun cellularProfilesUseTheDataSubscriptionAndNeverExposeTheLabel() {
        fun resolve(sub: Int?, operator: String = "12345") = AutopilotNetworkIdentity(
            cell, false, 5, DiagnosticProvider.mobile(cell, "salt", sub, operator, "Private Carrier"),
        )
        val first = resolve(1)
        assertTrue(first.profileTag.matches(Regex("p1:cell:standalone:[a-f0-9]{64}")))
        assertEquals("cell_42_b5_standalone", first.liveKey)
        assertNotEquals(first.profileTag, resolve(2).profileTag)
        assertNotEquals(first.profileTag, resolve(1, "12346").profileTag)
        assertFalse(first.toString().contains(first.profileTag))
        assertTrue(resolve(null).profileTag.startsWith("s1:cell:standalone:"))
    }

    @Test
    fun unknownProviderIsScopedToThePhysicalConnectionAndOwner() {
        fun resolve(link: ProbeLink, vpn: Boolean = true) = AutopilotNetworkIdentity(
            link, vpn, 5, DiagnosticProvider.wifi(link, "salt", 1, "02:00:00:00:00:00"),
        )
        val first = resolve(wifi)
        assertTrue(first.profileTag.matches(Regex("s1:wifi:vpn:[a-f0-9]{64}")))
        assertNotEquals(first.profileTag, resolve(wifi.copy(handle = 43L)).profileTag)
        assertNotEquals(first.profileTag, resolve(wifi.copy(generation = 4L)).profileTag)
        assertNotEquals(first.profileTag, resolve(wifi, false).profileTag)
        val ethernet = resolve(wifi.copy(transport = ProbeTransport.ETHERNET))
        assertEquals(first.liveKey, ethernet.liveKey)
        assertTrue(ethernet.profileTag.startsWith("s1:ethernet:vpn:"))
        assertTrue(resolve(wifi.copy(transport = ProbeTransport.OTHER)).profileTag.startsWith("s1:other:vpn:"))
    }

    @Test
    fun malformedOrUnsupportedPersistentIdentityCannotCrossJni() {
        val valid = DiagnosticProvider("a".repeat(64), "", true)
        val malformed = valid.copy(key = "PRIVATE-NAME")
        val expected = "s1:wifi:vpn:${DiagnosticProvider.anonymous(wifi).key}"
        assertEquals(expected, AutopilotNetworkIdentity(wifi, true, 5, malformed).profileTag)
        assertEquals(expected, AutopilotNetworkIdentity(wifi, true, -1, valid).profileTag)
        val wired = wifi.copy(transport = ProbeTransport.ETHERNET)
        assertTrue(AutopilotNetworkIdentity(wired, true, 5, valid).profileTag.startsWith("s1:ethernet:vpn:"))
    }

    @Test
    fun staleLinkAndWrongOwnerAreRejectedBeforeNativeStart() {
        val provider = DiagnosticProvider.anonymous(wifi)
        for (vpn in listOf(true, false)) {
            val id = AutopilotNetworkIdentity(wifi, vpn, 5, provider)
            val raw = if (vpn) "wifi_42" else "standalone_wifi"
            assertTrue(id.matchesLink(wifi, false, raw))
            assertFalse(id.matchesLink(null, false, raw))
            assertFalse(id.matchesLink(wifi.copy(handle = 99L), false, raw))
            assertFalse(id.matchesLink(wifi.copy(generation = 4L), false, raw))
            assertFalse(id.matchesLink(wifi.copy(transport = ProbeTransport.ETHERNET), false, raw))
            assertFalse(id.matchesLink(wifi, true, raw))
            assertFalse(id.matchesLink(wifi, false, if (vpn) "standalone_wifi" else "wifi_42"))
        }
    }
}
