package app.velamirel.client.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticProviderTest {
    private val cell = ProbeLink(123L, 3L, ProbeTransport.MOBILE)
    private val wifi = ProbeLink(456L, 4L, ProbeTransport.WIFI)
    private val ap = "10:20:30:40:50:aa"

    @Test
    fun activeDataSimBehindVpnRequiresOneMatchingValidatedPhysicalNetwork() {
        fun matches(vararg networks: Long, validated: Boolean = true) =
            DiagnosticProvider.matchesActiveData(cell.handle, validated, 999L, true, networks.toList())

        assertTrue(matches(cell.handle))
        assertFalse(matches())
        assertFalse(matches(cell.handle, validated = false))
        assertFalse(matches(wifi.handle))
        assertFalse(matches(cell.handle, wifi.handle))
        assertFalse(matches(cell.handle, 789L))
        assertTrue(DiagnosticProvider.matchesActiveData(cell.handle, true, cell.handle, false, emptyList()))
        assertFalse(DiagnosticProvider.matchesActiveData(cell.handle, true, wifi.handle, false, emptyList()))
    }

    @Test
    fun operatorAndSubscriptionAreIndependentOfDisplayNameAndHandover() {
        fun provider(link: ProbeLink = cell, sub: Int = 1, code: String = "25001", name: String = "Carrier") =
            DiagnosticProvider.mobile(link, "local", sub, code, name)
        val first = provider()
        assertTrue(first.persistent)
        assertTrue(first.key.matches(Regex("[a-f0-9]{64}")))
        assertEquals(first.key, provider(cell.copy(handle = 234L, generation = 9L), name = "New name").key)
        assertNotEquals(first.key, provider(sub = 2).key)
        assertNotEquals(first.key, provider(code = "25002").key)
        assertNotEquals(first.key, DiagnosticProvider.mobile(cell, "other", 1, "25001", "Carrier").key)
        assertFalse(first.toString().contains(first.key))
        assertEquals("Мой оператор", provider(name = " Мой\nоператор\u202e").label)
        assertEquals("", provider(name = "SIM 123456789").label)
        assertTrue(provider(name = "a".repeat(90)).label.length <= 24)
    }

    @Test
    fun wifiRequiresBothConfigurationAndRealAccessPointAndNeverShowsItsName() {
        val first = DiagnosticProvider.wifi(wifi, "local", 0, ap)
        assertTrue(first.persistent)
        assertEquals("", first.label)
        assertEquals(first, DiagnosticProvider.wifi(wifi.copy(handle = 88L, generation = 11L), "local", 0, ap.uppercase()))
        assertNotEquals(first.key, DiagnosticProvider.wifi(wifi, "local", 1, ap).key)
        assertNotEquals(first.key, DiagnosticProvider.wifi(wifi, "local", 0, "10:20:30:40:50:ab").key)
        assertFalse(first.toString().contains(ap))
    }

    @Test
    fun missingOrRedactedDataNeverPersistsOrCrossesSessions() {
        val hidden = DiagnosticProvider.mobile(cell, "local", null, "25001", "Carrier")
        for (sub in listOf(null, -1, 0, Int.MAX_VALUE)) {
            assertEquals(hidden, DiagnosticProvider.mobile(cell, "local", sub, "25001", "Carrier"))
        }
        for (code in listOf(null, "", "00000", "250", "250X1")) {
            assertEquals(hidden, DiagnosticProvider.mobile(cell, "local", 1, code, "Carrier"))
        }
        assertFalse(hidden.persistent)
        assertEquals("", hidden.label)
        assertNotEquals(hidden.key, DiagnosticProvider.mobile(cell.copy(generation = 4L), "", null, null, null).key)
        assertNotEquals(hidden.key, DiagnosticProvider.mobile(cell.copy(handle = 555L), "", null, null, null).key)
        val redacted = DiagnosticProvider.wifi(wifi, "local", -1, ap)
        for (bssid in listOf(null, "", "02:00:00:00:00:00", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")) {
            assertEquals(redacted, DiagnosticProvider.wifi(wifi, "local", 1, bssid))
        }
        assertFalse(redacted.persistent)
        assertEquals("", redacted.label)
        assertNotEquals(hidden.key, redacted.key)
    }
}
