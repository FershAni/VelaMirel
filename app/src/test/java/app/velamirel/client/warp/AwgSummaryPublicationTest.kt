package app.velamirel.client.warp

import app.velamirel.client.core.TunnelRoutingMode
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AwgSummaryPublicationTest {
    private val old = CustomAwgSummary(endpoint = "old.example:1234")
    private val replacement = CustomAwgSummary(endpoint = "new.example:1234")
    private val state = MutableStateFlow(WarpUiState(customAwgSummary = old))
    private val publication = AwgSummaryPublication(state)

    @Test
    fun damagedRecordIsReportedAsAnUnavailableProfile() {
        assertNull(VelaWarpController.decodeCustomAwgProfile("""{"privateKey":null,"endpoint":"old.example:1234"}"""))
        assertNull(VelaWarpController.decodeCustomAwgProfile("null"))
        assertNull(VelaWarpController.decodeCustomAwgProfile("{"))
    }

    @Test
    fun profileRejectsNullTextAndMissingRequiredFieldsBeforeBuildingPayload() {
        val required = mapOf("privateKey" to "a", "peerPublicKey" to "b", "endpoint" to "test.example:1234")
        val optional = listOf("label", "presharedKey", "addressV4", "addressV6", "dns", "clientId", "i1", "i2", "i3", "i4", "i5")
        for (field in required.keys + optional) {
            val record = com.google.gson.JsonObject().apply {
                required.forEach { (key, value) -> addProperty(key, value) }
                add(field, com.google.gson.JsonNull.INSTANCE)
            }
            assertNull(field, VelaWarpController.decodeCustomAwgProfile(record.toString()))
            if (field in required) {
                record.remove(field)
                assertNull(field, VelaWarpController.decodeCustomAwgProfile(record.toString()))
            }
        }
    }

    @Test
    fun oldProfileMissingOptionalFieldsCanStillBuildSummaryAndPayload() {
        val profile = requireNotNull(VelaWarpController.decodeCustomAwgProfile(
            """{"privateKey":"a","peerPublicKey":"b","endpoint":"test.example:1234"}""",
        ))
        assertEquals(0, profile.toSummary().customICount)
        val payload = VelaWarpController.buildTunWarpPayload(
            mode = TunnelRoutingMode.FULL_WARP_AWG, identity = null, networkKey = "test", screenOn = true,
            customProfile = profile,
        )
        assertEquals("172.16.0.2", payload.addressV4)
        assertEquals("test.example:1234", payload.customEndpoint)
        assertEquals("", payload.presharedKey)
    }

    @Test
    fun lostKeyClearsMetadataEvenIfAnEarlierReadFinishesLater() {
        val first = publication.beginRead()
        val second = publication.beginRead()
        publication.finishRead(second, null)
        publication.finishRead(first, old)
        assertNull(state.value.customAwgSummary)
    }

    @Test
    fun delayedValidationCannotUndoImportOrDelete() {
        val beforeImport = publication.beginRead()
        publication.profileChanged(replacement)
        publication.finishRead(beforeImport, null)
        assertEquals(replacement, state.value.customAwgSummary)
        val beforeDelete = publication.beginRead()
        publication.profileChanged(null)
        publication.finishRead(beforeDelete, replacement)
        assertNull(state.value.customAwgSummary)
    }
}
