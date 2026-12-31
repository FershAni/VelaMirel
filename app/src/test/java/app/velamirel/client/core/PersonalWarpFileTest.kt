package app.velamirel.client.core

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class PersonalWarpFileTest {
    private val point = PersonalWarp.points.first()
    private val profile = WarpProfile(WarpSlot.WIFI, point)
    private val valid = """{"format":"vela-warp","version":1,"network":"wifi","endpoint":"$point"}"""

    @Test fun exportContainsOnlyPortableFieldsForEveryPointAndSlot() {
        for ((slot, label) in listOf(WarpSlot.WIFI to "wifi", WarpSlot.MOBILE to "mobile")) {
            for (endpoint in PersonalWarp.points) {
                val original = WarpProfile(slot, endpoint)
                val json = PersonalWarpFile.encode(original)
                val expected = valid.replace("wifi", label).replace(point, endpoint)
                assertEquals(JsonParser.parseString(expected), JsonParser.parseString(json))
                assertEquals(original, PersonalWarpFile.decode(json))
                assertEquals(original, PersonalWarpFile.read(json.byteInputStream()))
            }
        }
    }

    @Test fun onlyBuiltInPointsCanBeImportedOrExported() {
        for (invalid in listOf("", "192.0.2.1:443", "https://example.invalid/", "$point ", "$point,$point")) {
            assertNull(PersonalWarpFile.decode(valid.replace(point, invalid)))
            assertThrows(IllegalArgumentException::class.java) {
                PersonalWarpFile.encode(WarpProfile(WarpSlot.WIFI, invalid))
            }
        }
    }

    @Test fun rejectIncompatibleVersionsTypesAndAmbiguousDocuments() {
        val prefix = valid.dropLast(1)
        for (json in listOf(
            valid.replace("vela-warp", "other"),
            valid.replace("wifi", "ethernet"),
            valid.replace("\"wifi\"", "true"),
            valid.replace("\"$point\"", "123"),
            valid.replace("\"version\":1,", ""),
            valid.replace("\"version\":1", "\"version\":\"1\""),
            valid.replace("\"version\":1", "\"version\":1.0"),
            valid.replace("\"version\":1", "\"version\":2"),
            """$prefix,"network":"mobile"}""",
            """$prefix,"extra":"unexpected"}""",
            prefix, "$valid$valid", "[$valid]", "",
        )) assertNull(PersonalWarpFile.decode(json))
    }

    @Test fun inputLimitIsTwoKiBInUtf8AndRejectsTruncation() {
        val exact = valid.padEnd(2048)
        assertEquals(profile, PersonalWarpFile.decode(exact))
        assertEquals(profile, PersonalWarpFile.read(exact.byteInputStream()))
        assertNull(PersonalWarpFile.decode("$exact "))
        assertNull(PersonalWarpFile.decode("\uFEFF" + exact.dropLast(2)))
        val oversized = (exact + " ".repeat(128)).byteInputStream()
        assertNull(PersonalWarpFile.read(oversized))
        assertEquals(127, oversized.available())
        assertNull(PersonalWarpFile.read((valid.encodeToByteArray() + 0xC2.toByte()).inputStream()))
    }
}
