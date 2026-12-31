package app.velamirel.client.warp

import org.junit.Assert.assertEquals
import org.junit.Test

class WarpIdentityRecoveryTest {
    @Test fun inspectionFailureDoesNotAuthorizeReplacingTheStoredIdentity() {
        for (envelope in listOf(null, "", "{", "[]", "{}", """{"ok":"false"}""", """{"ok":1}""")) {
            assertEquals(MasqueInspection.UNKNOWN, masqueInspection(envelope))
        }
        assertEquals(MasqueInspection.VALID, masqueInspection("""{"ok":true}"""))
        assertEquals(MasqueInspection.REJECTED, masqueInspection("""{"ok":false}"""))
    }

    @Test fun anExistingUnreadableIdentityDoesNotAllowImplicitEnrollment() {
        assertEquals(StoredWarpIdentity.MISSING, storedWarpIdentity(null, false))
        assertEquals(StoredWarpIdentity.UNREADABLE, storedWarpIdentity(null, true))
        assertEquals(StoredWarpIdentity.UNREADABLE, storedWarpIdentity("", true))
        assertEquals(StoredWarpIdentity.PRESENT, storedWarpIdentity("fixture", true))
    }
}
