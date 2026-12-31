package app.velamirel.client.ui.screens

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import app.velamirel.client.core.PersonalWarp
import app.velamirel.client.core.PersonalWarpStore
import app.velamirel.client.core.WarpProfile
import app.velamirel.client.core.WarpSlot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PersonalWarpStoreTest {
    private val store = PersonalWarpStore
    private val wifi = WarpProfile(WarpSlot.WIFI, PersonalWarp.points[0])
    private val mobile = WarpProfile(WarpSlot.MOBILE, PersonalWarp.points[1])

    private fun withStore(test: (Context, SharedPreferences) -> Unit) {
        val app = RuntimeEnvironment.getApplication()
        val fixture = app.getSharedPreferences("personal_warp_store_test", Context.MODE_PRIVATE)
        val context = object : ContextWrapper(app) {
            override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = fixture
        }
        try {
            test(context, fixture)
        } finally {
            fixture.edit().clear().commit()
        }
    }

    @Test fun repeatedApplyPreservesUndoAndKeepsMobileIndependent() = withStore { context, _ ->
        val replacement = wifi.copy(endpoint = mobile.endpoint)
        assertNull(store.read(context, WarpSlot.WIFI))
        assertTrue(store.apply(context, wifi))
        assertTrue(store.apply(context, mobile))
        assertTrue(store.apply(context, replacement))
        assertTrue(store.apply(context, replacement))
        assertEquals(replacement, store.read(context, WarpSlot.WIFI))
        assertTrue(store.undo(context, WarpSlot.WIFI))
        assertEquals(wifi, store.read(context, WarpSlot.WIFI))
        assertTrue(store.undo(context, WarpSlot.WIFI))
        assertNull(store.read(context, WarpSlot.WIFI))
        assertFalse(store.undo(context, WarpSlot.WIFI))
        assertEquals(mobile, store.read(context, WarpSlot.MOBILE))
    }

    @Test fun unknownEndpointDoesNotReplaceCurrentOrPreviousSelection() = withStore { context, prefs ->
        val replacement = mobile.copy(endpoint = wifi.endpoint)
        assertTrue(store.apply(context, mobile))
        assertTrue(store.apply(context, replacement))
        val before = prefs.all
        assertFalse(store.apply(context, mobile.copy(endpoint = "192.0.2.1:443")))
        assertEquals(before, prefs.all)
        assertEquals(replacement, store.read(context, WarpSlot.MOBILE))
        assertTrue(store.undo(context, WarpSlot.MOBILE))
        assertEquals(mobile, store.read(context, WarpSlot.MOBILE))
    }

    @Test fun resetRemovesBothChoicesAndTheirUndoHistory() = withStore { context, prefs ->
        for (profile in listOf(wifi, mobile)) {
            assertTrue(store.apply(context, profile))
            assertTrue(store.apply(context, profile.copy(endpoint = PersonalWarp.points[2])))
        }
        assertTrue(store.clear(context))
        assertTrue(prefs.all.isEmpty())
        for (slot in WarpSlot.entries) {
            assertNull(store.read(context, slot))
            assertFalse(store.undo(context, slot))
        }
    }
}
