package app.velamirel.client.ui.screens

import android.os.Looper
import androidx.activity.ComponentActivity
import app.velamirel.xraylab.ActiveDiagnosticFixture
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ActiveDiagnosticAdmissionTest {
    @Test fun destroyedOwnerReleasesConsentAndLateReplyCannotAffectOtherViewModel() {
        val first = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        val second = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        var firstDestroyed = false
        try {
            val a = ActiveDiagnosticFixture(first.get())
            val b = ActiveDiagnosticFixture(second.get())
            val looper = shadowOf(Looper.getMainLooper())
            val deadline = System.nanoTime() + 5_000_000_000L
            while (!(a.ready && b.ready) && System.nanoTime() < deadline) {
                looper.idle()
                Thread.sleep(5)
            }
            assertTrue(a.ready && b.ready)
            assertTrue(a.request())
            assertFalse(b.request())

            first.pause().stop().destroy()
            firstDestroyed = true
            looper.idle()
            assertTrue(b.request())
            a.approve()
            assertTrue(b.awaiting)
            b.deny()
            b.approve()
            assertFalse(b.awaiting)
            looper.idle()
            assertNull(shadowOf(second.get().application).nextStartedService)
        } finally {
            if (!firstDestroyed) first.pause().stop().destroy()
            second.pause().stop().destroy()
        }
    }

    @Test fun extendedStartRefusedButActiveOwnerCanRecheckInPlace() {
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        try {
            val owner = controller.get()
            val fixture = ActiveDiagnosticFixture(owner)
            val looper = shadowOf(Looper.getMainLooper())
            val deadline = System.nanoTime() + 5_000_000_000L
            while (!fixture.ready && System.nanoTime() < deadline) {
                looper.idle()
                Thread.sleep(5)
            }
            assertTrue("Synthetic catalog did not load", fixture.ready)
            fixture.verify()
            looper.idle()
            assertNull(shadowOf(owner.application).nextStartedService)
        } finally {
            controller.pause().stop().destroy()
        }
    }
}
