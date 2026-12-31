package app.velamirel.client.ui.screens

import android.content.ClipData
import android.content.ComponentName
import android.content.Intent
import android.net.Uri
import app.velamirel.xraylab.ShareDraftActivity
import app.velamirel.xraylab.ShareToVelaActivity
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class VelaShareDispatchTest {
    @Test fun normalShareLaunchesOnlyPrivateDraftWithFreshToken() {
        val text = "https://fixture.example/share/never-forward-this"
        val inbound = Intent(Intent.ACTION_SEND)
            .setDataAndType(Uri.parse("content://fixture.example/inbound"), "text/plain")
            .putExtra(Intent.EXTRA_TEXT, text)
            .putExtra(Intent.EXTRA_STREAM, Uri.parse("content://fixture.example/ignored"))
            .putExtra("untrusted", "ignored")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            .apply { clipData = ClipData.newPlainText("fixture", "ignored") }
        val activity = Robolectric.buildActivity(ShareToVelaActivity::class.java, inbound).create().get()
        val shadow = shadowOf(activity)
        val launched = checkNotNull(shadow.nextStartedActivity)
        val target = ComponentName(activity, ShareDraftActivity::class.java)

        assertEquals(target, launched.component)
        assertFalse(activity.packageManager.getActivityInfo(target, 0).exported)
        assertNull(launched.action)
        assertNull(launched.data)
        assertNull(launched.type)
        assertNull(launched.clipData)
        assertEquals(0, launched.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION)
        assertNull(launched.getStringExtra(Intent.EXTRA_TEXT))
        val fields = requireNotNull(launched.extras)
        val token = requireNotNull(fields.getString(fields.keySet().single()))
        assertTrue(token.matches(Regex("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")))
        assertFalse(token.contains(text))
        assertTrue(activity.isFinishing)
        assertNull(shadow.nextStartedActivity)
    }

    @Test fun explicitShareWithWrongMimeNeverLaunchesNextActivity() {
        val inbound = Intent(Intent.ACTION_SEND).setType("text/html")
            .putExtra(Intent.EXTRA_TEXT, "synthetic input")
        val activity = Robolectric.buildActivity(ShareToVelaActivity::class.java, inbound).create().get()
        assertTrue(activity.isFinishing)
        assertNull(shadowOf(activity).nextStartedActivity)
    }
}
