@file:Suppress("DEPRECATION")

package app.velamirel.client.update

import android.test.InstrumentationTestCase
import app.velamirel.client.BuildConfig
import java.io.File

class UpdateDeviceTest : InstrumentationTestCase() {
    fun testRejectDebugAndInvalidArchives() {
        val debug = instrumentation.targetContext
        assertEquals("wrong_package", UpdateApkVerifier.verify(debug, File(debug.applicationInfo.sourceDir), "1.1.1"))
        val file = File.createTempFile("broken", ".apk", debug.cacheDir)
        try {
            file.writeText("invalid")
            assertEquals("invalid_apk", UpdateApkVerifier.verify(debug, file, "1.1.1"))
        } finally {
            file.delete()
        }
    }

    // Optional local upgrade fixture. Supply a signed candidate alongside an older installed release.
    fun testSignedUpgradeWhenStaged() {
        val debug = instrumentation.targetContext
        val candidate = File(debug.getExternalFilesDir(null), "candidate.apk")
        if (!candidate.exists()) return
        val installed = debug.createPackageContext("app.velamirel.client", 0)
        val version = BuildConfig.VERSION_NAME.removeSuffix("-debug")
        assertNull(UpdateApkVerifier.verify(installed, candidate, version))
        assertEquals("wrong_version", UpdateApkVerifier.verify(installed, candidate, "0.0.0"))
        assertEquals("signature_failed", UpdateApkVerifier.verify(debug, candidate, version))
        val current = installed.packageManager.getPackageInfo(installed.packageName, 0)
        assertEquals("wrong_version", UpdateApkVerifier.verify(installed,
            File(installed.applicationInfo.sourceDir), requireNotNull(current.versionName)))
        android.util.Log.i("VelaUpdateTest", "Verified signed upgrade ${current.versionName} -> $version")
    }
}
