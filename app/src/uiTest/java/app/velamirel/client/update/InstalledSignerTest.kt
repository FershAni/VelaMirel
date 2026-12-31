package app.velamirel.client.update

import android.content.ContextWrapper
import android.content.pm.PackageInfo
import android.content.pm.Signature
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [24, 35])
class InstalledSignerTest {
    private val context = object : ContextWrapper(RuntimeEnvironment.getApplication()) {
        override fun getPackageName() = "example.signer.fixture"
    }

    @Test fun missingPackageReturnsUnavailable() {
        val result = ApkSignerCheck.installed(context)
        assertTrue(result.fingerprints.isEmpty())
        assertFalse(result.matchesOfficial)
    }

    @Suppress("DEPRECATION")
    @Test
    @Config(sdk = [24])
    fun androidSevenReadsBothCurrentSigners() {
        val certificates = listOf("first".encodeToByteArray(), "second".encodeToByteArray())
        val fixture = PackageInfo().apply {
            packageName = context.packageName
            signatures = certificates.map { Signature(it) }.toTypedArray()
        }
        shadowOf(context.packageManager).installPackage(fixture)
        val result = ApkSignerCheck.installed(context)
        assertEquals(ApkSignerCheck.fromCertificates(certificates), result)
        assertFalse(result.matchesOfficial)
    }
}
