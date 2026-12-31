package app.velamirel.client.update

import android.content.ContextWrapper
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.content.pm.SigningInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadow.api.Shadow

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [24, 35])
class UpdateArchiveTest {
    @get:Rule val folder = TemporaryFolder()
    private val context = object : ContextWrapper(RuntimeEnvironment.getApplication()) {
        override fun getPackageName() = "app.velamirel.client"
    }

    @Test fun missingEmptyOrUnparseableArchiveFailsClosed() {
        val file = folder.root.resolve("update.apk")
        assertEquals("invalid_apk", UpdateApkVerifier.verify(context, file, "1.2.0"))
        file.createNewFile()
        assertEquals("invalid_apk", UpdateApkVerifier.verify(context, file, "1.2.0"))
        file.writeText("not an APK")
        assertEquals("invalid_apk", UpdateApkVerifier.verify(context, file, "1.2.0"))
    }

    @Suppress("DEPRECATION")
    @Test fun readsTheArchiveAgainAtTheSamePath() {
        val packages = shadowOf(context.packageManager)
        packages.installPackage(PackageInfo().apply {
            packageName = context.packageName
            versionCode = 12
        })
        val file = folder.newFile("update.apk").apply { writeText("fixture") }
        fun putArchive(name: String) {
            packages.setPackageArchiveInfo(file.absolutePath, PackageInfo().apply {
                packageName = name
                versionName = "1.2.0"
                versionCode = 13
            })
        }
        putArchive(context.packageName)
        assertEquals("signature_failed", UpdateApkVerifier.verify(context, file, "1.2.0"))
        putArchive("example.unrelated")
        assertEquals("wrong_package", UpdateApkVerifier.verify(context, file, "1.2.0"))
    }

    @Suppress("DEPRECATION")
    @Test
    @Config(sdk = [24])
    fun legacyArchiveUsesSignatures() {
        assertEquals(PackageManager.GET_SIGNATURES, ApkSignerCheck.signingFlags)
        val certificate = byteArrayOf(1, 2)
        val info = PackageInfo().apply { signatures = arrayOf(Signature(certificate)) }
        assertEquals(ApkSignerCheck.fromCertificates(listOf(certificate)), ApkSignerCheck.current(info))
    }

    @Suppress("DEPRECATION")
    @Test
    @Config(sdk = [28, 35])
    fun modernArchiveIgnoresLegacySignaturesAndRotationHistory() {
        assertEquals(PackageManager.GET_SIGNING_CERTIFICATES, ApkSignerCheck.signingFlags)
        val previous = arrayOf(Signature(byteArrayOf(1, 2)))
        val info = PackageInfo().apply { signatures = previous }
        assertTrue(ApkSignerCheck.current(info).fingerprints.isEmpty())
        val signing = Shadow.newInstanceOf(SigningInfo::class.java)
        info.signingInfo = signing
        shadowOf(signing).setPastSigningCertificates(previous)
        assertTrue(ApkSignerCheck.current(info).fingerprints.isEmpty())
        val certificate = byteArrayOf(3, 4)
        shadowOf(signing).setSignatures(arrayOf(Signature(certificate)))
        assertEquals(ApkSignerCheck.fromCertificates(listOf(certificate)), ApkSignerCheck.current(info))
    }
}
