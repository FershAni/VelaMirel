package app.velamirel.client.update

import app.velamirel.client.update.UpdateApkVerifier.Identity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class UpdateApkVerifierTest {
    private val official = "8f67e48b05478d3fc64cb3a38cf9953bbb45794c38997ecab810f450bce738fb"
    private val other = "0".repeat(64)
    private val installed = Identity("app.velamirel.client", "1.1.0", 12L, ApkSignerCheck(listOf(official)))
    private val archive = installed.copy(versionName = "1.2.0", versionCode = 13L)

    @Test fun exactReleaseWithHigherCodePasses() {
        assertNull(UpdateApkVerifier.validate(installed, archive, "1.2.0"))
        assertNull(UpdateApkVerifier.validate(installed, archive.copy(versionCode = 1L shl 32), "1.2.0"))
    }

    @Test fun bothPackagesNeedExactlyOneCurrentOfficialSigner() {
        for (fingerprints in listOf(emptyList(), listOf(other), listOf(official, other), listOf(official, official))) {
            val signer = ApkSignerCheck(fingerprints)
            val local = installed.copy(signer = signer)
            val remote = archive.copy(signer = signer)
            assertEquals("signature_failed", UpdateApkVerifier.validate(installed, remote, "1.2.0"))
            assertEquals("signature_failed", UpdateApkVerifier.validate(local, archive, "1.2.0"))
            assertEquals("signature_failed", UpdateApkVerifier.validate(local, remote, "1.2.0"))
        }
    }

    @Test fun onlyProductionPackageMayBeUpdated() {
        for (name in listOf(null, "app.velamirel.client.debug", "app.velamirel.Client")) {
            val local = installed.copy(packageName = name)
            val remote = archive.copy(packageName = name)
            assertEquals("wrong_package", UpdateApkVerifier.validate(installed, remote, "1.2.0"))
            assertEquals("wrong_package", UpdateApkVerifier.validate(local, archive, "1.2.0"))
            assertEquals("wrong_package", UpdateApkVerifier.validate(local, remote, "1.2.0"))
        }
    }

    @Test fun versionNameMustMatchExactlyAndCodeMustIncrease() {
        for (name in listOf(null, "", "1.2", "1.2.0 ", "v1.2.0", "1.2.1")) {
            assertEquals("wrong_version", UpdateApkVerifier.validate(installed, archive.copy(versionName = name), "1.2.0"))
        }
        assertEquals("wrong_version", UpdateApkVerifier.validate(installed, archive.copy(versionName = ""), ""))
        for (code in listOf(11L, 12L)) {
            assertEquals("wrong_version", UpdateApkVerifier.validate(installed, archive.copy(versionCode = code), "1.2.0"))
        }
    }
}
