package app.velamirel.client.update

import android.content.Context
import android.content.pm.PackageInfo
import androidx.core.content.pm.PackageInfoCompat
import java.io.File

internal object UpdateApkVerifier {
    private const val PRODUCTION_ID = "app.velamirel.client"

    /** Blocking. Read both packages afresh after download and again before installation. */
    fun verify(context: Context, file: File, expectedVersion: String): String? {
        val archive = try {
            if (!file.isFile || file.length() == 0L) return "invalid_apk"
            context.packageManager.getPackageArchiveInfo(file.absolutePath, ApkSignerCheck.signingFlags)
        } catch (_: RuntimeException) {
            null
        } ?: return "invalid_apk"
        val installed = ApkSignerCheck.installedPackage(context) ?: return "signature_failed"
        return validate(installed.identity(), archive.identity(), expectedVersion)
    }

    internal data class Identity(
        val packageName: String?,
        val versionName: String?,
        val versionCode: Long,
        val signer: ApkSignerCheck,
    )

    private fun PackageInfo.identity() = Identity(
        packageName, versionName, PackageInfoCompat.getLongVersionCode(this), ApkSignerCheck.current(this),
    )

    internal fun validate(installed: Identity, archive: Identity, expectedVersion: String): String? = when {
        archive.packageName != PRODUCTION_ID -> "wrong_package"
        !installed.signer.matchesOfficial || !archive.signer.matchesOfficial -> "signature_failed"
        installed.packageName != PRODUCTION_ID -> "wrong_package"
        expectedVersion.isBlank() || archive.versionName != expectedVersion ||
            archive.versionCode <= installed.versionCode -> "wrong_version"
        else -> null
    }
}
