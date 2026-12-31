package app.velamirel.client.update

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

internal data class ApkSignerCheck(val fingerprints: List<String>) {
    val matchesOfficial: Boolean get() = fingerprints.singleOrNull() == OFFICIAL_SHA256

    companion object {
        // Public SHA-256 of the current release certificate, also published in README.md.
        private const val OFFICIAL_SHA256 = "8f67e48b05478d3fc64cb3a38cf9953bbb45794c38997ecab810f450bce738fb"

        internal fun fromCertificates(certificates: List<ByteArray>?): ApkSignerCheck {
            if (certificates.isNullOrEmpty() || certificates.any { it.isEmpty() }) return ApkSignerCheck(emptyList())
            val sha256 = MessageDigest.getInstance("SHA-256")
            return ApkSignerCheck(certificates.map { sha256.digest(it).toHexString() })
        }

        @Suppress("DEPRECATION")
        internal val signingFlags: Int
            get() = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                PackageManager.GET_SIGNATURES
            }

        fun installed(context: Context): ApkSignerCheck =
            installedPackage(context)?.let { current(it) } ?: ApkSignerCheck(emptyList())

        @Suppress("DEPRECATION")
        internal fun installedPackage(context: Context): PackageInfo? = try {
            val manager = context.packageManager
            val name = context.packageName
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                manager.getPackageInfo(name, PackageManager.PackageInfoFlags.of(signingFlags.toLong()))
            } else {
                manager.getPackageInfo(name, signingFlags)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            null
        } catch (_: RuntimeException) {
            null
        }

        @Suppress("DEPRECATION")
        internal fun current(info: PackageInfo): ApkSignerCheck = try {
            // Never substitute signing history or the legacy field for a missing current signer.
            val signers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.signingInfo?.apkContentsSigners
            } else {
                info.signatures
            }
            fromCertificates(signers?.map { it.toByteArray() })
        } catch (_: RuntimeException) {
            ApkSignerCheck(emptyList())
        }
    }
}
