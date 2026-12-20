package com.mirrly.tgproxy.service.masque

import android.util.Log

/**
 * Exact JNI binding to prebuilt `libmasquevpn.so` (`mirrly-binary-contract` §4.1).
 *
 * Package, class name, and `@JvmStatic external fun` signatures are ABI-locked to the
 * prebuilt binary's `Java_com_mirrly_tgproxy_service_masque_MasqueNativeEngine_*` symbol table.
 */
object MasqueNativeEngine {
    private const val TAG = "MasqueNativeEngine"

    const val START_OK = 0
    const val START_ALREADY_RUNNING = 1
    const val START_INVALID_IDENTITY = 2
    const val START_INVALID_CONFIG = 3
    const val START_TUN_FAILURE = 4
    const val START_TRANSPORT_FAILURE = 5
    const val START_PLATFORM_FAILURE = 6

    @Volatile
    var isLoaded: Boolean = false
        private set

    private val loadLock = Any()

    fun ensureLoaded(): Boolean {
        if (isLoaded) return true
        synchronized(loadLock) {
            if (isLoaded) return true
            return try {
                System.loadLibrary("masquevpn")
                isLoaded = true
                true
            } catch (t: Throwable) {
                Log.e(TAG, "Failed to load libmasquevpn.so", t)
                false
            }
        }
    }

    // ABI-preserved JNI surface of libmasquevpn.so (never invoke blocking registration calls on UI thread)
    @JvmStatic
    external fun nativeRegisterFree(deviceName: String): String

    @JvmStatic
    external fun nativeBindLicense(identityJson: String, licenseKey: String, deviceName: String): String

    @JvmStatic
    external fun nativeUnbindLicense(identityJson: String, deviceName: String): String

    @JvmStatic
    external fun nativeInspectIdentity(identityJson: String): String

    @JvmStatic
    external fun nativeStartSession(
        identityJson: String,
        configJson: String,
        tunFd: Int,
        serviceCallback: Any,
    ): Int

    @JvmStatic
    external fun nativeAttachTun(tunFd: Int): Int

    @JvmStatic
    external fun nativeStopSession()

    @JvmStatic
    external fun nativeNotifyNetworkChanged(generation: Long)

    @JvmStatic
    external fun nativeRequestRecovery()

    @JvmStatic
    external fun nativeGetStatusJson(): String
}
