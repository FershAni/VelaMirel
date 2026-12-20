package com.mirrly.tgproxy.service.masque

/**
 * Authoritative reverse-JNI callback contract invoked by `libmasquevpn.so`.
 * Method names and JVM descriptors MUST remain intact under R8 (`mirrly-binary-contract` §4.2).
 */
interface MasqueServiceCallback {
    fun protectAndBindSocket(fd: Int, expectedGeneration: Long, requireVpnProtection: Boolean): Int
    fun getUnderlyingFamilyMask(): Int
    fun getUnderlyingNetworkGeneration(): Long
    fun resolveUnderlyingHost(host: String): Array<String>
    fun onIdentityRefreshed(portableJsonBytes: ByteArray): Boolean

    companion object {
        const val BIND_BOUND = 0
        const val BIND_STALE = 1
        const val BIND_REJECTED = 2

        const val FAMILY_MASK_IPV4 = 1
        const val FAMILY_MASK_IPV6 = 2
        const val FAMILY_MASK_AUTHORITATIVE = 4
    }
}
