package app.velamirel.client.warp

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed (`AndroidKeyStore` AES-256-GCM) credential store for Cloudflare WARP
 * AWG private keys and MASQUE JWT/identity payloads (`mirrly-warp` §4.7).
 */
object WarpCredentialStore {
    private const val PREFS_NAME = "vela_mirel_warp_secrets"
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "vela_mirel_warp_aes256_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_IV_BYTES = 12
    private const val GCM_TAG_BITS = 128

    private const val PREF_AWG_IDENTITY_ENC = "awg_identity_enc_v1"
    private const val PREF_MASQUE_IDENTITY_ENC = "masque_identity_enc_v1"
    private const val PREF_CUSTOM_AWG_PROFILE_ENC = "custom_awg_profile_enc_v1"
    private const val PREF_CUSTOM_AWG_SUMMARY = "custom_awg_summary_v1"

    private val keystoreLock = Any()

    fun saveAwgIdentityJson(context: Context, json: String): Boolean =
        saveEncrypted(context, PREF_AWG_IDENTITY_ENC, json)

    fun hasAwgIdentity(context: Context): Boolean =
        hasEncryptedBlob(context, PREF_AWG_IDENTITY_ENC)

    fun loadAwgIdentityJson(context: Context): String? =
        loadEncrypted(context, PREF_AWG_IDENTITY_ENC)

    fun clearAwgIdentity(context: Context) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(PREF_AWG_IDENTITY_ENC)
            .apply()
    }

    fun saveMasqueIdentityJson(context: Context, json: String): Boolean =
        saveEncrypted(context, PREF_MASQUE_IDENTITY_ENC, json)

    fun hasMasqueIdentity(context: Context): Boolean =
        hasEncryptedBlob(context, PREF_MASQUE_IDENTITY_ENC)

    fun loadMasqueIdentityJson(context: Context): String? =
        loadEncrypted(context, PREF_MASQUE_IDENTITY_ENC)

    fun clearMasqueIdentity(context: Context) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(PREF_MASQUE_IDENTITY_ENC)
            .apply()
    }

    fun saveCustomAwgProfileJson(context: Context, json: String): Boolean =
        saveEncrypted(context, PREF_CUSTOM_AWG_PROFILE_ENC, json)

    fun hasCustomAwgProfile(context: Context): Boolean =
        hasEncryptedBlob(context, PREF_CUSTOM_AWG_PROFILE_ENC)

    fun loadCustomAwgProfileJson(context: Context): String? =
        loadEncrypted(context, PREF_CUSTOM_AWG_PROFILE_ENC)

    fun clearCustomAwgProfile(context: Context) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(PREF_CUSTOM_AWG_PROFILE_ENC)
            .apply()
    }

    /** KeyStore-free non-secret summary (label, endpoint, Jc/Jmin/Jmax, I1 count) for fast cold start. */
    fun saveCustomAwgSummaryJson(context: Context, json: String) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(PREF_CUSTOM_AWG_SUMMARY, json)
            .apply()
    }

    fun loadCustomAwgSummaryJson(context: Context): String? =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(PREF_CUSTOM_AWG_SUMMARY, null)
            ?.takeIf { it.isNotBlank() }

    fun clearCustomAwgSummary(context: Context) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(PREF_CUSTOM_AWG_SUMMARY)
            .apply()
    }

    private fun hasEncryptedBlob(context: Context, prefKey: String): Boolean =
        !context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(prefKey, null)
            .isNullOrBlank()

    private fun saveEncrypted(context: Context, prefKey: String, plaintext: String): Boolean {
        val sealed = runCatching {
            val key = getOrCreateKeystoreKey()
            encryptBytesWithKey(key, plaintext.toByteArray(Charsets.UTF_8))
        }.getOrNull() ?: return false

        val encoded = Base64.encodeToString(sealed, Base64.NO_WRAP)
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(prefKey, encoded)
            .apply()
        return true
    }

    private fun loadEncrypted(context: Context, prefKey: String): String? {
        val raw = context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(prefKey, null)
            ?.takeIf { it.isNotBlank() }
            ?: return null

        return runCatching {
            val key = getOrCreateKeystoreKey()
            val blob = Base64.decode(raw, Base64.NO_WRAP)
            String(decryptBytesWithKey(key, blob), Charsets.UTF_8)
        }.getOrNull()
    }

    internal fun encryptBytesWithKey(key: SecretKey, plaintext: ByteArray, ivOverride: ByteArray? = null): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        if (ivOverride != null) {
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, ivOverride))
        } else {
            cipher.init(Cipher.ENCRYPT_MODE, key)
        }
        val iv = cipher.iv
        require(iv.size == GCM_IV_BYTES) { "Unexpected GCM IV length: ${iv.size}" }
        val ct = cipher.doFinal(plaintext)
        return ByteArray(1 + iv.size + ct.size).apply {
            this[0] = iv.size.toByte()
            System.arraycopy(iv, 0, this, 1, iv.size)
            System.arraycopy(ct, 0, this, 1 + iv.size, ct.size)
        }
    }

    internal fun decryptBytesWithKey(key: SecretKey, blob: ByteArray): ByteArray {
        require(blob.size > 1 + GCM_IV_BYTES) { "Corrupt encrypted WARP blob" }
        val ivLen = blob[0].toInt() and 0xFF
        require(ivLen in 12..16 && blob.size > 1 + ivLen) { "Invalid GCM IV header" }
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ct = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(ct)
    }

    internal fun generateSoftwareTestIv(): ByteArray =
        ByteArray(GCM_IV_BYTES).also { SecureRandom().nextBytes(it) }

    private fun getOrCreateKeystoreKey(): SecretKey = synchronized(keystoreLock) {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }
}
