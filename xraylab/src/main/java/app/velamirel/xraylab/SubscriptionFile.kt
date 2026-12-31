package app.velamirel.xraylab

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.InputStream
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val KEY_ALIAS = "vela.xray.subscription.v1"
private const val SUCCESS_PREFIX = "#verified-v1:"
private const val SUCCESS_LINE_LIMIT = 40
internal const val MAX_SOURCES = 8
// The first field of a v1 snapshot is a non-negative timestamp.
private const val CATALOG_V2 = -2L
private const val CATALOG_V3 = -3L
private const val MAX_FILE_SIZE = MAX_SOURCES * (Vless.MAX_BYTES + 32768L)

private fun subscriptionKey(): SecretKey {
    val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
    val spec = KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .build()
    return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        .apply { init(spec) }.generateKey()
}

internal fun readStoredContent(stream: InputStream, limit: Int = Vless.MAX_BYTES): String {
    val out = ByteArrayOutputStream()
    val chunk = ByteArray(8192)
    while (true) {
        val n = stream.read(chunk)
        if (n < 0) break
        require(out.size() + n <= limit)
        out.write(chunk, 0, n)
    }
    return out.toByteArray().decodeToString(throwOnInvalidSequence = true)
}

private val File.staging: File get() = File(parentFile, name + ".new")

internal fun clearSubscriptionFiles(file: File) {
    // A previous process may have stopped between the durable write and rename.
    val staged = file.staging
    check(!staged.exists() || staged.delete())
    check(!file.exists() || file.delete())
}

/** Validators belong to a single source. Keep them inside the authenticated catalog only. */
internal data class FeedMetadata(
    val etag: String = "",
    val lastModified: String = "",
    val expiresAt: Long = 0L,
    val intervalHours: Int = 0,
    val usedBytes: Long? = null,
    val limitBytes: Long? = null,
    val title: String? = null,
) {
    init {
        require(validHeader(etag) && validHeader(lastModified))
        require(expiresAt >= 0 && intervalHours in 0..168)
        require(usedBytes == null || usedBytes >= 0)
        require(limitBytes == null || limitBytes > 0)
        require(title == null || validTitle(title))
    }

    override fun toString() = "FeedMetadata([redacted])"

    companion object {
        fun validHeader(value: String) = value.length <= 1024 && value.all { it in ' '..'~' }

        private val tokenLike = Regex("[a-zA-Z0-9_-]{24,}")
        fun validTitle(value: String) = value.length in 1..64 && value.isNotBlank() &&
            value.all { it.isLetterOrDigit() || it in " _-()" } && !tokenLike.containsMatchIn(value)
    }
}

internal data class SubscriptionState(
    val source: String,
    val profiles: List<Profile>,
    val timestamp: Long,
    val success: ConfirmedProfile? = null,
    val id: String = "legacy",
    val attempts: Int = 0,
    val retryAfter: Long = 0L,
    val metadata: FeedMetadata = FeedMetadata(),
    val failure: SubscriptionFailure? = null,
    val serverRetryAfter: Long = 0L,
    val enabled: Boolean = true,
) {
    fun unavailable(at: Long): SubscriptionFailure? = when {
        failure == SubscriptionFailure.GONE -> failure
        failure == SubscriptionFailure.EXPIRED ||
            metadata.expiresAt > 0L && metadata.expiresAt <= at -> SubscriptionFailure.EXPIRED
        else -> null
    }

    fun active(at: Long) = enabled && profiles.isNotEmpty() && unavailable(at) == null

    override fun toString() = "SubscriptionState([redacted])"
}

internal data class SubscriptionCatalog(val entries: List<SubscriptionState> = emptyList()) {
    override fun toString() = "SubscriptionCatalog([redacted])"
}

private fun SubscriptionCatalog.validate() {
    require(entries.size <= MAX_SOURCES)
    val ids = mutableSetOf<String>()
    val sources = mutableSetOf<String>()
    for (state in entries) {
        require(state.id.length in 1..128 && state.id.none { it.isWhitespace() || it.isISOControl() })
        require(ids.add(state.id))
        val source = if (state.source.isEmpty()) "" else SubscriptionHttp.url(state.source).toString()
        require(sources.add(source))
        require(state.timestamp >= 0 && state.attempts in 0..3 && state.retryAfter >= 0)
        require(state.serverRetryAfter in 0L..state.retryAfter)
        require(state.profiles.size <= Vless.MAX_PROFILES && state.profiles.distinct().size == state.profiles.size)
        if (source.isEmpty()) require(state.enabled && state.profiles.isNotEmpty())
        state.success?.let { require(it.time > 0 && it.profile in state.profiles) }
    }
}

// Keep the original line numbers even if a newer validator rejects an old profile.
private fun restore(
    source: String, timestamp: Long, content: String, index: Int, time: Long,
): SubscriptionState {
    require(index == -1 && time == 0L || index in 0 until Vless.MAX_PROFILES && time > 0)
    val profiles = linkedSetOf<Profile>()
    var success: ConfirmedProfile? = null
    var count = 0
    if (content.isNotEmpty()) {
        for (link in content.lineSequence()) {
            val line = count++
            require(line < Vless.MAX_PROFILES && link.length <= Vless.MAX_LINK)
            val profile = Vless.parseStoredLine(link) ?: continue
            profiles.add(profile)
            if (line == index) success = ConfirmedProfile(profile, time)
        }
    }
    require(index < count)
    return SubscriptionState(source, profiles.toList(), timestamp, success)
}

private fun DataInputStream.readLegacy(timestamp: Long): SubscriptionState {
    require(timestamp >= 0)
    val source = readUTF()
    val stored = readStoredContent(this, Vless.MAX_BYTES + SUCCESS_LINE_LIMIT)
    val marked = stored.startsWith(SUCCESS_PREFIX)
    val content = if (marked) stored.substringAfter('\n') else stored
    require(content.isNotEmpty() && content.encodeToByteArray().size <= Vless.MAX_BYTES)
    if (!marked) return restore(source, timestamp, content, -1, 0)
    require(stored.indexOf('\n') in 1 until SUCCESS_LINE_LIMIT)
    val header = stored.substringBefore('\n').removePrefix(SUCCESS_PREFIX)
    val index = requireNotNull(header.substringBefore(':').toIntOrNull())
    val time = requireNotNull(header.substringAfter(':', "").toLongOrNull())
    require(index >= 0)
    return restore(source, timestamp, content, index, time)
}

private fun DataInputStream.readEntry(version: Long): SubscriptionState {
    val id = readUTF()
    val attempts = readUnsignedByte()
    val retryAfter = readLong()
    val timestamp = readLong()
    val source = readUTF()
    val index = readInt()
    val time = readLong()
    val size = readInt()
    require(size in 0..Vless.MAX_BYTES && size <= available())
    val content = ByteArray(size).also { readFully(it) }.decodeToString(throwOnInvalidSequence = true)
    val state = restore(source, timestamp, content, index, time).copy(id = id, attempts = attempts, retryAfter = retryAfter)
    if (version == CATALOG_V2) return state
    val metadata = FeedMetadata(
        readUTF(), readUTF(), readLong(), readInt(),
        readLong().takeUnless { it == -1L }, readLong().takeUnless { it == -1L },
        readUTF().takeIf { it.isNotEmpty() },
    )
    val code = readUnsignedByte()
    val failure = if (code == 0) null else requireNotNull(SubscriptionFailure.entries.find { it.wireCode == code })
    return state.copy(metadata = metadata, failure = failure, serverRetryAfter = readLong(), enabled = readBoolean())
}

/** All operations run under the store's process-wide update lock. */
internal class SubscriptionFile(
    private val file: File,
    private val key: () -> SecretKey = ::subscriptionKey,
    private val replace: (String, String) -> Unit = Os::rename,
) {
    fun clear() = clearSubscriptionFiles(file)

    fun readCatalog(): SubscriptionCatalog {
        if (!file.exists()) return SubscriptionCatalog()
        require(file.length() in 28L..MAX_FILE_SIZE)
        val bytes = file.readBytes()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 0, 12))
        val plain = cipher.doFinal(bytes, 12, bytes.size - 12)
        try {
            return DataInputStream(ByteArrayInputStream(plain)).use { input ->
                val first = input.readLong()
                val entries = if (first == CATALOG_V2 || first == CATALOG_V3) {
                    val count = input.readUnsignedByte()
                    require(count in 1..MAX_SOURCES)
                    List(count) { input.readEntry(first) }
                } else listOf(input.readLegacy(first))
                require(input.read() == -1)
                SubscriptionCatalog(entries).also { it.validate() }
            }
        } finally {
            plain.fill(0)
        }
    }

    fun saveCatalog(catalog: SubscriptionCatalog) {
        catalog.validate()
        if (catalog.entries.isEmpty()) return clear()
        val plain = ByteArrayOutputStream()
        DataOutputStream(plain).use { output ->
            output.writeLong(CATALOG_V3)
            output.writeByte(catalog.entries.size)
            for (state in catalog.entries) {
                output.writeUTF(state.id)
                output.writeByte(state.attempts)
                output.writeLong(state.retryAfter)
                output.writeLong(state.timestamp)
                output.writeUTF(state.source)
                output.writeInt(state.success?.let { state.profiles.indexOf(it.profile) } ?: -1)
                output.writeLong(state.success?.time ?: 0L)
                val content = if (state.profiles.isEmpty()) byteArrayOf() else {
                    Vless.compact(state.profiles).encodeToByteArray()
                }
                output.writeInt(content.size)
                output.write(content)
                content.fill(0)
                output.writeUTF(state.metadata.etag)
                output.writeUTF(state.metadata.lastModified)
                output.writeLong(state.metadata.expiresAt)
                output.writeInt(state.metadata.intervalHours)
                output.writeLong(state.metadata.usedBytes ?: -1L)
                output.writeLong(state.metadata.limitBytes ?: -1L)
                output.writeUTF(state.metadata.title.orEmpty())
                output.writeByte(state.failure?.wireCode ?: 0)
                output.writeLong(state.serverRetryAfter)
                output.writeBoolean(state.enabled)
            }
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        check(cipher.iv.size == 12)
        val tmp = file.staging
        try {
            tmp.outputStream().use {
                it.write(cipher.iv)
                it.write(cipher.doFinal(plain.toByteArray()))
                it.fd.sync()
            }
            replace(tmp.absolutePath, file.absolutePath)
        } finally {
            tmp.delete()
        }
    }
}
