package app.velamirel.xraylab

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** JVM-only experiment for synthetic rows. Not a reader or writer of app catalogs. */
internal class ShadowCatalogFile(
    private val file: File,
    private val key: SecretKey,
    private val publish: (File, File) -> Unit = { staged, destination ->
        Files.move(
            staged.toPath(), destination.toPath(),
            StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING,
        )
    },
) {
    fun write(rows: Sequence<String>, count: Int) {
        require(count in 1..MAX_ROWS)
        val generation = ByteArray(GENERATION_BYTES).also(random::nextBytes)
        val header = ByteBuffer.allocate(HEADER_BYTES)
            .putInt(MAGIC).putInt(VERSION).put(generation).putInt(count).array()
        val destination = file.absoluteFile
        val staged = Files.createTempFile(requireNotNull(destination.parentFile).toPath(), ".shadow-catalog-", ".tmp").toFile()
        var failure: Throwable? = null
        try {
            val iterator = rows.iterator()
            val nonces = HashSet<ByteBuffer>()
            FileOutputStream(staged).use { raw ->
                DataOutputStream(raw.buffered()).use { output ->
                    output.write(header)
                    var remaining = count
                    var index = 0
                    while (remaining > 0) {
                        val rowCount = minOf(CHUNK_ROWS, remaining)
                        val plain = encodeRows(iterator, rowCount)
                        val length = plain.size + TAG_BYTES
                        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                        cipher.init(Cipher.ENCRYPT_MODE, key)
                        val iv = cipher.iv
                        check(iv.size == IV_BYTES && nonces.add(ByteBuffer.wrap(iv)))
                        cipher.updateAAD(frameAad(header, index, rowCount, length))
                        val encrypted = cipher.doFinal(plain)
                        check(encrypted.size == length)
                        output.writeInt(length)
                        output.write(iv)
                        output.write(encrypted)
                        remaining -= rowCount
                        index++
                    }
                    require(!iterator.hasNext()) { "More rows than declared" }
                    output.flush()
                    raw.fd.sync()
                }
            }
            publish(staged, destination)
        } catch (error: Throwable) {
            failure = error
            throw error
        } finally {
            try {
                Files.deleteIfExists(staged.toPath())
            } catch (cleanup: Exception) {
                val primary = failure
                if (primary == null) throw cleanup
                primary.addSuppressed(cleanup)
            }
        }
    }

    fun read(): List<String> = DataInputStream(file.inputStream().buffered()).use { input ->
        val header = ByteArray(HEADER_BYTES).also(input::readFully)
        val parsed = ByteBuffer.wrap(header)
        require(parsed.getInt() == MAGIC && parsed.getInt() == VERSION) { "Invalid shadow header" }
        val count = parsed.getInt(HEADER_BYTES - Int.SIZE_BYTES)
        require(count in 1..MAX_ROWS)
        val rows = ArrayList<String>(count)
        val nonces = HashSet<ByteBuffer>()
        var remaining = count
        var index = 0
        while (remaining > 0) {
            val rowCount = minOf(CHUNK_ROWS, remaining)
            val length = input.readInt()
            require(length in (rowCount * ROW_LENGTH_BYTES + TAG_BYTES)..
                (rowCount * (ROW_LENGTH_BYTES + MAX_ROW_BYTES) + TAG_BYTES)) { "Invalid shadow frame size" }
            val iv = ByteArray(IV_BYTES).also(input::readFully)
            val encrypted = ByteArray(length).also(input::readFully)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * Byte.SIZE_BITS, iv))
            cipher.updateAAD(frameAad(header, index, rowCount, length))
            val plain = cipher.doFinal(encrypted)
            require(nonces.add(ByteBuffer.wrap(iv))) { "Repeated shadow frame IV" }
            DataInputStream(ByteArrayInputStream(plain)).use { frame ->
                repeat(rowCount) {
                    val size = frame.readUnsignedShort()
                    require(size <= MAX_ROW_BYTES && size <= frame.available()) { "Invalid shadow row size" }
                    val bytes = ByteArray(size).also(frame::readFully)
                    rows.add(bytes.decodeToString(throwOnInvalidSequence = true))
                }
                require(frame.read() == -1) { "Unconsumed shadow frame data" }
            }
            remaining -= rowCount
            index++
        }
        require(input.read() == -1) { "Trailing shadow data" }
        rows
    }

    private fun encodeRows(iterator: Iterator<String>, count: Int): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { output ->
            repeat(count) {
                require(iterator.hasNext()) { "Fewer rows than declared" }
                val row = iterator.next()
                require(row.length <= MAX_ROW_BYTES) { "Shadow row too large" }
                val encoded = row.encodeToByteArray(throwOnInvalidSequence = true)
                require(encoded.size <= MAX_ROW_BYTES) { "Shadow row too large" }
                output.writeShort(encoded.size)
                output.write(encoded)
            }
        }
        return bytes.toByteArray()
    }

    private fun frameAad(header: ByteArray, index: Int, rowCount: Int, length: Int): ByteArray =
        ByteBuffer.allocate(HEADER_BYTES + 3 * Int.SIZE_BYTES)
            .put(header).putInt(index).putInt(rowCount).putInt(length).array()

    private companion object {
        const val MAGIC = 0x56434C53 // VCLS
        const val VERSION = 1
        const val MAX_ROWS = 10_000
        const val CHUNK_ROWS = 128
        const val MAX_ROW_BYTES = 4_096
        const val IV_BYTES = 12
        const val TAG_BYTES = 16
        const val GENERATION_BYTES = 16
        const val HEADER_BYTES = 3 * Int.SIZE_BYTES + GENERATION_BYTES
        const val ROW_LENGTH_BYTES = Short.SIZE_BYTES

        val random = SecureRandom()
    }
}
