package app.velamirel.xraylab

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.IOException
import java.util.zip.GZIPOutputStream
import org.junit.Assert.*
import org.junit.Test

class SingBoxProfileTest {
    private val sample = """{"outbounds":[],"tag":"пример"}""".encodeToByteArray()
    private val path = "https://profiles.example/test".encodeToByteArray()

    private fun DataOutputStream.field(data: ByteArray) {
        var size = data.size
        while (size >= 128) {
            writeByte((size and 127) or 128)
            size = size ushr 7
        }
        writeByte(size)
        write(data)
    }

    private fun envelope(version: Int = 1, write: DataOutputStream.() -> Unit): ByteArray {
        val output = ByteArrayOutputStream()
        output.write(3)
        output.write(version)
        DataOutputStream(GZIPOutputStream(output)).use(write)
        return output.toByteArray()
    }

    private fun fixture(
        version: Int = 1,
        type: Int = 0,
        config: ByteArray = sample,
        name: ByteArray = "тест".encodeToByteArray(),
        remotePath: ByteArray = path,
        auto: Int = 0,
    ) = envelope(version) {
        field(name)
        writeInt(type)
        field(config)
        if (type != 0) field(remotePath)
        if (type == 2 || version == 0 && type == 1) {
            writeByte(auto)
            if (version == 1) writeInt(120)
            writeLong(1_872_000_000L)
        }
    }

    private fun invalid(bytes: ByteArray) {
        val error = assertThrows(IOException::class.java) { readSingBoxProfile(bytes) }
        assertEquals("Invalid sing-box profile", error.message)
        assertNull(error.cause)
    }

    @Test fun returnsOnlyConfigForLocalCloudAndRemoteV0AndV1() {
        for (version in 0..1) for (type in 0..2) {
            assertArrayEquals(sample, readSingBoxProfile(fixture(version, type, auto = 1)))
        }
    }

    @Test fun handlesBomAndMultiByteLengths() {
        val config = ("\uFEFF\n[" + " ".repeat(20_000) + "]").encodeToByteArray()
        assertArrayEquals(config, readSingBoxProfile(fixture(config = config, name = ByteArray(128))))
    }

    @Test fun remoteWithoutContentNeverYieldsItsPath() {
        assertArrayEquals(byteArrayOf(), readSingBoxProfile(fixture(type = 2, config = byteArrayOf())))
        invalid(fixture(config = byteArrayOf()))
        invalid(fixture(type = 1, config = byteArrayOf()))
        invalid(fixture(config = path))
        invalid(fixture(config = "   ".encodeToByteArray()))
    }

    @Test fun rejectsUnknownEnvelopeTypesFlagsAndTruncation() {
        invalid(fixture().also { it[0] = 2 })
        invalid(fixture(version = 2))
        invalid(fixture(type = 3))
        invalid(fixture(type = -1))
        invalid(fixture(type = 2, auto = 2))
        invalid(fixture().also { it[4] = 0 })
        invalid(fixture().also { it[5] = 32 })
        val complete = fixture(type = 2)
        for (size in complete.indices) invalid(complete.copyOf(size))
        invalid(envelope {
            field(path)
            writeInt(2)
            field(sample)
            field(path)
            writeByte(1)
            writeLong(0) // Missing the v1 update interval.
        })
    }

    @Test fun rejectsTrailingInputsAndInvalidCrcOrSize() {
        val valid = fixture()
        invalid(valid + 0.toByte())
        invalid(valid + valid.copyOfRange(2, valid.size))
        invalid(envelope {
            field(path)
            writeInt(0)
            field(sample)
            writeByte(1)
        })
        for (i in valid.size - 8 until valid.size) {
            invalid(valid.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() })
        }
    }

    @Test fun rejectsInvalidUtf8InEveryFieldAndBadLengths() {
        val bad = byteArrayOf(0xc3.toByte(), 0x28)
        invalid(fixture(name = bad))
        invalid(fixture(config = sample + bad))
        invalid(fixture(type = 2, remotePath = bad))
        invalid(envelope { write(ByteArray(11) { 0xff.toByte() }) })
        invalid(envelope { writeByte(100); write(sample) })
        invalid(envelope {
            writeByte(128)
            writeByte(0) // Non-minimal encoding for an empty name.
            writeInt(0)
            field(sample)
        })
    }

    @Test fun byteBudgetIncludesAllUncompressedMetadata() {
        val limit = 8 * 1024 * 1024
        // Name length (4), type (4), config length (1), config.
        val remaining = limit - 9 - sample.size
        assertArrayEquals(sample, readSingBoxProfile(fixture(name = ByteArray(remaining))))
        invalid(fixture(name = ByteArray(remaining + 1)))
        invalid(fixture(type = 2, remotePath = ByteArray(limit)))
        invalid(fixture().copyOf(limit + 1))
    }
}
