package app.velamirel.client.core

import java.io.IOException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class HealthDnsTest {
    private fun u16(n: Int) = byteArrayOf((n ushr 8).toByte(), n.toByte())
    private fun vector(data: ByteArray) = u16(data.size) + data
    private fun param(key: Int, data: ByteArray) = u16(key) + vector(data)
    private val host = "\u0004test\u0004defo\u0002ie\u0000".toByteArray()
    private val config = vector(u16(0xfe0d) + vector(byteArrayOf(1, 2, 3)))
    private val ech = param(5, config)

    private fun record(
        params: ByteArray = ech,
        priority: Int = 1,
        owner: ByteArray = u16(0xc00c),
        target: ByteArray = byteArrayOf(0),
    ) = owner + u16(65) + u16(1) + u16(0) + u16(30) + vector(u16(priority) + target + params)

    private fun packet(vararg answers: ByteArray): ByteArray {
        val header = u16(1234) + u16(0x8180) + u16(1) + u16(answers.size) + u16(0) + u16(0)
        return answers.fold(header + host + u16(65) + u16(1)) { bytes, rr -> bytes + rr }
    }

    @Test fun matchesQuestionAndChoosesPreferredServiceWithoutRemovingLengthPrefix() {
        val other = vector(u16(0xfe0d) + vector(byteArrayOf(6)))
        val params = param(0, u16(5)) + param(1, byteArrayOf(2, 104, 50)) + ech
        val input = packet(record(param(5, other), 10), record(params, target = host))
        input[13] = 'T'.code.toByte()
        assertArrayEquals(config, HealthDns.parse(input))
    }

    @Test fun emptyAnswerAliasUnrelatedOwnerAndUnsupportedServicesAreNotEvidenceOfEch() {
        assertNull(HealthDns.parse(packet()))
        assertNull(HealthDns.parse(packet(record(byteArrayOf()))))
        assertNull(HealthDns.parse(packet(record(owner = u16(0xc011)))))
        assertNull(HealthDns.parse(packet(record(priority = 0, target = host), record())))
        assertNull(HealthDns.parse(packet(record(target = "\u0001x\u0000".toByteArray()))))
        assertNull(HealthDns.parse(packet(record(param(3, u16(8443)) + ech))))
        assertNull(HealthDns.parse(packet(record(param(0, u16(123)) + ech + param(123, u16(1))))))
        val h3Only = param(1, byteArrayOf(2, 104, 51)) + param(2, byteArrayOf()) + ech
        assertNull(HealthDns.parse(packet(record(h3Only))))
    }

    @Test fun truncatedResponsesWrongQuestionInvalidStatusAndNamePointersAreErrors() {
        val input = packet(record())
        for (length in input.indices) invalid(input.copyOf(length))
        invalid(input + 0.toByte())
        invalid(input.clone().also { it[2] = 0x83.toByte() })
        invalid(input.clone().also { it[3] = 0x83.toByte() })
        invalid(input.clone().also { it[13] = 0x41 })
        invalid(packet(record(owner = u16(0xc000 + packet().size))))
        invalid(packet(record(target = u16(0xc00c))))
    }

    @Test fun validatesParametersAndOuterConfigFramingEvenAfterAValidRecord() {
        for (bad in listOf(
            ech + ech, ech + param(3, u16(443)), ech + byteArrayOf(1),
            param(0, u16(4)) + ech, param(1, byteArrayOf(3, 104, 50)) + ech,
            param(2, byteArrayOf()) + ech, param(4, byteArrayOf(1)) + ech,
            param(5, config.copyOf(config.size - 1)), param(5, u16(0)),
            param(5, vector(u16(0xfe0d) + u16(5) + byteArrayOf(1))),
        )) invalid(packet(record(), record(bad)))
    }

    private fun invalid(input: ByteArray) {
        assertThrows(IOException::class.java) { HealthDns.parse(input) }
    }
}
