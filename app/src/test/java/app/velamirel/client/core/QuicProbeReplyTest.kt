package app.velamirel.client.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class QuicProbeReplyTest {
    private val peer = InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), 443)
    private val request = ByteArray(23) { it.toByte() }
    private val response = ByteArray(27).apply {
        this[0] = 0xc0.toByte()
        this[5] = 8
        this[14] = 8
        request.copyInto(this, 6, 15, 23)
        request.copyInto(this, 15, 6, 14)
        this[26] = 1
    }

    @Test fun loopbackProbeReadsTheCompleteResponseAfterATinyDatagram() = runBlocking {
        DatagramSocket(0, peer.address).use { server ->
            server.soTimeout = 5_000
            val result = async(Dispatchers.IO) {
                NetworkModeProbe.probeMasqueQuicH3(peer.address.hostAddress!!, server.localPort)
            }
            val received = DatagramPacket(ByteArray(1500), 1500)
            server.receive(received)
            assertEquals(1200, received.length)
            val reply = response.copyOf()
            received.data.copyInto(reply, 6, 15, 23)
            received.data.copyInto(reply, 15, 6, 14)
            server.send(DatagramPacket(reply, 3, received.socketAddress))
            server.send(DatagramPacket(reply, reply.size, received.socketAddress))
            assertTrue(result.await().ok)
        }
    }

    @Test fun cancellingTheTestInterruptsPendingLoopbackReceive() = runBlocking {
        DatagramSocket(0, peer.address).use { server ->
            server.soTimeout = 5_000
            val result = async(Dispatchers.IO) {
                NetworkModeProbe.probeMasqueQuicH3(peer.address.hostAddress!!, server.localPort)
            }
            server.receive(DatagramPacket(ByteArray(1500), 1500))
            // No reply. Cancellation must not need the full 2200 ms socket timeout.
            withTimeout(1_500L) { result.cancelAndJoin() }
            assertTrue(result.isCancelled)
        }
    }

    @Test fun unrelatedShortAndStalePacketsDoNotMaskTheMatchingReply() {
        var now = 100L
        val budgets = mutableListOf<Int>()
        val status = NetworkModeProbe.awaitQuicReply(peer, request, now, { now }) { packet, remaining ->
            budgets.add(remaining)
            assertTrue(packet.length >= response.size)
            packet.socketAddress = peer
            response.copyInto(packet.data)
            packet.length = response.size
            when (budgets.size) {
                1 -> packet.socketAddress = InetSocketAddress(peer.address, 8443)
                2 -> packet.length = 4
                3 -> packet.data[6] = 0
                4 -> Unit
                else -> error("missed matching reply")
            }
            now += 20
        }
        assertEquals(listOf(2200, 2180, 2160, 2140), budgets)
        assertEquals(ProbeChannelStatus(true, 80, "H3"), status)
    }

    @Test fun discardedPacketsCannotExtendTheDeadline() {
        var now = 0L
        val status = NetworkModeProbe.awaitQuicReply(peer, request, now, { now }) { packet, _ ->
            check(now < 2200)
            packet.socketAddress = peer
            packet.length = 0
            now += 550
        }
        assertEquals(2200L, now)
        assertEquals(ProbeChannelStatus(false, 0, "timeout"), status)
    }

    @Test fun matchingReplyDeliveredAfterTheBudgetIsNotReportedAsSuccess() {
        var now = 0L
        val status = NetworkModeProbe.awaitQuicReply(peer, request, now, { now }) { packet, _ ->
            packet.socketAddress = peer
            response.copyInto(packet.data)
            packet.length = response.size
            now = 2201
        }
        assertEquals(ProbeChannelStatus(false, 0, "timeout"), status)
    }
}
