package app.velamirel.client.core

import android.net.DnsResolver
import android.net.Network
import android.os.Build
import android.os.CancellationSignal
import androidx.annotation.RequiresApi
import java.io.IOException
import java.net.SocketTimeoutException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** A single diagnostic query on the selected physical link. Never used to resolve user traffic. */
internal object HealthDns {
    private const val HOST = "test.defo.ie"
    private const val HTTPS = 65
    private const val ECH = 5
    private val labels = HOST.split('.')

    suspend fun echConfig(network: Network): ByteArray? {
        if (Build.VERSION.SDK_INT < 29) throw UnsupportedOperationException()
        return withContext(Dispatchers.IO) {
            val response = withTimeoutOrNull(2_500L) { query(network) }
                ?: throw SocketTimeoutException()
            parse(response)
        }
    }

    @RequiresApi(29)
    private suspend fun query(network: Network): ByteArray = suspendCancellableCoroutine { waiting ->
        val cancel = CancellationSignal()
        waiting.invokeOnCancellation { cancel.cancel() }
        val callback = object : DnsResolver.Callback<ByteArray> {
            override fun onAnswer(answer: ByteArray, rcode: Int) {
                if (rcode == 0) waiting.resume(answer) else waiting.resumeWithException(IOException())
            }

            override fun onError(error: DnsResolver.DnsException) {
                waiting.resumeWithException(IOException(error))
            }
        }
        try {
            DnsResolver.getInstance().rawQuery(
                network, HOST, DnsResolver.CLASS_IN, HTTPS, DnsResolver.FLAG_EMPTY,
                Dispatchers.IO.asExecutor(), cancel, callback,
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: RuntimeException) {
            waiting.resumeWithException(IOException(failure))
        }
    }

    private fun valid(condition: Boolean) {
        if (!condition) throw IOException("Invalid HTTPS DNS response")
    }

    private class Wire(val bytes: ByteArray, var pos: Int = 0, val end: Int = bytes.size) {
        val remaining get() = end - pos

        fun next(): Int {
            valid(pos < end)
            return bytes[pos++].toInt() and 255
        }

        fun word() = (next() shl 8) or next()

        fun take(size: Int): Wire {
            valid(size <= remaining)
            val start = pos
            pos += size
            return Wire(bytes, start, pos)
        }

        fun vector() = take(word())

        fun name(compressed: Boolean = true): List<String> {
            val parts = mutableListOf<String>()
            var cursor = this
            var pointerLimit = pos
            var jumps = 0
            var length = 1
            while (true) {
                val n = cursor.next()
                if (n == 0) return parts
                if (n >= 192 && compressed) {
                    val offset = ((n and 63) shl 8) or cursor.next()
                    valid(offset in 12 until pointerLimit && ++jumps <= 32)
                    cursor = Wire(bytes, offset, pointerLimit)
                    pointerLimit = offset
                } else {
                    length += n + 1
                    valid(n <= 63 && length <= 255)
                    val label = cursor.take(n)
                    parts += String(bytes, label.pos, n, Charsets.US_ASCII).lowercase()
                }
            }
        }
    }

    internal fun parse(answer: ByteArray): ByteArray? {
        valid(answer.size <= 65535)
        val dns = Wire(answer)
        dns.word() // Transaction matching belongs to DnsResolver.
        val flags = dns.word()
        valid(flags and 0xfa4f == 0x8000 && dns.word() == 1)
        val count = dns.word()
        val authority = dns.word()
        val additional = dns.word()
        valid(dns.name() == labels && dns.word() == HTTPS && dns.word() == 1)
        var best = Int.MAX_VALUE
        var result: ByteArray? = null
        var alias = false
        repeat(count + authority + additional) { index ->
            val owner = dns.name()
            val type = dns.word()
            val rrClass = dns.word()
            val ttlHigh = dns.word()
            dns.word()
            val data = dns.vector()
            if (type == 41) valid(ttlHigh ushr 8 == 0) // EDNS extended RCODE
            if (index >= count || type != HTTPS || rrClass != 1 || owner != labels) return@repeat
            val priority = data.word()
            val target = data.name(compressed = false)
            if (priority == 0) {
                alias = true
                return@repeat
            }
            val config = service(data)
            // The TCP socket connects to the original host on port 443. Never follow aliases.
            if (config != null && priority < best && (target.isEmpty() || target == labels)) {
                best = priority
                result = config
            }
        }
        valid(dns.remaining == 0)
        return if (alias) null else result
    }

    // RFC 9460 sections 2 and 7. Only services compatible with the probe's TCP/TLS client apply.
    private fun service(data: Wire): ByteArray? {
        var last = -1
        val keys = mutableSetOf<Int>()
        val required = mutableSetOf<Int>()
        var compatible = true
        var offersTcp = false
        var config: ByteArray? = null
        while (data.remaining > 0) {
            val key = data.word()
            valid(key > last && key != 65535)
            keys += key
            last = key
            val value = data.vector()
            when (key) {
                0 -> {
                    var previous = 0
                    valid(value.remaining > 0)
                    while (value.remaining > 0) {
                        val k = value.word()
                        valid(k > previous)
                        required += k
                        previous = k
                    }
                }
                1 -> {
                    valid(value.remaining > 0)
                    while (value.remaining > 0) {
                        val id = value.take(value.next())
                        valid(id.remaining > 0)
                        val alpn = String(id.bytes, id.pos, id.remaining, Charsets.US_ASCII)
                        if (alpn == "h2" || alpn == "http/1.1") offersTcp = true
                    }
                }
                2 -> valid(value.remaining == 0 && 1 in keys)
                3 -> {
                    valid(value.remaining == 2)
                    compatible = value.word() == 443
                }
                4, 6 -> {
                    val size = if (key == 4) 4 else 16
                    valid(value.remaining > 0 && value.remaining % size == 0)
                }
                ECH -> {
                    // RFC 9848 includes the length prefix. The TLS client parses versioned contents.
                    val start = value.pos
                    val list = value.vector()
                    valid(value.remaining == 0 && list.remaining > 0)
                    while (list.remaining > 0) {
                        list.word()
                        list.vector()
                    }
                    config = value.bytes.copyOfRange(start, value.end)
                }
            }
        }
        valid(keys.containsAll(required))
        if (!compatible || (2 in keys && !offersTcp) || required.any { it > 6 }) return null
        return config
    }
}
