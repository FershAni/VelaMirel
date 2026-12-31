package app.velamirel.xraylab

import android.net.Network
import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.Call
import okhttp3.Callback
import okhttp3.Dns
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response

/** DNS, sockets and the connection pool belong to the same physical network. */
internal class FinderHttp(network: Network) {
    private val client = OkHttpClient.Builder()
        .socketFactory(network.socketFactory)
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val addresses = try {
                    network.getAllByName(hostname).toList()
                } catch (_: RuntimeException) {
                    throw UnknownHostException()
                }
                if (addresses.isEmpty() || !addresses.all(SubscriptionHttp::external)) throw UnknownHostException()
                return addresses
            }
        })
        .proxy(Proxy.NO_PROXY)
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .callTimeout(20, TimeUnit.SECONDS)
        .build()

    suspend fun metadata(url: String, raw: Boolean = false): String {
        val target = SubscriptionHttp.url(url)
        require(target.host == "api.github.com" && target.port == 443 && target.toString() == url)
        if (raw) {
            require(target.query == null && README_PATH.matches(target.encodedPath))
        } else {
            require(target.encodedPath == "/search/repositories" && !target.queryParameter("q").isNullOrBlank())
            require(target.queryParameterNames.all { it in SEARCH_KEYS && target.queryParameterValues(it).size == 1 })
        }
        val request = Request.Builder().url(target)
            .header("Accept", if (raw) "application/vnd.github.raw+json" else "application/vnd.github+json")
            .build()
        return fetch(request) { response ->
            if (response.code == 404) throw RefreshRefused(response.code)
            if (response.code != 200 || response.header("Content-Range") != null) throw IOException()
            val body = response.body ?: throw IOException()
            if (body.contentLength() > MAX_METADATA) throw IOException()
            readDocumentBytes(body.byteStream(), MAX_METADATA).decodeToString(throwOnInvalidSequence = true)
        }
    }

    suspend fun preview(link: FinderLink): FeedResponse {
        val request = SubscriptionHttp.request(finderSource(link.url), null, System.currentTimeMillis())
        // accept verifies the full stream and enforces the subscription format and byte limits.
        return fetch(request) { SubscriptionHttp.accept(it, null, System.currentTimeMillis()) }
    }

    suspend fun direct(): FinderDirect = try {
        val target = ProofTarget.CONTROL
        val url = target.url.toHttpUrl().newBuilder().addQueryParameter("v", UUID.randomUUID().toString()).build()
        val request = Request.Builder().url(url).header("Accept-Encoding", "identity").build()
        fetch(request) { response ->
            val body = response.body ?: return@fetch FinderDirect.FAILED
            val cached = response.cacheResponse != null || response.networkResponse == null ||
                response.header("Age")?.toLongOrNull()?.let { it > 0 } == true ||
                response.header("CF-Cache-Status").equals("HIT", ignoreCase = true)
            val sample = inspectTransfer(target, response.code, body.byteStream(), response.header("Content-Type"),
                cached, response.handshake != null)
            if (sample == target.expected) FinderDirect.PASSED else FinderDirect.FAILED
        }
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        FinderDirect.FAILED
    }

    private suspend fun <T> fetch(request: Request, read: (Response) -> T): T =
        suspendCancellableCoroutine { continuation ->
            val get = request.newBuilder()
                .header("User-Agent", "VelaMirel")
                .header("Cache-Control", "no-store, no-cache")
                .build()
            // OkHttp can follow a 503 with Retry-After: 0 even when connection retries are disabled.
            var sent = false
            val call = client.newBuilder().addNetworkInterceptor { chain ->
                if (sent) throw IOException()
                sent = true
                chain.proceed(chain.request())
            }.build().newCall(get)
            continuation.invokeOnCancellation { call.cancel() }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    continuation.resumeWithException(e)
                }

                override fun onResponse(call: Call, response: Response) {
                    val result: Result<T> = try {
                        response.use {
                            if (!continuation.isActive) return
                            if (it.code == 403 || it.code == 429) throw FinderException(FinderError.LIMIT)
                            Result.success(read(it))
                        }
                    } catch (error: Exception) {
                        Result.failure(error)
                    }
                    continuation.resumeWith(result)
                }
            })
        }

    private companion object {
        const val MAX_METADATA = 512 * 1024
        val README_PATH = Regex("/repos/[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}/readme")
        val SEARCH_KEYS = setOf("q", "per_page", "sort", "order")
    }
}
