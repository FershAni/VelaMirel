package app.velamirel.xraylab

import java.io.IOException
import java.io.InterruptedIOException
import java.net.SocketTimeoutException

internal class RefreshRefused(val status: Int, val until: Long = 0L, val expiredAt: Long? = null) : IOException() {
    val failure get() = if (expiredAt != null) SubscriptionFailure.EXPIRED else when (status) {
        401, 403 -> SubscriptionFailure.AUTH
        404 -> SubscriptionFailure.MISSING
        410 -> SubscriptionFailure.GONE
        429 -> SubscriptionFailure.RATE_LIMIT
        in 300..399 -> SubscriptionFailure.REDIRECT
        in 500..599, 408 -> SubscriptionFailure.SERVER
        else -> SubscriptionFailure.INVALID
    }

    val retryable get() = expiredAt == null && until == 0L && (status == 408 || status in 500..599)
}

internal data class RefreshResult(val report: ImportReport?, val attempts: Int) {
    override fun toString() = "RefreshResult(attempts=$attempts, profiles=${report?.profiles?.size ?: 0})"
}

/** One source, including parsing. The caller owns persistence and the final revision check. */
internal fun refreshAttempts(
    active: () -> Boolean,
    pause: (Long) -> Unit = { Thread.sleep(it) },
    failed: (IOException) -> Unit = {},
    load: () -> ImportReport,
): RefreshResult {
    fun checkActive() {
        if (Thread.currentThread().isInterrupted || !active()) throw InterruptedIOException()
    }

    var attempt = 0
    try {
        while (true) {
            checkActive()
            attempt++
            val report = try {
                load()
            } catch (failure: IOException) {
                checkActive()
                // OkHttp's whole-call timeout is a plain InterruptedIOException("timeout").
                if (failure is InterruptedIOException && failure !is SocketTimeoutException &&
                    failure.message != "timeout"
                ) throw failure
                if (attempt == 3 || failure is RefreshRefused && !failure.retryable) {
                    failed(failure)
                    return RefreshResult(null, attempt)
                }
                null
            }
            checkActive()
            if (!report?.profiles.isNullOrEmpty() || attempt == 3) return RefreshResult(report, attempt)
            pause(attempt * 1_000L)
        }
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        throw InterruptedIOException()
    }
}
