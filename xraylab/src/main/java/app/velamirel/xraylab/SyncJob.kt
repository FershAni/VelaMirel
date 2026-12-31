package app.velamirel.xraylab

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit

/** Wake often enough for e.g. 4h and 6h feeds, without downloading either on an early wake. */
internal fun SubscriptionCatalog.syncIntervalHours(): Int {
    tailrec fun gcd(x: Int, y: Int): Int = if (y == 0) x else gcd(y, x % y)
    return entries.filter { it.enabled && it.source.isNotEmpty() }
        .map { it.metadata.intervalHours.takeIf { hours -> hours > 0 } ?: 6 }
        .reduceOrNull(::gcd) ?: 6
}

class SyncJob : JobService() {
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    // Periodic work and a deferred manual batch can overlap in JobScheduler.
    // Serialize the actual transfers, but stop/finish each Android job separately.
    private val running = mutableMapOf<Int, Pair<JobParameters, Future<*>>>()

    override fun onStartJob(params: JobParameters): Boolean {
        val id = params.jobId
        running.remove(id)?.second?.cancel(true)
        val work = worker.submit {
            // Periodic jobs run again at the next opportunity. Avoid aggressive retry on a restricted link.
            val retry = try {
                val store = SubscriptionStore(applicationContext)
                if (id == RECOVERY_ID) {
                    store.recoverNetworkFailures(params.extras.getLong(RECOVERY_STAMP))
                } else store.refreshDue()
                false
            } catch (_: CatalogBusy) {
                // A manual edit won the race before any request could start.
                !Thread.currentThread().isInterrupted
            } catch (_: Exception) {
                // Individual feed failures already have persisted backoff. Only a job-level
                // failure (for example a concurrent edit) needs another scheduler attempt.
                id == JOB_ID && !Thread.currentThread().isInterrupted
            }
            main.post {
                if (running[id]?.first === params) {
                    running.remove(id)
                    jobFinished(params, retry)
                }
            }
        }
        running[id] = params to work
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        running.remove(params.jobId)?.second?.cancel(true)
        return false
    }

    override fun onDestroy() {
        running.clear()
        worker.shutdownNow()
        super.onDestroy()
    }

    internal companion object {
        private const val JOB_ID = 0x564c0132
        private const val RECOVERY_ID = 0x564c0180
        private const val RECOVERY_STAMP = "retryAt"

        fun queueRecovery(context: Context, retryAt: Long): Boolean {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return false
            // Only a timestamp crosses the system boundary. The source list is
            // always read back from the app's encrypted catalogue at execution.
            val job = JobInfo.Builder(RECOVERY_ID, ComponentName(context, SyncJob::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setMinimumLatency(TimeUnit.MINUTES.toMillis(15))
                .setBackoffCriteria(TimeUnit.MINUTES.toMillis(15), JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                .setPersisted(true)
                .setExtras(PersistableBundle().apply { putLong(RECOVERY_STAMP, retryAt) })
                .build()
            return scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS
        }

        fun ensureScheduled(context: Context): Boolean {
            val scheduler = checkNotNull(context.getSystemService(JobScheduler::class.java))
            if (scheduler.getPendingJob(JOB_ID) != null) return false
            check(scheduler.schedule(job(context, 6)) == JobScheduler.RESULT_SUCCESS)
            return true
        }

        fun adjustInterval(context: Context, hours: Int) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            val pending = scheduler.getPendingJob(JOB_ID) ?: return
            if (pending.intervalMillis == TimeUnit.HOURS.toMillis(hours.toLong())) return
            // If Android declines the replacement, the old job remains a safe fallback.
            scheduler.schedule(job(context, hours))
        }

        private fun job(context: Context, hours: Int) =
            JobInfo.Builder(JOB_ID, ComponentName(context, SyncJob::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPersisted(true)
                .setPeriodic(TimeUnit.HOURS.toMillis(hours.toLong()))
                .setBackoffCriteria(TimeUnit.MINUTES.toMillis(30), JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                .build()

        fun cancel(context: Context) {
            context.getSystemService(JobScheduler::class.java)?.let {
                it.cancel(JOB_ID)
                it.cancel(RECOVERY_ID)
            }
        }
    }
}
