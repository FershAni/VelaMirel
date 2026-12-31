package app.velamirel.client.dpi

import android.content.Context
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import app.velamirel.client.core.VelaNative
import app.velamirel.client.core.VelaSocketProtector
import app.velamirel.xraylab.HybridDpiLease
import java.io.File
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Rust has one DPI listener per process. All ownership checks share the standalone controller's mutex. */
internal class HybridDpiSlot(
    private val mutex: Mutex,
    private val stop: () -> Unit,
) {
    private var active: Lease? = null
    val activeMobile: Boolean? get() = active?.mobile

    // Keep the slot reserved across a network handover, when the old listener is already gone.
    fun canStartStandalone(hybridActive: Boolean) = active == null && !hybridActive

    suspend fun acquire(
        mobile: Boolean,
        bind: (Int) -> Boolean,
        busy: () -> Boolean,
        open: () -> String?,
    ): HybridDpiLease? {
        var acquired: Lease? = null
        try {
            return withContext(Dispatchers.IO) {
                mutex.withLock {
                    if (active != null || busy()) return@withLock null
                    // The primary VPN can release the Android slot slightly before its IO teardown.
                    // Wait at most 600 ms for that exact owner, never for a replacement.
                    val retiring = VelaNative.socketProtector
                    if (retiring != null) {
                        var retries = 24
                        while (VelaNative.socketProtector === retiring) {
                            if (retries-- == 0) return@withLock null
                            delay(25)
                            if (busy()) return@withLock null
                        }
                    }
                    currentCoroutineContext().ensureActive()
                    val protector = VelaSocketProtector { fd -> bind(fd) }
                    if (!VelaNative.swapSocketProtector(null, protector)) return@withLock null
                    try {
                        val path = open() ?: return@withLock null
                        val lease = Lease(path, mobile, protector)
                        acquired = lease
                        active = lease
                        currentCoroutineContext().ensureActive()
                        lease
                    } finally {
                        if (acquired == null) VelaNative.swapSocketProtector(protector, null)
                    }
                }
            }
        } catch (cancelled: CancellationException) {
            // Prompt cancellation on dispatch back to the caller can discard a successful JNI start.
            acquired?.release()
            throw cancelled
        }
    }

    private inner class Lease(
        override val socketPath: String,
        val mobile: Boolean,
        val protector: VelaSocketProtector,
    ) : HybridDpiLease {
        override suspend fun release() {
            withContext(NonCancellable + Dispatchers.IO) {
                mutex.withLock {
                    if (active !== this@Lease) return@withLock
                    try {
                        stop()
                    } finally {
                        VelaNative.swapSocketProtector(protector, null)
                        active = null
                    }
                }
            }
        }
    }
}

private val hybridSocketName = Regex("[0-9a-f]{12}(?:[0-9a-f]{12})?")

internal fun removableHybridSocket(name: String, owner: Int, appUid: Int, socket: Boolean): Boolean =
    socket && owner == appUid && hybridSocketName.matches(name)

/** Called under the DPI mutex after claiming the protector, before starting this process's listener. */
internal fun newHybridSocketPath(context: Context): String? {
    val dir = File(context.noBackupFilesDir, "hd").absolutePath
    val ownerOnly = 0x1c0 // 0700
    try {
        Os.mkdir(dir, ownerOnly)
    } catch (e: ErrnoException) {
        if (e.errno != OsConstants.EEXIST) return null
    }
    val stat = try {
        Os.lstat(dir)
    } catch (_: ErrnoException) {
        return null
    }
    if (!OsConstants.S_ISDIR(stat.st_mode) || stat.st_uid != Process.myUid() ||
        (stat.st_mode and 0x1ff) != ownerOnly
    ) return null
    val path = hybridSocketPath(dir) ?: return null
    // SIGKILL skips Rust's socket-file destructor. lstat deliberately rejects symlinks.
    for (entry in File(dir).listFiles().orEmpty()) {
        try {
            val info = Os.lstat(entry.path)
            if (removableHybridSocket(entry.name, info.st_uid, stat.st_uid, OsConstants.S_ISSOCK(info.st_mode))) {
                Os.remove(entry.path)
            }
        } catch (_: ErrnoException) {
            // Stale entries do not prevent binding a fresh random name.
        }
    }
    return path
}

internal fun hybridSocketPath(directory: String): String? {
    if (!directory.startsWith('/') || '\u0000' in directory ||
        directory.drop(1).split('/').any { it.isEmpty() || it == "." || it == ".." }
    ) return null
    // Adopted storage adds a volume UUID. Keep room for the slash and sun_path's trailing NUL.
    val available = 107 - directory.encodeToByteArray().size - 1
    val length = when {
        available >= 24 -> 24
        available >= 12 -> 12
        else -> return null
    }
    val name = UUID.randomUUID().toString().replace("-", "").take(length)
    return "$directory/$name"
}
