@file:Suppress("DEPRECATION")
package app.velamirel.xraylab

import android.os.Build
import android.os.Bundle
import android.os.Debug
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.test.InstrumentationTestCase
import java.io.File
import java.nio.file.Files
import java.security.KeyStore
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.KeyGenerator
import kotlin.concurrent.thread

/** Measures physical synthetic rows only, not a migrated/usable catalog. */
class ShadowCapacityDeviceTest : InstrumentationTestCase() {
    private val count = 10_000

    fun testTenThousandPhysicalRows() {
        val target = instrumentation.targetContext
        assertEquals("app.velamirel.xraylab.test", target.packageName)
        assertEquals(instrumentation.context.applicationInfo.uid, target.applicationInfo.uid)
        assertTrue("Prototype requires API 26+", Build.VERSION.SDK_INT >= 26)
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val root = Files.createTempDirectory(target.noBackupFilesDir.toPath(), "shadow-capacity-").toFile()
        val path = File(root, "shadow.bin")
        val alias = "vela.catalog.capacity.${UUID.randomUUID()}"
        try {
            val key = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                init(KeyGenParameterSpec.Builder(alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(128).build())
            }.generateKey()
            emit("api=${Build.VERSION.SDK_INT} rows=$count max_java_heap_bytes=${Runtime.getRuntime().maxMemory()} " +
                "sampler_interval_ms=20 observed_peak_lower_bound=true time_includes_sampling=true")
            for (rowBytes in listOf(96, 4096)) {
                quietPss(rowBytes, "before")
                sampled(rowBytes, "write") {
                    ShadowCatalogFile(path, key).write((0 until count).asSequence().map { row(it, rowBytes) }, count)
                }
                checkRead(path, key, rowBytes)
                emit("row_bytes=$rowBytes rows=$count disk_bytes=${path.length()}")
                quietPss(rowBytes, "after")
                assertTrue(path.delete())
            }
        } finally {
            try {
                if (store.containsAlias(alias)) store.deleteEntry(alias)
            } finally {
                root.listFiles().orEmpty().forEach { check(it.isFile && it.delete()) }
                check(root.delete())
            }
        }
    }

    private fun checkRead(path: File, key: javax.crypto.SecretKey, rowBytes: Int) {
        val actual = sampled(rowBytes, "read") { ShadowCatalogFile(path, key).read() }
        assertEquals(count, actual.size)
        assertTrue("Synthetic rows changed order, size or content", actual.withIndex().all { (i, s) ->
            s == row(i, rowBytes)
        })
    }

    private fun row(index: Int, bytes: Int): String =
        "fixture-$index.example|".padEnd(bytes, 'x') // ASCII: characters have exactly one UTF-8 byte.

    private fun heapUsed(): Long = Runtime.getRuntime().let { it.totalMemory() - it.freeMemory() }

    private fun <T> sampled(rowBytes: Int, operation: String, action: () -> T): T {
        val before = heapUsed()
        val highest = AtomicLong(before)
        val samples = AtomicInteger(1)
        val done = AtomicBoolean()
        fun sample(): Long = heapUsed().also { used ->
            highest.updateAndGet { maxOf(it, used) }
            samples.incrementAndGet()
        }
        val watcher = thread(name = "catalog-memory-sampler", isDaemon = true) {
            try {
                while (!done.get()) {
                    Thread.sleep(20)
                    if (!done.get()) sample()
                }
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        val start = System.nanoTime()
        var after = before
        var elapsed = 0L
        try {
            return action().also {
                elapsed = System.nanoTime() - start
                after = sample()
            }
        } finally {
            done.set(true)
            watcher.interrupt()
            watcher.join()
            emit("row_bytes=$rowBytes operation=$operation elapsed_with_sampler_ns=$elapsed " +
                "java_before_bytes=$before java_after_bytes=$after " +
                "java_sampled_max_bytes=${highest.get()} samples=${samples.get()}")
        }
    }

    private fun quietPss(rowBytes: Int, stage: String) {
        Thread.sleep(300)
        val memory = Debug.MemoryInfo().also(Debug::getMemoryInfo)
        emit("row_bytes=$rowBytes pss_snapshot=$stage pss_kb=${memory.totalPss} " +
            "quiet_wait_ms=300 gc_forced=false")
    }

    private fun emit(text: String) {
        instrumentation.sendStatus(0, Bundle().apply {
            putString("stream", "\nShadowCapacity $text\n")
        })
    }
}
