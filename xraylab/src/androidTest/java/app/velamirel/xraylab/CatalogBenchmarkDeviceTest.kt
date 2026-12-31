@file:Suppress("DEPRECATION")
package app.velamirel.xraylab

import android.app.ActivityManager
import android.content.Context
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
import javax.crypto.KeyGenerator

/** Paired codec observation in the self-targeted Android test APK. No production files or network. */
class CatalogBenchmarkDeviceTest : InstrumentationTestCase() {
    private data class Observation(val writeNs: Long, val readNs: Long, val bytes: Long)

    fun testPairedCatalogMeasurements() {
        val target = instrumentation.targetContext
        assertEquals("app.velamirel.xraylab.test", target.packageName)
        assertEquals(instrumentation.context.applicationInfo.uid, target.applicationInfo.uid)
        assertTrue("The prototype's NIO file operations require API 26+", Build.VERSION.SDK_INT >= 26)
        val root = Files.createTempDirectory(target.noBackupFilesDir.toPath(), "catalog-pairing-").toFile()
        val legacyFile = File(root, "legacy-test.bin")
        val shadowFile = File(root, "shadow-test.bin")
        val alias = "vela.catalog.benchmark.${UUID.randomUUID()}"
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val key = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                init(KeyGenParameterSpec.Builder(alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(128)
                    .build())
            }.generateKey()
            fun legacy() = SubscriptionFile(legacyFile, { key })
            fun shadow() = ShadowCatalogFile(shadowFile, key)
            val manager = target.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            emit("device_api=${Build.VERSION.SDK_INT} abi=${Build.SUPPORTED_ABIS.first()} " +
                "low_ram=${manager.isLowRamDevice} memory_class_mb=${manager.memoryClass} " +
                "max_java_heap_bytes=${Runtime.getRuntime().maxMemory()} pss_is_snapshot=true")
            for (groups in listOf(4, 8)) {
                val expected = fixture(groups)
                val count = expected.entries.sumOf { it.profiles.size }
                fun measureLegacy() = measure(legacyFile, expected,
                    write = { legacy().saveCatalog(expected) },
                    read = { legacy().readCatalog() })
                fun measureShadow() = measure(shadowFile, expected, write = {
                    val rows = ShadowCatalogRows.encode(expected)
                    shadow().write(rows.asSequence(), rows.size)
                }, read = { ShadowCatalogRows.decode(shadow().read()) })

                for (round in 0..5) {
                    val pair = if (round % 2 == 0) listOf("legacy" to measureLegacy(), "shadow" to measureShadow())
                        else listOf("shadow" to measureShadow(), "legacy" to measureLegacy())
                    if (round > 0) for ((codec, sample) in pair) {
                        emit("profiles=$count round=$round codec=$codec write_ns=${sample.writeNs} " +
                            "reopen_ns=${sample.readNs} disk_bytes=${sample.bytes}")
                    }
                }
                // Outside the timed rounds. Snapshot before and after each independent operation.
                snapshot(count, "legacy_before")
                measureLegacy()
                snapshot(count, "legacy_after")
                snapshot(count, "shadow_before")
                measureShadow()
                snapshot(count, "shadow_after")
            }
        } finally {
            try {
                if (keys.containsAlias(alias)) keys.deleteEntry(alias)
            } finally {
                // All entries belong to this fresh, guarded test directory.
                root.listFiles().orEmpty().forEach { check(it.isFile && it.delete()) }
                check(root.delete())
            }
        }
    }

    private fun measure(
        file: File,
        expected: SubscriptionCatalog,
        write: () -> Unit,
        read: () -> SubscriptionCatalog,
    ): Observation {
        val start = System.nanoTime()
        write()
        val written = System.nanoTime()
        val result = read()
        val reopened = System.nanoTime()
        // Fail without dumping the catalog or links; assertions do not affect timing.
        assertTrue("Synthetic catalog round trip differs", expected == result)
        return Observation(written - start, reopened - written, file.length())
    }

    private fun fixture(groups: Int): SubscriptionCatalog = SubscriptionCatalog(List(groups) { group ->
        val profiles = List(256) { ordinal ->
            val hostId = if (ordinal == 0) 0 else group * 256 + ordinal
            requireNotNull(Vless.parseStoredLine(
                "vless://00000000-0000-4000-8000-000000000001@edge-$hostId.example:443?security=tls",
            ))
        }
        SubscriptionState(
            source = "https://feed-$group.example/catalog",
            profiles = profiles,
            timestamp = 20_000L + group,
            success = ConfirmedProfile(profiles.last(), 30_000L + group),
            id = "feed-$group",
            attempts = group % 3,
            retryAfter = 80_000L + group,
            metadata = FeedMetadata(
                etag = "synthetic-$group", expiresAt = 90_000L + group, intervalHours = 12,
                usedBytes = 2L + group, limitBytes = 5000L, title = "Synthetic $group",
            ),
            serverRetryAfter = 70_000L + group,
            enabled = group % 2 == 0,
        )
    })

    private fun snapshot(count: Int, stage: String) {
        val memory = Debug.MemoryInfo()
        Debug.getMemoryInfo(memory)
        val runtime = Runtime.getRuntime()
        emit("profiles=$count memory_snapshot=$stage pss_kb=${memory.totalPss} " +
            "swap_pss_kb=${memory.getMemoryStat("summary.total-swap") ?: "unavailable"} " +
            "java_used_bytes=${runtime.totalMemory() - runtime.freeMemory()} native_alloc_bytes=${Debug.getNativeHeapAllocatedSize()}")
    }

    private fun emit(text: String) {
        instrumentation.sendStatus(0, Bundle().apply {
            putString("stream", "\nCatalogBenchmark $text\n")
        })
    }
}
