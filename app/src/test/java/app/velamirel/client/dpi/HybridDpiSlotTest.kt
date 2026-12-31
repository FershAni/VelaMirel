package app.velamirel.client.dpi

import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.VelaNative
import app.velamirel.client.core.VelaSocketProtector
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import org.junit.After
import org.junit.Assert.*
import org.junit.Test

class HybridDpiSlotTest {
    private val savedProtector = VelaNative.socketProtector

    @After fun resetProtector() {
        VelaNative.socketProtector = savedProtector
    }

    @Test fun activeStandaloneOrPrimaryOwnerPreventsNativeStart() = runBlocking {
        val slot = HybridDpiSlot(Mutex()) { error("must not stop another owner") }
        assertNull(slot.acquire(true, { false }, { true }) { error("standalone active") })
        val primary = VelaSocketProtector { true }
        VelaNative.socketProtector = primary
        assertNull(slot.acquire(true, { false }, { false }) { error("primary tearing down") })
        assertSame(primary, VelaNative.socketProtector)
    }

    @Test fun waitsForPrimaryTeardownAndRechecksOwnership() = runBlocking {
        val slot = HybridDpiSlot(Mutex()) {}
        val primary = VelaSocketProtector { true }
        VelaNative.socketProtector = primary
        var checks = 0
        val lease = slot.acquire(false, { false }, {
            if (++checks == 2) VelaNative.swapSocketProtector(primary, null)
            false
        }) { "/after-primary" }
        checkNotNull(lease).release()
        assertNull(VelaNative.socketProtector)
        VelaNative.socketProtector = primary
        checks = 0
        assertNull(slot.acquire(false, { false }, { ++checks > 1 }) { error("primary restarted") })
        assertSame(primary, VelaNative.socketProtector)
    }

    @Test fun cancellingWhileWaitingDoesNotClearThePreviousOwner() = runBlocking {
        val slot = HybridDpiSlot(Mutex()) { error("not started") }
        val primary = VelaSocketProtector { true }
        VelaNative.socketProtector = primary
        val waiting = CompletableDeferred<Unit>()
        val job = launch {
            slot.acquire(false, { false }, { waiting.complete(Unit); false }) { error("cancelled") }
        }
        waiting.await()
        job.cancel()
        job.join()
        assertSame(primary, VelaNative.socketProtector)
    }

    @Test fun staleSocketCleanupSkipsForeignOwnersRegularFilesAndUnsafeNames() {
        val name = "0123456789ab"
        assertTrue(removableHybridSocket(name, 1001, 1001, true))
        assertTrue(removableHybridSocket(name.repeat(2), 1001, 1001, true))
        assertFalse(removableHybridSocket(name, 1000, 1001, true))
        assertFalse(removableHybridSocket(name, 1001, 1001, false))
        listOf("", "../$name", name + "a", name.uppercase(), "x".repeat(12)).forEach {
            assertFalse(removableHybridSocket(it, 1001, 1001, true))
        }
    }

    @Test fun failedBindRemovesOnlyItsGuardAndAllowsRetry() = runBlocking {
        var stops = 0
        val slot = HybridDpiSlot(Mutex()) { stops++ }
        assertNull(slot.acquire(false, { it == 42 }, { false }) {
            assertEquals(0, VelaNative.onNativeProtectSocket(41))
            assertEquals(1, VelaNative.onNativeProtectSocket(42))
            null
        })
        assertEquals(0, stops)
        assertNull(VelaNative.socketProtector)
        checkNotNull(slot.acquire(false, { false }, { false }) { "/retry" }).release()
        assertEquals(1, stops)
    }

    @Test fun exceptionDuringOpenDoesNotRemoveAReplacementProtector() = runBlocking {
        val slot = HybridDpiSlot(Mutex()) { error("no listener") }
        val replacement = VelaSocketProtector { true }
        val failure = runCatching {
            slot.acquire(false, { false }, { false }) {
                VelaNative.socketProtector = replacement
                throw IllegalArgumentException()
            }
        }.exceptionOrNull()
        assertTrue(failure is IllegalArgumentException)
        assertSame(replacement, VelaNative.socketProtector)
        assertTrue(slot.canStartStandalone(false))
    }

    @Test fun overlappingAttemptsHaveOneOwnerAndReleaseExactlyOnce() = runBlocking {
        var stops = 0
        val slot = HybridDpiSlot(Mutex()) { stops++ }
        val winner = List(8) { n ->
            async { slot.acquire(false, { true }, { false }) { "/attempt$n" } }
        }.awaitAll().filterNotNull().single()
        List(8) { async { winner.release() } }.awaitAll()
        assertEquals(1, stops)
        assertNull(VelaNative.socketProtector)
    }

    @Test fun closingAnOldLeaseCannotReleaseTheNewNetworkOrStopItsListener() = runBlocking {
        var stops = 0
        val slot = HybridDpiSlot(Mutex()) {
            assertNotNull(VelaNative.socketProtector)
            stops++
        }
        val wifi = checkNotNull(slot.acquire(false, { true }, { false }) { "/wifi" })
        assertEquals("/wifi", wifi.socketPath)
        assertFalse(slot.canStartStandalone(false))
        assertNull(slot.acquire(true, { false }, { false }) { error("second owner") })
        wifi.release()
        assertNull(VelaNative.socketProtector)
        assertFalse(slot.canStartStandalone(true))
        val mobile = checkNotNull(slot.acquire(true, { false }, { false }) { "/mobile" })
        wifi.release()
        assertEquals(true, slot.activeMobile)
        assertEquals(1, stops)
        assertEquals(0, VelaNative.onNativeProtectSocket(41))
        mobile.release()
        assertEquals(2, stops)
        assertTrue(slot.canStartStandalone(false))
    }

    @Test fun cancelledDispatchAfterNativeStartStillStopsTheListener() = runBlocking {
        var stops = 0
        val slot = HybridDpiSlot(Mutex()) { stops++ }
        val job = launch {
            slot.acquire(false, { false }, { false }) {
                cancel()
                "/cancelled"
            }
        }
        job.join()
        assertTrue(job.isCancelled)
        assertEquals(1, stops)
        assertNull(VelaNative.socketProtector)
        assertTrue(slot.canStartStandalone(false))
    }

    @Test fun pathIsPrivateRandomAndLimitedInUtf8Bytes() {
        val base = "/data/user/0/app.velamirel.client.testbuild/no_backup/hd"
        val first = checkNotNull(hybridSocketPath(base))
        assertTrue(first.matches(Regex("$base/[0-9a-f]{24}")))
        assertNotEquals(first, hybridSocketPath(base))
        assertEquals(107, checkNotNull(hybridSocketPath("/a" + "я".repeat(40))).encodeToByteArray().size)
        assertEquals(96, checkNotNull(hybridSocketPath("/ab" + "я".repeat(40))).encodeToByteArray().size)
        assertEquals(107, checkNotNull(hybridSocketPath("/a" + "я".repeat(46))).encodeToByteArray().size)
        assertNull(hybridSocketPath("/ab" + "я".repeat(46)))
        assertNull(hybridSocketPath("relative"))
        assertNull(hybridSocketPath("/path/../escape"))
        assertEquals(-1, VelaNative.startDpiProxy("  unix:/private", 0))
        assertFalse(VelaNative.startPrivateDpiProxy(first, DpiPreset.AUTO_BALANCED, false))
    }

    @Test fun adoptedStorageUsesShortNamesOnlyWhenThePrivatePathStillFits() {
        val root = "/mnt/expand/01234567-89ab-cdef-0123-456789abcdef/user/0/app.velamirel.client"
        val directory = "$root/no_backup/hd"
        val path = checkNotNull(hybridSocketPath(directory))
        assertEquals(directory, path.substringBeforeLast('/'))
        assertTrue(path.substringAfterLast('/').matches(Regex("[0-9a-f]{12}")))
        assertEquals(102, path.encodeToByteArray().size)
        assertNotEquals(path, hybridSocketPath(directory))
        assertNull(hybridSocketPath("$root.debug/no_backup/hd"))
        assertNull(hybridSocketPath("$root.testbuild/no_backup/hd"))
    }
}
