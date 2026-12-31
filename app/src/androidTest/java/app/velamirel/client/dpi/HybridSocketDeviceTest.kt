@file:Suppress("DEPRECATION")

package app.velamirel.client.dpi

import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.test.InstrumentationTestCase
import app.velamirel.client.core.DpiPreset
import app.velamirel.client.core.VelaNative
import java.io.DataInputStream
import java.io.File
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex

/** Runs in .debug, never opens a VPN, uses a subscription or permits any outbound socket. */
class HybridSocketDeviceTest : InstrumentationTestCase() {
    fun testRustListenerRejectsNamesAndReleasesPathBetweenLeases() = runBlocking {
        val context = instrumentation.targetContext
        assertEquals("app.velamirel.client.debug", context.packageName)
        assertTrue(VelaNative.ensureLoaded())
        assertNull(VelaNative.socketProtector)
        val slot = HybridDpiSlot(Mutex(), VelaNative::stopDpiProxy)
        val paths = mutableSetOf<String>()
        for (mobile in listOf(false, true)) {
            val lease = checkNotNull(slot.acquire(mobile, { false }, { false }) {
                val path = checkNotNull(newHybridSocketPath(context))
                check(VelaNative.startPrivateDpiProxy(path, DpiPreset.AUTO_BALANCED, mobile))
                path
            })
            try {
                assertTrue(paths.add(lease.socketPath))
                assertNull(slot.acquire(!mobile, { false }, { false }) { error("listener reused") })
                LocalSocket().use { socket ->
                    socket.connect(LocalSocketAddress(lease.socketPath, LocalSocketAddress.Namespace.FILESYSTEM))
                    socket.soTimeout = 2_500
                    socket.outputStream.write(byteArrayOf(5, 1, 0, 5, 1, 0, 3))
                    val reply = ByteArray(12)
                    DataInputStream(socket.inputStream).readFully(reply)
                    assertTrue(reply.contentEquals(byteArrayOf(5, 0, 5, 8, 0, 1, 0, 0, 0, 0, 0, 0)))
                }
            } finally {
                lease.release()
            }
            assertFalse(File(lease.socketPath).exists())
            assertNull(VelaNative.socketProtector)
        }
    }
}
