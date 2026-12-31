@file:Suppress("DEPRECATION")

package app.velamirel.xraylab

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.test.InstrumentationTestCase
import java.io.File

/** Separate library test APK. Never start a VPN, request consent, resolve a name or contact a feed. */
class AutoPilotDeviceTest : InstrumentationTestCase() {
    override fun setUp() {
        super.setUp()
        val target = instrumentation.targetContext
        assertEquals("app.velamirel.xraylab.test", target.packageName)
        assertEquals(instrumentation.context.applicationInfo.uid, target.applicationInfo.uid)
    }

    fun testDefaultRouteIsNotProofOfOurVpn() {
        val context = instrumentation.targetContext
        val cm = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
        // Take another snapshot if Android switched defaults during the observations.
        repeat(3) {
            val active = cm.activeNetwork
            val caps = active?.let(cm::getNetworkCapabilities)
            val activeVpn = XrayEngine.vpnActive(context)
            val tunnel = cm.velaTunnel()
            val link = active?.let(cm::checkLink)
            if (active != cm.activeNetwork || caps != active?.let(cm::getNetworkCapabilities)) return@repeat
            assertNull(tunnel)
            if (active == null) {
                assertFalse(activeVpn)
                return
            }
            if (caps == null) return@repeat
            val vpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            assertEquals(vpn, activeVpn)
            val physical = !vpn && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            assertEquals(physical, link?.path != null)
            if (physical) {
                val observed = checkNotNull(link)
                assertEquals(active.networkHandle, checkNotNull(observed.path).handle)
                assertEquals(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED), observed.validated)
                assertFalse(observed.copy(lockdown = true).mayProbe)
            }
            return
        }
        fail("No stable network snapshot")
    }

    fun testIsolatedCatalogRoundTripAndExpiryThroughAndroidKeyStore() {
        val path = File.createTempFile("catalog-", ".bin", instrumentation.targetContext.noBackupFilesDir)
        val storage = SubscriptionFile(path)
        try {
            val link = "vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls"
            val first = Vless.parse(link).single()
            val second = Vless.parse(link.replace("edge.example", "backup.example")).single()
            val local = SubscriptionState("", listOf(first), 1L, id = "local")
            val remote = SubscriptionState(
                "https://provider.example/feed", listOf(first, second), 1L,
                success = ConfirmedProfile(second, 2L), id = "remote", metadata = FeedMetadata(expiresAt = 50L),
            )
            storage.saveCatalog(SubscriptionCatalog(listOf(local, remote)))
            val restored = SubscriptionFile(path).readCatalog()
            val fresh = SubscriptionOverview(restored, 20L)
            assertEquals(2, fresh.profiles.size)
            assertEquals(1, fresh.duplicates)
            assertEquals(2, fresh.snapshot(4L).groups.size)
            assertTrue(fresh.snapshot(4L).verified.single().profile == second)
            val expired = SubscriptionOverview(restored, 50L)
            assertTrue(expired.profiles == listOf(first))
            assertTrue(expired.snapshot(4L).verified.isEmpty())
            assertEquals(SubscriptionFailure.EXPIRED, expired.sources.single { it.id == "remote" }.failure)
        } finally {
            storage.clear()
        }
        assertFalse(path.exists())
    }

    fun testConfirmedSubscriptionOverflowOnAndroidWithoutNetwork() {
        val directory = kotlin.io.path.createTempDirectory(
            directory = instrumentation.targetContext.noBackupFilesDir.toPath(), prefix = "catalog-limit-",
        ).toFile()
        val path = File(directory, "catalog.bin")
        val storage = SubscriptionFile(path)
        val first = "https://first.example/feed"
        val second = "https://second.example/feed"
        var overflowing = true
        val time = 1_800_000_000_000L
        val store = SubscriptionStore(storage, { true }, {}, { time }, {}, fetch = { source ->
            val host = if (source == first) "one.example" else "two.example"
            val size = if (source == first && overflowing) 257 else 256
            val body = (1..size).joinToString("\n") { port ->
                "vless://00000000-0000-4000-8000-000000000001@$host:$port?security=tls"
            }
            readSubscriptionReport(body.byteInputStream(), -1, verifyRemainder = true)
        })
        try {
            val import = readTxtImport("$first\n$second".byteInputStream())
            assertEquals(1, store.importTxt(import).cappedSources)
            assertEquals(listOf(256, 256), store.overview().sources.map { it.count })
            assertEquals(1, store.refresh().cappedSources)
            overflowing = false
            assertEquals(0, store.refresh().cappedSources)
            assertEquals(listOf(256, 256), SubscriptionFile(path).readCatalog().entries.map { it.profiles.size })
        } finally {
            storage.clear()
            check(directory.delete())
        }
        assertFalse(path.exists())
    }

    fun testManualStopCancelsAutomaticSelectionAndRejectsLateSuccess() {
        val gate = SessionGate()
        val request = gate.beginAuto(7L, false)
        var cancellations = 0
        assertNotNull(gate.takeRequest(request) { cancellations++ })
        assertFalse(gate.claimPrimary())
        assertFalse(gate.publish(request, AutoProgress(AutoStage.CONNECTED)))
        assertTrue(gate.requestStop())
        assertFalse(gate.running(request))
        assertFalse(gate.publish(request, AutoProgress(AutoStage.CONNECTED)))
        assertFalse(gate.requestStop())
        assertEquals(1, cancellations)
        assertEquals(LabState.STOPPING, gate.state.value)
        gate.finish(request, true)
        assertEquals(LabState.IDLE, gate.state.value)
        assertTrue(gate.claimPrimary())
        gate.releasePrimary()
    }

    fun testUnverifiedRouteAndReplacedNetworkCannotClaimRestoration() {
        val path = CheckPath(1L, setOf("synthetic"))
        val failed = TransferSample(0, 0, CheckFailure.TIMEOUT)
        val failures = EndpointResults(failed, failed)
        val baseline = NetworkBaseline(1L, BaselineLink(path, ipv4Available = true), 10L, failures, failures)
        val success = EndpointResults(ProofTarget.CONTROL.expected, ProofTarget.DOWNLOAD.expected)
        val direct = compareConnectivity(baseline, success, 1L, path, false, 20L, 10L)
        assertFalse(direct.verified)
        assertEquals(ConnectivityStatus.ROUTE_UNVERIFIED, direct.connectionStatus)
        val changed = compareConnectivity(baseline, success, 2L, path, true, 20L, 10L)
        assertEquals(0, changed.restoredCount)
        assertEquals(ConnectivityStatus.VPN_VERIFIED_BASELINE_UNKNOWN, changed.connectionStatus)
    }
}
