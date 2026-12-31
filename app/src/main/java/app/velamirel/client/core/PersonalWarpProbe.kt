package app.velamirel.client.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import app.velamirel.client.dpi.VelaDpiProxyController
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.vpn.VelaVpnService
import app.velamirel.client.warp.VelaWarpController
import app.velamirel.client.warp.WarpCredentialStore
import app.velamirel.xraylab.XrayEngine
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext

/** Explicit measurements only. No registration, endpoint history updates or changes to the running VPN. */
internal object PersonalWarpProbe {
    private val measuring = Mutex()
    private const val UNAVAILABLE = "WARP measurement unavailable"

    // The primary VPN excludes Vela from its TUN. Looking at activeNetwork alone is insufficient.
    @Suppress("DEPRECATION")
    fun ready(context: Context, link: ProbeLink): Boolean {
        if (PersonalWarp.slot(link) == null || !PersonalWarp.compatible(VelaSettingsStore.state.value) ||
            VelaWarpController.state.value.enrolling || VelaVpnService.isRunning.value ||
            VelaDpiProxyController.state.value.running || VelaNative.socketProtector != null ||
            XrayEngine.state.value.xrayControl != null || XrayEngine.vpnActive(context)
        ) return false
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
        if (cm.activeNetwork?.networkHandle != link.handle || NetworkModeProbe.physical(context)?.second != link) {
            return false
        }
        return cm.allNetworks.none {
            cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }

    suspend fun measure(
        context: Context, link: ProbeLink, plan: WarpCheck, onSample: (WarpSample) -> Unit,
    ): List<WarpSample> {
        val app = context.applicationContext
        val cm = app.getSystemService(ConnectivityManager::class.java) ?: error(UNAVAILABLE)
        val tuning = VelaSettingsStore.state.value
        val changed = AtomicBoolean()
        // Catch a temporary switch away and back even when there is no running VPN tracker.
        val watch = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (network.networkHandle != link.handle) changed.set(true)
            }

            override fun onLost(network: Network) {
                if (network.networkHandle == link.handle) changed.set(true)
            }
        }
        fun requireCurrent() {
            if (changed.get() || cm.activeNetwork?.networkHandle != link.handle ||
                NetworkModeProbe.physical(app)?.second != link
            ) throw ProbeUnavailable(changed = true)
            check(ready(app, link) && VelaSettingsStore.state.value == tuning) { UNAVAILABLE }
        }

        check(measuring.tryLock()) { UNAVAILABLE }
        var registered = false
        try {
            val base = withContext(Dispatchers.IO) {
                cm.registerDefaultNetworkCallback(watch)
                registered = true
                requireCurrent()
                // ensureAwgIdentity would silently enroll when the local identity cannot be read.
                val identity = VelaNative.parseAwgEnrollmentJson(WarpCredentialStore.loadAwgIdentityJson(app))
                    ?: error(UNAVAILABLE)
                VelaWarpController.buildTunWarpPayload(
                    mode = TunnelRoutingMode.FULL_WARP_AWG,
                    identity = identity,
                    networkKey = link.networkKey ?: error(UNAVAILABLE),
                    screenOn = true,
                    awgJunkPreset = tuning.awgJunkPreset,
                    awgI1Preset = tuning.awgI1Preset,
                    disableI1Decoy = tuning.awgI1Preset == "off",
                    ipv4Only = tuning.warpIpv4Only || tuning.ipStackMode == "ipv4_only",
                ).also { check(it.mode != 0) { UNAVAILABLE } }
            }
            val samples = ArrayList<WarpSample>(plan.endpoints.size)
            for (endpoint in plan.endpoints) {
                val sample = withContext(Dispatchers.IO) {
                    requireCurrent()
                    currentCoroutineContext().ensureActive()
                    // Strict only for this single measurement. A fallback cannot validate this candidate.
                    val result = VelaNative.probeAwgHandshake(
                        base.copy(customEndpoint = endpoint, strictCustomEndpoint = true),
                        timeoutMs = 9_500,
                        checkConnectivity = true,
                    )
                    currentCoroutineContext().ensureActive()
                    requireCurrent()
                    PersonalWarp.sample(endpoint, result)
                }
                currentCoroutineContext().ensureActive()
                samples.add(sample)
                onSample(sample)
            }
            withContext(Dispatchers.IO) { requireCurrent() }
            return samples
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (lost: ProbeUnavailable) {
            throw lost
        } catch (_: Exception) {
            error(UNAVAILABLE)
        } finally {
            try {
                if (registered) withContext(NonCancellable + Dispatchers.IO) {
                    cm.unregisterNetworkCallback(watch)
                }
            } finally {
                measuring.unlock()
            }
        }
    }
}
