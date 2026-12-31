package app.velamirel.xraylab

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import kotlinx.coroutines.CancellationException
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext

enum class LabState { IDLE, STARTING, RUNNING, STOPPING, ERROR }

internal object NativeBridge {
    init { System.loadLibrary("velaxray") }

    external fun open(config: ByteArray, tunFd: Int, guard: SocketGuard, metrics: IntArray? = null): Int
    external fun close()
    external fun healthEch(fd: Int, config: ByteArray): Int
}

/**
 * Run on IO with a dedicated connected socket, closed by the caller after use.
 * 1 accepted, 2 rejected, 3 TLS failed, 4 unavailable, 5 timed out.
 */
fun checkHealthEch(socket: java.net.Socket, config: ByteArray): Int {
    // Before Q, fromSocket could return the socket's own descriptor.
    if (android.os.Build.VERSION.SDK_INT < 29 || !socket.isConnected || socket.isClosed ||
        config.size !in 1..65535 || android.os.Looper.myLooper() == android.os.Looper.getMainLooper()
    ) return 4
    return try {
        val copy = ParcelFileDescriptor.fromSocket(socket) ?: return 4
        copy.use { NativeBridge.healthEch(it.fd, config) }
    } catch (_: LinkageError) {
        4
    } catch (_: Exception) {
        4
    }
}

internal fun ConnectivityManager.physical(network: Network): Boolean {
    val caps = getNetworkCapabilities(network) ?: return false
    return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
        !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
}

/** Called synchronously by the native dialer before connect(). */
internal class SocketGuard(
    private val cm: ConnectivityManager,
    private val network: Network,
    private val vpn: VpnService?,
    private val isCurrent: () -> Boolean = { true },
    private val deviceLost: (() -> Unit)? = null,
) {
    fun disconnected() { deviceLost?.invoke() }
    @Volatile var routes: HybridSession? = null

    fun hybridConfig(): String = routes?.config ?: ""

    fun routeApp(protocol: Int, src: ByteArray, srcPort: Int, dst: ByteArray, dstPort: Int): Int {
        if (!isCurrent()) return -1
        val selected = runCatching { routes?.route(protocol, src, srcPort, dst, dstPort) }.getOrNull()
        return if (isCurrent()) selected ?: 1 else -1
    }

    fun routeEvent(code: Int) {
        if (isCurrent()) routes?.traffic?.event(code)
    }

    fun bind(fd: Int): Boolean = runCatching {
        if (!isCurrent() || !cm.physical(network)) return false
        if (vpn != null) {
            if (!vpn.protect(fd)) return false
        } else if (network != cm.activeNetwork || XrayEngine.sessions.primaryState.value) return false
        ParcelFileDescriptor.fromFd(fd).use { network.bindSocket(it.fileDescriptor) }
        isCurrent() && cm.physical(network) && (vpn != null || network == cm.activeNetwork)
    }.getOrDefault(false)
}

internal class SessionGate {
    private val status = MutableStateFlow(LabState.IDLE)
    val state = status.asStateFlow()
    private var next = 0L
    private var pending: TunnelRequest? = null
    private val progress = MutableStateFlow(AutoProgress(AutoStage.IDLE))
    val auto = progress.asStateFlow()
    private val current = MutableStateFlow<Profile?>(null)
    val currentProfile = current.asStateFlow()
    @Volatile var sourceRevision: Long = -1L
        private set
    private var cancelActive: (() -> Unit)? = null

    // The primary VPN excludes Vela from its TUN. activeNetwork alone cannot see it.
    private val primary = MutableStateFlow(false)
    private var primaryImportGeneration = 0L
    @Synchronized fun qrImportOwner() = QrImportOwner(next, primaryImportGeneration)
    val primaryState = primary.asStateFlow()
    private val hybrid = MutableStateFlow(false)
    val hybridActive = hybrid.asStateFlow()

    private fun idle() = state.value == LabState.IDLE || state.value == LabState.ERROR

    // Diagnostic ownership is independent of VPN request IDs and never queued.
    // Cancel invalidates publication but keeps the lease until native work drains.
    class DiagnosticLease internal constructor()
    private var diagnosticLease: DiagnosticLease? = null
    private var diagnosticCancelled = false

    // The pending Android consent dialog is app-wide even if Hub and standalone
    // screens own different ViewModels. A queued VPN consumes only its own token.
    class ConsentReservation internal constructor()
    private var consentReservation: ConsentReservation? = null
    private var consentInvalidated = false

    @Synchronized fun reserveConsent(): ConsentReservation? {
        if (!idle() || primary.value || diagnosticLease != null || consentReservation != null) return null
        return ConsentReservation().also {
            consentReservation = it
            consentInvalidated = false
        }
    }

    @Synchronized fun releaseConsent(reservation: ConsentReservation): Boolean {
        if (consentReservation !== reservation) return false
        consentReservation = null
        return true
    }

    @Synchronized fun beginDiagnostics(): DiagnosticLease? {
        if (!idle() || primary.value || diagnosticLease != null || consentReservation != null) return null
        return DiagnosticLease().also {
            diagnosticLease = it
            diagnosticCancelled = false
        }
    }

    @Synchronized fun diagnosticsCurrent(lease: DiagnosticLease): Boolean =
        diagnosticLease === lease && !diagnosticCancelled

    @Synchronized fun cancelDiagnostics(lease: DiagnosticLease): Boolean {
        if (diagnosticLease !== lease || diagnosticCancelled) return false
        diagnosticCancelled = true
        return true
    }

    @Synchronized fun finishDiagnostics(lease: DiagnosticLease): Boolean {
        if (diagnosticLease !== lease) return false
        diagnosticLease = null
        diagnosticCancelled = false
        return true
    }

    @Synchronized fun claimPrimary(): Boolean {
        if (!idle() || primary.value || diagnosticLease != null) return false
        if (consentReservation != null) consentInvalidated = true
        primaryImportGeneration++
        primary.value = true
        return true
    }

    @Synchronized fun releasePrimary() { primary.value = false }

    fun begin(
        profile: Profile, revision: Long = -1L, rules: HybridRules = HybridRules(),
        consent: ConsentReservation? = null,
    ): Long = queue(TunnelRequest(profile, rules = rules), revision, consent)

    fun beginAuto(
        revision: Long, extended: Boolean, rules: HybridRules = HybridRules(),
        consent: ConsentReservation? = null,
    ): Long = queue(TunnelRequest(null, extended, rules), revision, consent)

    @Synchronized private fun queue(request: TunnelRequest, revision: Long, consent: ConsentReservation?): Long {
        check(!primary.value && idle() && diagnosticLease == null && consentReservation === consent &&
            (consent == null || !consentInvalidated))
        consentReservation = null
        sourceRevision = revision
        pending = request
        fault.value = null
        hybrid.value = request.routing.enabled
        current.value = request.profile
        progress.value = AutoProgress(if (request.profile == null) AutoStage.ANALYZING else AutoStage.IDLE)
        status.value = LabState.STARTING
        return ++next
    }

    @Synchronized fun takeRequest(id: Long, cancel: () -> Unit): TunnelRequest? {
        if (id != next || state.value != LabState.STARTING) return null
        val profile = pending ?: return null
        pending = null
        cancelActive = cancel
        return profile
    }

    @Synchronized fun publish(id: Long, value: AutoProgress): Boolean {
        if (id != next || pending != null || idle() || state.value == LabState.STOPPING) return false
        if (value.stage == AutoStage.CONNECTED && state.value != LabState.RUNNING) return false
        current.value = value.profile
        progress.value = value
        return true
    }

    @Synchronized fun acceptRevision(id: Long, revision: Long) {
        if (id == next && state.value in setOf(LabState.STARTING, LabState.RUNNING)) sourceRevision = revision
    }

    @Synchronized fun running(id: Long): Boolean {
        if (id != next || state.value != LabState.STARTING || pending != null) return false
        status.value = LabState.RUNNING
        return true
    }

    @Synchronized fun requestStop(): Boolean {
        if (state.value != LabState.STARTING && state.value != LabState.RUNNING) return false
        // Do not call stopService on a queued startForegroundService request.
        // Its stale intent still needs to acknowledge the Android foreground start.
        val started = pending == null
        fault.value = null
        if (!started) hybrid.value = false
        status.value = if (started) LabState.STOPPING else LabState.IDLE
        progress.value = AutoProgress(AutoStage.IDLE)
        current.value = null
        pending = null
        // Android can keep the service bound until the TUN itself is closed.
        cancelActive?.invoke()
        cancelActive = null
        return started
    }

    @Synchronized fun finish(id: Long, failed: Boolean) {
        if (id != next || idle()) return
        hybrid.value = false
        fault.value = null
        cancelActive = null
        pending = null
        current.value = null
        if (progress.value.stage != AutoStage.IDLE) {
            progress.value = when (progress.value.stage) {
                AutoStage.EXHAUSTED, AutoStage.PORTAL, AutoStage.ERROR -> progress.value.copy(profile = null, holdingRoute = false)
                else -> AutoProgress(AutoStage.ERROR)
            }
        }
        status.value = if (failed && state.value != LabState.STOPPING) LabState.ERROR else LabState.IDLE
    }

    private val fault = MutableStateFlow<HybridFault?>(null)
    val hybridFault = fault.asStateFlow()

    @Synchronized fun hold(id: Long, reason: HybridFault): Boolean {
        if (id != next || !hybrid.value || pending != null ||
            state.value !in setOf(LabState.STARTING, LabState.RUNNING)) return false
        fault.value = reason
        progress.value = AutoProgress(AutoStage.IDLE)
        status.value = LabState.RUNNING
        return true
    }
}

object XrayEngine {
    internal val sessions = SessionGate()
    internal val live = MutableStateFlow(LiveState.IDLE)
    val health = live.asStateFlow()
    internal val rechecks = MutableStateFlow(0L)

    internal fun requestHealthCheck() {
        rechecks.update { it + 1 }
    }
    val state = sessions.state
    val hybridActive = sessions.hybridActive
    internal val auto = sessions.auto
    internal val currentProfile = sessions.currentProfile
    private val verifiedSince = MutableStateFlow(0L)
    internal val connectedAt = verifiedSince.asStateFlow()

    internal fun markLive(value: LiveState) {
        when (value) {
            LiveState.VERIFIED -> if (verifiedSince.value == 0L) verifiedSince.value = SystemClock.elapsedRealtime()
            LiveState.CHECKING -> Unit
            else -> verifiedSince.value = 0L
        }
        live.value = value
    }
    internal val nativeAccess = Mutex()

    fun claimPrimaryVpn() = sessions.claimPrimary()
    fun releasePrimaryVpn() = sessions.releasePrimary()

    fun vpnActive(context: Context): Boolean {
        if (sessions.primaryState.value) return true
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return true
        val network = cm.activeNetwork ?: return false
        return cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != false
    }

    private fun resolve(cm: ConnectivityManager, network: Network, profile: Profile): String =
        publicServer(network.getAllByName(profile.host).asList(), cm.translationPrefix(network))

    @Volatile private var logSink: ((String) -> Unit)? = null

    fun setDiagnosticSink(sink: (String) -> Unit) { logSink = sink }

    internal suspend fun check(
        context: Context, profile: Profile, expectedPath: CheckPath? = null,
    ): ProbeResult = withContext(Dispatchers.IO) {
        val started = SystemClock.elapsedRealtime()
        fun elapsed() = (SystemClock.elapsedRealtime() - started).toInt()
        var dnsMs = -1
        suspend fun perform(): ProbeResult {
            val cm = context.getSystemService(ConnectivityManager::class.java)
                ?: return ProbeResult(ProbeStage.NO_NETWORK)
            val network = cm.activeNetwork ?: return ProbeResult(ProbeStage.NO_NETWORK)
            if (expectedPath != null && cm.checkLink(network).takeIf { it.hasRoute }?.path != expectedPath) {
                return ProbeResult(ProbeStage.NETWORK_CHANGED)
            }
            fun current() = !sessions.primaryState.value && network == cm.activeNetwork && cm.physical(network)
            if (!current() || !nativeAccess.tryLock()) return ProbeResult(ProbeStage.BUSY)
            try {
                val server = try {
                    resolve(cm, network, profile)
                } catch (_: IllegalArgumentException) {
                    return ProbeResult(ProbeStage.ADDRESS)
                } catch (_: java.net.UnknownHostException) {
                    return ProbeResult(ProbeStage.DNS)
                } finally {
                    dnsMs = elapsed()
                }
                ensureActive()
                if (!current()) return ProbeResult(ProbeStage.NETWORK_CHANGED)
                val config = try {
                    profile.config(server).encodeToByteArray()
                } catch (_: IllegalArgumentException) {
                    return ProbeResult(ProbeStage.CONFIG)
                }
                val fields = IntArray(ProbeResult.FIELD_COUNT)
                val rc = try {
                    NativeBridge.open(config, -1, SocketGuard(cm, network, null), fields)
                } finally {
                    config.fill(0)
                }
                ensureActive()
                if (!current()) return ProbeResult(ProbeStage.NETWORK_CHANGED)
                return ProbeResult.decode(rc, fields, if (':' in server) 6 else 4)
            } finally {
                nativeAccess.unlock()
            }
        }
        val outcome = try {
            perform()
        } catch (e: CancellationException) {
            throw e
        } catch (_: LinkageError) {
            ProbeResult(ProbeStage.NATIVE)
        } catch (_: Exception) {
            ProbeResult(ProbeStage.NATIVE)
        }
        val result = outcome.copy(dnsMs = dnsMs, elapsedMs = elapsed())
        diagnostic(result.diagnostic())
        result
    }

    internal fun diagnostic(summary: String) {
        Log.i("VelaXray", summary)
        runCatching { logSink?.invoke(summary) }
    }

    internal fun start(context: Context, profile: Profile, rules: HybridRules, consent: SessionGate.ConsentReservation) {
        check(!vpnActive(context) && VpnService.prepare(context) == null)
        dispatch(context, sessions.begin(profile, SubscriptionStore(context).changes.value, rules, consent))
    }

    internal fun startAuto(
        context: Context, expectedRevision: Long, extended: Boolean, rules: HybridRules,
        consent: SessionGate.ConsentReservation,
    ) {
        check(!vpnActive(context) && VpnService.prepare(context) == null)
        check(SubscriptionStore(context).changes.value == expectedRevision)
        dispatch(context, sessions.beginAuto(expectedRevision, extended, rules, consent))
    }

    private fun dispatch(context: Context, token: Long) {
        try {
            // Profile and subscription credentials never enter an Intent.
            val start = Intent(context, LabVpnService::class.java).putExtra("session", token)
            checkNotNull(ContextCompat.startForegroundService(context, start))
        } catch (e: Exception) {
            sessions.finish(token, true)
            throw e
        }
    }

    fun stop() { sessions.requestStop() }
}
