package app.velamirel.xraylab

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.InetAddresses
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import androidx.annotation.RequiresApi
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.withLock
import java.net.InetAddress
import java.util.concurrent.FutureTask
import kotlin.coroutines.resume

/** Independent, explicitly requested session. Never restarts a VPN on boot or after revocation. */
class LabVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val main = Handler(Looper.getMainLooper())
    @Volatile private var activeSession: Job? = null
    private var lastStart = 0

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStart = startId
        if (activeSession != null) return START_NOT_STICKY
        val id = intent?.getLongExtra("session", 0L) ?: 0L
        try {
            foreground()
        } catch (_: Exception) {
            XrayEngine.sessions.finish(id, true)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val session = Job(scope.coroutineContext[Job])
        val request = XrayEngine.sessions.takeRequest(id) { session.cancel() }
        if (request == null) {
            session.cancel()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        activeSession = session
        val job = scope.launch(session) {
            XrayEngine.nativeAccess.withLock { runTunnel(id, request) }
        }
        job.invokeOnCompletion {
            // Complete stop on the service thread before allowing another start.
            // Only a user stop (STOPPING) is normal. Revocation or loss is a failure.
            session.complete()
            main.post {
                activeSession = null
                stopSelfResult(lastStart)
                XrayEngine.sessions.finish(id, true)
            }
        }
        return START_NOT_STICKY
    }

    private suspend fun runTunnel(id: Long, plan: TunnelRequest) {
        try {
            val session = currentCoroutineContext()
            val cm = checkNotNull(getSystemService(ConnectivityManager::class.java))
            val changes = PhysicalLinks(cm) {
                if (session.isActive) XrayEngine.requestHealthCheck()
            }
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.registerNetworkCallback(request, changes)
            try {
                session.ensureActive()
                val active = cm.activeNetwork?.let(cm::getNetworkCapabilities)
                check(active?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true && prepare(this) == null)
                val store = SubscriptionStore(this)
                val initial = store.activeSnapshot()
                check(initial.revision == XrayEngine.sessions.sourceRevision && initial.groups.any { it.isNotEmpty() })
                val profile = plan.profile
                var stopWorker: () -> Unit = { session.cancel() }
                val automatic = if (profile == null) {
                    AutoTunnel(this, cm, id, plan.extended, store, plan.routing) { stopWorker() }
                } else null
                if (automatic != null) {
                    if (!automatic.prepare(changes.routes)) return
                } else check(initial.groups.any { profile in it })
                session.ensureActive()
                check(prepare(this) == null && !XrayEngine.vpnActive(this))
                check(initial.revision == store.changes.value)
                check(initial.nextExpiry == null || System.currentTimeMillis() < initial.nextExpiry)
                val tun = Builder().setSession(if (plan.routing.enabled) "Vela Mirel · DPI + Xray" else "Vela Mirel · Xray")
                    .setMtu(1280)
                    .addAddress(XRAY_TUN_V4, 32)
                    .addAddress(XRAY_TUN_V6, 128)
                    .addRoute("0.0.0.0", 0)
                    .addRoute("::", 0)
                    .addDnsServer(XRAY_DNS_V4)
                    .addDnsServer(XRAY_DNS_V6)
                    .setUnderlyingNetworks(null)
                    .establish()
                // Go owns only a duplicate. Keeping the original open also keeps both
                // default routes in the VPN during loss of signal and DNS retries.
                checkNotNull(tun).use { device ->
                    keepHybridTun(plan.routing.enabled, hold = { fault ->
                        XrayEngine.markLive(LiveState.LIMITED)
                        if (!XrayEngine.sessions.hold(id, fault)) throw CancellationException("Stopped")
                        XrayEngine.diagnostic("hybrid paused reason=$fault")
                    }) {
                        val connection = currentCoroutineContext()
                        stopWorker = { connection.cancel() }
                        if (automatic != null) {
                            automatic.run(changes.routes, device.fd)
                            return@keepHybridTun
                        }
                        checkNotNull(profile)
                        val watcher = launch {
                            try {
                                observeActiveCatalog(store) { snapshot ->
                                    if (snapshot.groups.none { profile in it }) connection.cancel()
                                }
                            } catch (e: CancellationException) {
                                throw e
                            } catch (_: Exception) {
                                connection.cancel()
                            }
                        }
                        var started = false
                        try {
                            changes.routes.follow { network, isCurrent ->
                                XrayEngine.markLive(LiveState.RECONNECTING)
                                if (network == null) return@follow
                                val server = awaitPublicServer(nat64 = cm.translationPrefix(network)) {
                                    if (cm.physical(network)) network.lookup(profile.host) else emptyList()
                                }
                                if (!isCurrent()) return@follow
                                val guard = SocketGuard(cm, network, this@LabVpnService, isCurrent = isCurrent) {
                                    // A stopped TUN pump is distinct from an ordinary network loss.
                                    if (isCurrent()) connection.cancel()
                                }
                                guard.withRoutes(plan.routing, this@LabVpnService, cm, network) {
                                    val config = profile.config(server).encodeToByteArray()
                                    try {
                                        if (!isCurrent()) return@withRoutes
                                        check(NativeBridge.open(config, device.fd, guard) > 0)
                                    } finally {
                                        config.fill(0)
                                    }
                                    try {
                                        if (!isCurrent()) return@withRoutes
                                        if (!started) {
                                            if (!XrayEngine.sessions.running(id)) {
                                                connection.cancel()
                                                return@withRoutes
                                            }
                                            started = true
                                        }
                                        coroutineScope {
                                            launch {
                                                sampleVerifiedRoute(this@LabVpnService, cm, network, profile, isCurrent)
                                            }
                                            launch {
                                                XrayEngine.monitorTunnel(this@LabVpnService, profile, network, isCurrent)
                                            }
                                            awaitCancellation()
                                        }
                                    } finally {
                                        // The old monitor has joined before close and before the next open.
                                        XrayEngine.markLive(LiveState.RECONNECTING)
                                        NativeBridge.close()
                                    }
                                }
                            }
                        } finally {
                            watcher.cancel()
                        }
                    }
                }
            } finally {
                runCatching { cm.unregisterNetworkCallback(changes) }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // Report only a generic failure. Exceptions can contain a profile or server address.
        } catch (_: LinkageError) {
            // ABI not available: the enclosing use block also closes the TUN.
        } finally {
            XrayEngine.markLive(LiveState.IDLE)
        }
    }

    private fun foreground() {
        val channel = "vela_xray"
        val title = getString(R.string.xr_title)
        if (Build.VERSION.SDK_INT >= 26) {
            getSystemService(NotificationManager::class.java)?.createNotificationChannel(
                NotificationChannel(channel, title, NotificationManager.IMPORTANCE_LOW),
            )
        }
        val open = PendingIntent.getActivity(this, 132, Intent(this, XrayActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val builder = NotificationCompat.Builder(this, channel)
            .setContentTitle("Vela Mirel · $title")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(open)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
        startForeground(30132, builder.build())
        scope.launch {
            XrayEngine.auto.map { it.stage }.distinctUntilChanged().collectLatest { stage ->
                if (stage == AutoStage.IDLE) return@collectLatest
                val notification = builder.setContentText(getString(stage.stageMessageRes)).build()
                try {
                    if (androidx.core.content.ContextCompat.checkSelfPermission(this@LabVpnService,
                            android.Manifest.permission.POST_NOTIFICATIONS) == android.content.pm.PackageManager.PERMISSION_GRANTED ||
                        Build.VERSION.SDK_INT < 33) {
                        getSystemService(NotificationManager::class.java)?.notify(30132, notification)
                    }
                } catch (_: SecurityException) {
                    XrayEngine.diagnostic("auto stage=NOTIFICATION_UNAVAILABLE")
                }
            }
        }
    }

    override fun onRevoke() {
        activeSession?.cancel()
        super.onRevoke()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}

/** Once our TUN is up the default network may be the VPN itself. Track all non-VPN links. */
private class PhysicalLinks(
    private val cm: ConnectivityManager,
    validationChanged: () -> Unit,
) : ConnectivityManager.NetworkCallback() {
    val routes = TunnelNetworks<Network>(validationChanged)
    private class State {
        var caps: NetworkCapabilities? = null
        var properties: LinkProperties? = null
        var blocked = false
    }

    private val links = mutableMapOf<Network, State>()

    override fun onAvailable(network: Network) {
        val state = State()
        links[network] = state
        // Android 8+ delivers both initial snapshots after onAvailable.
        if (Build.VERSION.SDK_INT < 26) {
            state.caps = cm.getNetworkCapabilities(network)
            state.properties = cm.getLinkProperties(network)
            publish(network, state)
        }
    }

    override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
        val state = links[network] ?: return
        state.caps = networkCapabilities
        publish(network, state)
    }

    override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
        val state = links[network] ?: return
        state.properties = linkProperties
        publish(network, state)
    }

    override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
        val state = links[network] ?: return
        state.blocked = blocked
        publish(network, state)
    }

    override fun onLost(network: Network) {
        links.remove(network)
        routes.update(network, null)
    }

    private fun publish(network: Network, state: State) {
        routes.update(network, state.link())
    }

    private fun State.link(): TunnelNetworks.Link? {
        val caps = caps ?: return null
        val link = properties ?: return null
        if (blocked || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
            (Build.VERSION.SDK_INT >= 28 && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED))
        ) return null
        val defaults = link.routes.filter { it.isDefaultRoute }
        if (defaults.isEmpty()) return null
        val transport = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> TunnelNetworks.Transport.ETHERNET
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> TunnelNetworks.Transport.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> TunnelNetworks.Transport.CELLULAR
            else -> TunnelNetworks.Transport.OTHER
        }
        val path = buildSet {
            link.interfaceName?.let { add(it) }
            link.linkAddresses.forEach { add(it.toString()) }
            defaults.forEach { add(it.toString()) }
            link.dnsServers.forEach { add("dns=" + it.hostAddress) }
            if (Build.VERSION.SDK_INT >= 28) {
                add("privateDns=" + link.isPrivateDnsActive)
                link.privateDnsServerName?.let { add("dot=$it") }
            }
            add("portal=" + caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL))
            if (Build.VERSION.SDK_INT >= 30) link.nat64Prefix?.let { add(it.toString()) }
        }
        return TunnelNetworks.Link(transport, caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED), path)
    }
}

@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
private val legacyDns = Dispatchers.IO.limitedParallelism(2).asExecutor()

internal suspend fun Network.lookup(host: String, fresh: Boolean = false): List<InetAddress> {
    if (Build.VERSION.SDK_INT >= 29) {
        if (InetAddresses.isNumericAddress(host)) return listOf(InetAddresses.parseNumericAddress(host))
        return queryDns(host, fresh)
    }
    // getAllByName may ignore interruption. Bound the outstanding work and never
    // wait for a stale OS lookup to finish when stopping or switching networks.
    return suspendCancellableCoroutine { continuation ->
        val task = FutureTask<Unit> {
            continuation.resumeWith(runCatching { getAllByName(host).asList() })
        }
        continuation.invokeOnCancellation { task.cancel(true) }
        legacyDns.execute(task)
    }
}

@RequiresApi(29)
private suspend fun Network.queryDns(host: String, fresh: Boolean): List<InetAddress> =
    suspendCancellableCoroutine { continuation ->
        val signal = CancellationSignal()
        continuation.invokeOnCancellation { signal.cancel() }
        val flags = if (fresh) DnsResolver.FLAG_NO_CACHE_LOOKUP else DnsResolver.FLAG_EMPTY
        DnsResolver.getInstance().query(this, host, flags, Dispatchers.IO.asExecutor(), signal,
            object : DnsResolver.Callback<List<InetAddress>> {
                override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                    continuation.resume(if (rcode == 0) answer else emptyList())
                }

                override fun onError(error: DnsResolver.DnsException) {
                    continuation.resume(emptyList())
                }
            },
        )
    }
