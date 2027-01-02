package app.velamirel.xraylab

import android.app.Application
import android.content.ContentResolver
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.provider.OpenableColumns
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

internal data class CheckTicket(val epoch: Long, val revision: Long, val network: Long?) {
    fun stillValid(current: CheckTicket, vpnActive: Boolean): Boolean =
        !vpnActive && network != null && this == current
}

internal sealed interface PendingConnection { val rules: HybridRules }

internal enum class ConsentResult(val message: Int) {
    GRANTED(0), DENIED(R.string.xr_permission_denied), FAILED(R.string.xr_permission_failed), ABANDONED(0);

    companion object {
        fun returned(visible: Boolean, allowed: Boolean) = when {
            !visible -> ABANDONED
            allowed -> GRANTED
            else -> DENIED
        }
    }
}

internal class ConsentTicket(
    private val profile: Profile, private val revision: Long, override val rules: HybridRules = HybridRules(),
) : PendingConnection {
    fun approved(allowed: Boolean, vpnActive: Boolean, current: Profile?, latest: Long): Profile? =
        profile.takeIf { allowed && !vpnActive && it == current && revision == latest }
}

/** Android consent can return after a refresh, revocation or deletion. Never widen that request. */
internal class AutoConsentTicket(
    private val revision: Long, val extended: Boolean = false, override val rules: HybridRules = HybridRules(),
) : PendingConnection {
    fun approved(allowed: Boolean, vpnActive: Boolean, latest: Long, available: Int): Long? =
        revision.takeIf { allowed && !vpnActive && latest == revision && available > 0 }
}

// Keep credentials and complete subscription links out of preferences.
internal fun Profile.catalogKey(): String = android.util.Base64.encodeToString(
    java.security.MessageDigest.getInstance("SHA-256").digest(subscriptionLink().toByteArray()),
    android.util.Base64.NO_WRAP,
)

internal fun List<Profile>.forManualSelection(transport: String?, byAddress: Boolean): List<Profile> {
    val visible = if (transport == null) this else filter { it.network == transport }
    return if (byAddress) visible.sortedWith(compareBy(Profile::host, Profile::port)) else visible
}

internal fun SubscriptionOverview.expiredSinceRead(now: Long): Boolean = nextExpiry?.let { it <= now } == true

internal fun List<SourceRow>.activeFilter(id: String?): String? =
    id?.takeIf { target -> any { it.id == target && it.enabled && it.count > 0 } }

private const val MANUAL_KEY = "manual_key"

internal fun SubscriptionStore.clearHomeCatalog(
    readPreference: (String) -> String?,
    removePreference: (String) -> Unit,
) {
    val previous = readPreference(MANUAL_KEY)
    clear()
    // Both activities share the store. Serialize only preference changes, never catalog I/O.
    synchronized(this) {
        if (previous != null && previous == readPreference(MANUAL_KEY)) removePreference(MANUAL_KEY)
    }
}

internal class XrayViewModel(
    app: Application,
    private val store: SubscriptionStore,
    private val catalogProbe: suspend (Profile) -> ProbeResult = { XrayEngine.check(app, it) },
) : AndroidViewModel(app) {
    constructor(app: Application) : this(app, SubscriptionStore(app))
    private val settings = HybridSettings(app)
    var routing by mutableStateOf(settings.read())
        private set

    fun saveRouting(value: HybridRules): Boolean {
        if (busy || awaitingConsent || pendingDocument != null ||
            XrayEngine.state.value !in setOf(LabState.IDLE, LabState.ERROR)
        ) return false
        val next = value.snapshot() ?: return false
        if (next.enabled && getApplication<Application>() !is HybridDpiHost) return false
        settings.write(next)
        clearStartFailure()
        routing = next
        invalidate()
        return true
    }
    private val cm = app.getSystemService(ConnectivityManager::class.java)
    private var epoch = 0L
    private var revision by mutableStateOf(-1L)
    private var pending: PendingConnection? = null
    private var consentReservation: SessionGate.ConsentReservation? = null
    var profiles by mutableStateOf(emptyList<Profile>())
        private set
    var report by mutableStateOf<ImportReport?>(null)
        private set
    var lastSuccess by mutableStateOf<ConfirmedProfile?>(null)
        private set
    var live by mutableStateOf(LiveState.IDLE)
        private set
    var selected by mutableStateOf<Profile?>(null)
        private set
    private var snapshot by mutableStateOf(SubscriptionOverview(SubscriptionCatalog()))
    private val manualKeys = ManualServerKeys<Profile>()
    var manualRowKeys by mutableStateOf(emptyMap<Profile, Long>())
        private set
    private val expiryWake = Channel<Unit>(Channel.CONFLATED)
    private var finderVersion = -1L
    val finderCatalog get() = snapshot
    val finderEpoch get() = epoch

    fun finderCurrent(view: SubscriptionOverview) =
        snapshot === view && loaded && !unreadable && !busy && !awaitingConsent && pendingDocument == null &&
            revision == store.changes.value && finderVersion == store.catalogChanges.value &&
            !view.expiredSinceRead(System.currentTimeMillis())

    // Public discovery has its own confirmation. Never overwrite an unfinished manual import.
    fun addFinderSource(view: SubscriptionOverview, approved: FinderPreview): Boolean {
        if (!finderCurrent(view) || XrayEngine.vpnActive(getApplication()) ||
            XrayEngine.state.value !in setOf(LabState.IDLE, LabState.ERROR) ||
            approved.capacity.newSources != 1 || view.plan(approved.document.batch) != approved.capacity
        ) return false
        runTask(R.string.xr_import_error) {
            notice = runInterruptible(Dispatchers.IO) {
                store.importTxt(approved.document.batch, approved = approved.capacity)
            }
        }
        return true
    }

    val sources get() = snapshot.sources
    val loaded get() = revision >= 0L
    val uniqueCount get() = snapshot.profiles.size
    private val homePrefs = app.getSharedPreferences("xray-home", android.content.Context.MODE_PRIVATE)
    var homeAutomatic by mutableStateOf(homePrefs.getBoolean("automatic", true))
        private set
    var manualServer by mutableStateOf<Profile?>(null)
        private set

    private val quickMeasurements = mutableStateMapOf<Profile, QuickPing>()
    val quickResults: Map<Profile, QuickPing> get() = quickMeasurements
    val quickTotal: Int get() = uniqueCount
    var quickRunning by mutableStateOf(false)
        private set
    var quickFinishedAt by mutableStateOf(0L)
        private set
    private var quickJob: Job? = null
    private var quickNetwork: Network? = null

    fun startQuickPing() {
        if (quickRunning || !canCheckCatalog() || uniqueCount == 0 ||
            finderVersion != store.catalogChanges.value || revision != store.changes.value
        ) return
        val manager = cm ?: return
        val link = manager.activeNetwork ?: return
        val catalog = snapshot
        val version = finderVersion
        @Suppress("DEPRECATION") // An excluded app may keep a physical default even while a VPN is present.
        fun current() = !XrayEngine.sessions.primaryState.value &&
            XrayEngine.state.value.let { it == LabState.IDLE || it == LabState.ERROR } &&
            store.catalogChanges.value == version && manager.activeNetwork == link && manager.physical(link) &&
            manager.allNetworks.none {
                manager.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }

        if (!current()) return
        clearQuickPing()
        quickNetwork = link
        quickRunning = true
        val job = viewModelScope.launch(start = CoroutineStart.LAZY) {
            try {
                val caps = manager.getNetworkCapabilities(link) ?: return@launch
                quickPings(
                    link, caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR), catalog.profiles,
                    // No VpnService here. Recheck the direct path on the worker before each socket.
                    protect = { current() }, nat64 = manager.translationPrefix(link),
                ) { profile, ping -> quickMeasurements[profile] = ping }
                if (current()) quickFinishedAt = System.currentTimeMillis()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                refreshNetwork()
            } finally {
                if (quickJob === coroutineContext[Job]) {
                    quickJob = null
                    quickRunning = false
                    if (quickFinishedAt == 0L) clearQuickPing()
                }
            }
        }
        quickJob = job
        job.start()
    }

    fun stopQuickPing() {
        val job = quickJob
        quickJob = null
        quickRunning = false
        job?.cancel()
    }

    private fun clearQuickPing() {
        stopQuickPing()
        quickNetwork = null
        quickMeasurements.clear()
        quickFinishedAt = 0L
    }

    val duplicates get() = snapshot.duplicates
    val sameSessionCatalog get() = revision >= 0L && revision == XrayEngine.sessions.sourceRevision
    var transports by mutableStateOf(emptyList<String>())
        private set
    var transport by mutableStateOf<String?>(null)
        private set
    var byAddress by mutableStateOf(false)
        private set
    var filterId by mutableStateOf<String?>(null)
        private set
    var pendingDocument by mutableStateOf<ProfileDocument?>(null)
        private set
    var draft by mutableStateOf(ImportDraft())
        private set
    var notice by mutableStateOf<ManagerNotice?>(null)
        private set
    var busy by mutableStateOf(false)
        private set
    var message by mutableIntStateOf(0)
        private set
    var probeResult by mutableStateOf<ProbeResult?>(null)
        private set
    var catalogDiagnostic by mutableStateOf<CatalogDiagnosticState?>(null)
        private set
    private var catalogDiagnosticJob: Job? = null
    private data class CatalogContinuation(
        val cursor: CatalogDiagnosticCursor<Profile>,
        val token: CheckTicket,
        val catalogVersion: Long,
    )
    private var catalogContinuation: CatalogContinuation? = null
    private var catalogDiagnosticVersion: Long? = null

    var checking by mutableStateOf(false)
        private set
    var awaitingConsent by mutableStateOf(false)
        private set
    val permissionRetry get() = message == R.string.xr_permission_denied || message == R.string.xr_permission_failed
    var otherVpn by mutableStateOf(false)
        private set
    var unreadable by mutableStateOf(false)
        private set

    private fun invalidate() {
        epoch++
        catalogContinuation = null
        if (catalogDiagnostic?.active == false) catalogDiagnostic = null
        probeResult = null
    }

    private val network = object : ConnectivityManager.NetworkCallback() {
        private var previousPath: Set<String>? = null
        private var previousCapabilities: Pair<Boolean, Boolean>? = null
        override fun onAvailable(network: Network) = changed()
        override fun onLost(network: Network) = changed()
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            val path = buildSet {
                linkProperties.interfaceName?.let { add(it) }
                linkProperties.linkAddresses.forEach { add(it.toString()) }
                linkProperties.routes.filter { it.isDefaultRoute }.forEach { add(it.toString()) }
                linkProperties.dnsServers.forEach { add(it.toString()) }
                if (android.os.Build.VERSION.SDK_INT >= 28) {
                    add("privateDns=" + linkProperties.isPrivateDnsActive)
                    linkProperties.privateDnsServerName?.let { add("dot=$it") }
                }
                if (android.os.Build.VERSION.SDK_INT >= 30) {
                    linkProperties.nat64Prefix?.let { add("nat64=$it") }
                }
            }
            if (previousPath != null && previousPath != path) changed()
            previousPath = path
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            val status = networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) to
                networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            if (previousCapabilities != null && previousCapabilities != status) changed()
            previousCapabilities = status
        }
        private fun changed() {
            viewModelScope.launch {
                clearQuickPing()
                invalidate()
                refreshNetwork()
            }
        }
    }

    fun refreshNetwork() {
        otherVpn = XrayEngine.vpnActive(getApplication())
        if (quickNetwork != null && (otherVpn || quickNetwork != cm?.activeNetwork)) clearQuickPing()
        if (!awaitingConsent) routing = settings.read()
        // Android uptime can pause during deep sleep. Recheck wall-clock expiry on resume.
        if (snapshot.expiredSinceRead(System.currentTimeMillis())) expiryWake.trySend(Unit)
    }

    private fun ticket() = CheckTicket(epoch, store.changes.value, cm?.activeNetwork?.networkHandle)

    fun recheckVPN() {
        if (XrayEngine.sessions.hybridFault.value == null &&
            XrayEngine.state.value.canRecheck(XrayEngine.health.value, XrayEngine.auto.value)
        ) XrayEngine.requestHealthCheck()
    }

    init {
        cm?.registerDefaultNetworkCallback(network)
        viewModelScope.launch {
            XrayEngine.state.collectLatest { state ->
                // A different entry point may have successfully started a new session.
                if (state == LabState.STARTING || state == LabState.RUNNING) {
                    clearQuickPing()
                    clearStartFailure()
                }
            }
        }
        viewModelScope.launch {
            store.reportFlow.collectLatest { report = it }
        }
        viewModelScope.launch {
            XrayEngine.live.collectLatest {
                live = it
            }
        }
        viewModelScope.launch {
            XrayEngine.sessions.primaryState.collectLatest {
                invalidate()
                refreshNetwork()
            }
        }
        viewModelScope.launch {
            store.catalogChanges.collectLatest { version ->
                clearQuickPing()
                notice = notice?.forCatalog(version)
                // Metadata-only refreshes may leave the VPN profile revision unchanged.
                // A diagnostic continuation nevertheless belongs to its original catalog view.
                if (catalogDiagnosticVersion?.let { it != version } == true) {
                    catalogContinuation = null
                    if (catalogDiagnostic?.active == false) catalogDiagnostic = null
                }
                val next = store.changes.value
                if (next != revision) {
                    clearStartFailure()
                    invalidate()
                    pending = null
                }
                while (true) {
                    val data = try {
                        withContext(Dispatchers.IO) { store.overview() }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        null
                    }
                    val savedKey = if (!homeAutomatic) homePrefs.getString(MANUAL_KEY, null) else null
                    val remembered = if (savedKey == null) null else withContext(Dispatchers.Default) {
                        data?.profiles?.firstOrNull { it.catalogKey() == savedKey }
                    }
                    if (store.catalogChanges.value != version || store.changes.value != next) return@collectLatest
                    finderVersion = version
                    snapshot = data ?: SubscriptionOverview(SubscriptionCatalog())
                    manualRowKeys = manualKeys.replace(snapshot.profiles)
                    if (!homeAutomatic && manualServer == null && remembered != null &&
                        homePrefs.getString(MANUAL_KEY, null) == savedKey
                    ) {
                        manualServer = remembered
                        selected = remembered
                    }
                    showProfiles(filterId)
                    unreadable = data == null
                    revision = next
                    val expires = data?.nextExpiry ?: break
                    withTimeoutOrNull((expires - System.currentTimeMillis()).coerceAtLeast(1L)) {
                        expiryWake.receive()
                    }
                    if (System.currentTimeMillis() >= expires) {
                        clearQuickPing()
                        clearStartFailure()
                        invalidate()
                        pending = null
                    }
                }
            }
        }
    }

    override fun onCleared() {
        clearQuickPing()
        consentReservation?.let(XrayEngine.sessions::releaseConsent)
        consentReservation = null
        pending = null
        awaitingConsent = false
        cm?.unregisterNetworkCallback(network)
        super.onCleared()
    }

    // Manual selection is an explicit choice, independent of the list's first highlighted item.

    fun chooseHomeServer(profile: Profile?) {
        if (busy || awaitingConsent || (profile != null && profile !in profiles)) return
        val key = profile?.catalogKey()
        synchronized(store) {
            if (profile != null && revision != store.changes.value) return
            homePrefs.edit().putBoolean("automatic", false).putString(MANUAL_KEY, key).apply()
        }
        clearStartFailure()
        if (profile != null) select(profile) else invalidate()
        manualServer = profile
        homeAutomatic = false
    }

    fun enableHomeAuto() {
        if (busy || awaitingConsent) return
        clearStartFailure()
        invalidate()
        manualServer = null
        homeAutomatic = true
        homePrefs.edit().putBoolean("automatic", true).remove(MANUAL_KEY).apply()
    }

    fun clearHubNotice() {
        if (!busy) {
            notice = null
            message = 0
        }
    }

    fun select(profile: Profile) {
        clearStartFailure()
        invalidate()
        selected = profile
    }

    private fun showProfiles(id: String?) {
        filterId = sources.activeFilter(id)
        val group = snapshot.profilesFor(filterId)
        transports = group.map { it.network }.distinct().sorted()
        transport = transport?.takeIf { it in transports && transports.size > 1 }
        profiles = group.forManualSelection(transport, byAddress)
        lastSuccess = snapshot.successFor(filterId)
        manualServer = manualServer?.takeIf { it in profiles }
        selected = selected?.takeIf { it in profiles } ?: profiles.firstOrNull()
    }

    fun filter(id: String?) {
        if (busy || awaitingConsent) return
        clearStartFailure()
        invalidate()
        transport = null
        showProfiles(id)
    }

    fun arrange(transport: String?, byAddress: Boolean) {
        if (busy || awaitingConsent) return
        clearStartFailure()
        invalidate()
        this.transport = transport
        this.byAddress = byAddress
        showProfiles(filterId)
    }

    private fun runTask(error: Int, block: suspend () -> Unit) {
        if (busy || awaitingConsent) return
        stopQuickPing()
        invalidate()
        message = 0
        notice = null
        busy = true
        viewModelScope.launch {
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                message = error
            } finally {
                busy = false
            }
        }
    }

    fun changeDraft(input: String) {
        if (busy || awaitingConsent || pendingDocument != null) return
        message = 0
        notice = null
        draft = ImportDraft.from(input)
    }

    fun qrDraftTicket(): QrDraftTicket? {
        if (busy || awaitingConsent || pendingDocument != null || !loaded || unreadable ||
            XrayEngine.state.value !in setOf(LabState.IDLE, LabState.ERROR) ||
            XrayEngine.vpnActive(getApplication())) return null
        return QrDraftTicket(draft, store.changes.value, XrayEngine.sessions.qrImportOwner())
    }

    fun completeQrDraft(ticket: QrDraftTicket, text: String?) {
        if (ticket != qrDraftTicket()) return
        if (text == null) message = R.string.xr_qr_unavailable
        else changeDraft(text)
    }

    fun previewDraft() = runTask(R.string.xr_import_error) {
        val text = draft.text
        if (!draft.canRead) return@runTask
        val preview = runInterruptible(Dispatchers.IO) {
            readProfileDocument(text.byteInputStream())
        }
        if (preview.kind == DocumentKind.OPEN_VPN || preview.kind == DocumentKind.HAPP_CRYPT) {
            draft = ImportDraft()
        }
        pendingDocument = preview
    }

    fun txtUnavailable() {
        message = R.string.xr_txt_unavailable
    }

    fun readDocument(uri: Uri) = runTask(R.string.xr_txt_error) {
        pendingDocument = null
        pendingDocument = runInterruptible(Dispatchers.IO) {
            require(uri.scheme == ContentResolver.SCHEME_CONTENT)
            val resolver = getApplication<Application>().contentResolver
            val extension = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                val column = it.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (column < 0 || !it.moveToFirst()) null else it.getString(column)?.substringAfterLast('.', "")
            }
            readProfileDocument(requireNotNull(resolver.openInputStream(uri)), extension.orEmpty())
        }
    }

    fun capacity(document: ProfileDocument) = snapshot.plan(document.batch)

    fun dismissDocument() {
        pendingDocument = null
    }

    fun acceptDocument(approved: ImportCapacity) = runTask(R.string.xr_import_error) {
        val document = pendingDocument ?: return@runTask
        if (unreadable) return@runTask
        pendingDocument = null
        val result = runInterruptible(Dispatchers.IO) {
            store.importTxt(document.batch, document.report, approved, document.textReasons)
        }
        notice = result
        if (result.failed == 0) draft = ImportDraft()
        transport = null
        showProfiles(null)
    }

    fun refresh() = updateSources(null)

    fun refreshOne(id: String) = updateSources(id)

    fun setSourceEnabled(id: String, enabled: Boolean) = runTask(R.string.xa_toggle_error) {
        withContext(Dispatchers.IO) { store.setEnabled(id, enabled) }
    }

    private fun updateSources(id: String?) = runTask(R.string.xr_refresh_error) {
        notice = runInterruptible(Dispatchers.IO) { store.refresh(id) }.forCatalog(store.catalogChanges.value)
    }

    fun remove(id: String) = runTask(R.string.xr_clear_error) {
        withContext(Dispatchers.IO) { store.remove(id) }
    }

    fun clear() = runTask(R.string.xr_clear_error) {
        withContext(Dispatchers.IO) {
            store.clearHomeCatalog({ homePrefs.getString(it, null) }) { homePrefs.edit().remove(it).apply() }
        }
        manualServer = null
        selected = null
        draft = ImportDraft()
        pendingDocument = null
    }

    fun probe() = runTask(R.string.xr_probe_native) {
        val profile = selected ?: return@runTask
        val token = ticket()
        refreshNetwork()
        if (otherVpn || revision != token.revision || snapshot.expiredSinceRead(System.currentTimeMillis())) return@runTask
        if (token.network == null) {
            probeResult = ProbeResult(ProbeStage.NO_NETWORK)
            return@runTask
        }
        val outcome = runProfileDiagnostic(
            gate = XrayEngine.sessions,
            stillCurrent = {
                refreshNetwork()
                token.stillValid(ticket(), otherVpn) && !snapshot.expiredSinceRead(System.currentTimeMillis())
            },
            probe = {
                checking = true
                try {
                    XrayEngine.check(getApplication(), profile)
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    ProbeResult(ProbeStage.NATIVE)
                } finally {
                    checking = false
                }
            },
        ) { result ->
            probeResult = result
            if (result.confirmed) {
                withContext(Dispatchers.IO) { store.confirm(profile, token.revision) }
            }
        }
        if (outcome == ProfileDiagnosticOutcome.BUSY && token.stillValid(ticket(), otherVpn)) {
            probeResult = ProbeResult(ProbeStage.BUSY)
        }
    }

    private fun canCheckCatalog() = !busy && !awaitingConsent && pendingDocument == null && !unreadable && loaded

    fun startCatalogDiagnostics() {
        if (!canCheckCatalog()) return
        runCatalogBatch(CatalogDiagnosticCursor.capture(profiles), ticket(), store.catalogChanges.value)
    }

    fun continueCatalogDiagnostics() {
        if (!canCheckCatalog() || catalogDiagnostic?.canContinue != true) return
        val continuation = catalogContinuation ?: return
        runCatalogBatch(continuation.cursor, continuation.token, continuation.catalogVersion)
    }

    private fun runCatalogBatch(
        cursor: CatalogDiagnosticCursor<Profile>, token: CheckTicket, catalogVersion: Long,
    ) {
        catalogContinuation = null
        catalogDiagnosticVersion = catalogVersion
        val batch = cursor.remaining
        if (batch.isEmpty()) return
        val initial = CatalogDiagnosticSummary(minOf(batch.size, CATALOG_DIAGNOSTIC_LIMIT), available = batch.size)
        fun state(stage: CatalogDiagnosticStage, summary: CatalogDiagnosticSummary = initial) =
            CatalogDiagnosticState(stage, summary, cursor.checked + summary.attempted, cursor.total)
        fun current(): Boolean {
            refreshNetwork()
            val network = cm?.activeNetwork ?: return false
            return token.stillValid(ticket(), otherVpn) && cm.physical(network) && cursor.matches(profiles) &&
                store.catalogChanges.value == catalogVersion &&
                !snapshot.expiredSinceRead(System.currentTimeMillis())
        }
        if (!current()) {
            catalogDiagnostic = CatalogDiagnosticState(CatalogDiagnosticStage.UNAVAILABLE, initial)
            return
        }
        busy = true
        checking = true
        catalogDiagnostic = state(CatalogDiagnosticStage.RUNNING)
        val job = viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                val outcome = runCatalogDiagnostics(
                    XrayEngine.sessions, batch, ::current,
                    probe = { profile ->
                        try {
                            catalogProbe(profile).confirmed
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: Exception) {
                            false
                        }
                    },
                    progress = { catalogDiagnostic = state(CatalogDiagnosticStage.RUNNING, it) },
                    publish = {
                        val next = cursor.advance(it)
                        if (next.remaining.isNotEmpty()) catalogContinuation = CatalogContinuation(next, token, catalogVersion)
                        catalogDiagnostic = state(CatalogDiagnosticStage.COMPLETE, it)
                    },
                )
                if (outcome != ProfileDiagnosticOutcome.COMPLETED) {
                    catalogDiagnostic = CatalogDiagnosticState(CatalogDiagnosticStage.UNAVAILABLE, initial)
                }
            } catch (e: CancellationException) {
                catalogDiagnostic = CatalogDiagnosticState(CatalogDiagnosticStage.CANCELLED, initial)
                throw e
            } catch (_: Exception) {
                catalogDiagnostic = CatalogDiagnosticState(CatalogDiagnosticStage.UNAVAILABLE, initial)
            } finally {
                checking = false
                busy = false
                catalogDiagnosticJob = null
            }
        }
        catalogDiagnosticJob = job.takeUnless { it.isCompleted }
    }

    fun cancelCatalogDiagnostics() {
        catalogContinuation = null
        val state = catalogDiagnostic ?: return
        if (state.stage != CatalogDiagnosticStage.RUNNING) return
        val job = catalogDiagnosticJob ?: return
        catalogDiagnostic = state.copy(stage = CatalogDiagnosticStage.STOPPING)
        // The helper owns the lease until the blocking work returns.
        job.cancel()
    }

    fun leaveCatalogDiagnostics() {
        cancelCatalogDiagnostics()
        if (catalogDiagnostic?.active == false) catalogDiagnostic = null
    }

    fun clearStartFailure() {
        if (permissionRetry || message == R.string.xr_not_started || message == R.string.hub_later ||
            message == R.string.xh_save_error) message = 0
    }

    fun startFailure(error: Int) {
        if (!awaitingConsent && !busy) message = error
    }

    fun requestConsent(automatic: Boolean, extended: Boolean, expectedRules: HybridRules = routing): Boolean {
        refreshNetwork()
        if (routing != expectedRules) return false
        stopQuickPing()
        if (busy || awaitingConsent || pendingDocument != null || otherVpn || unreadable || uniqueCount == 0 ||
            revision != store.changes.value || snapshot.expiredSinceRead(System.currentTimeMillis()) ||
            XrayEngine.state.value !in setOf(LabState.IDLE, LabState.ERROR)
        ) return false
        val request = if (automatic) AutoConsentTicket(revision, extended, routing)
            else ConsentTicket(selected ?: return false, revision, routing)
        consentReservation = XrayEngine.sessions.reserveConsent() ?: return false
        pending = request
        clearStartFailure()
        awaitingConsent = true
        return true
    }

    fun consent(result: ConsentResult) {
        if (!awaitingConsent) return
        val reservation = consentReservation ?: return
        val request = pending
        consentReservation = null
        pending = null
        awaitingConsent = false
        try {
            invalidate()
            message = 0
            refreshNetwork()
            val allowed = result == ConsentResult.GRANTED
            if (!allowed) {
                message = result.message
                return
            }
            check(!snapshot.expiredSinceRead(System.currentTimeMillis()))
            check(request?.rules == routing)
            when (request) {
                is AutoConsentTicket -> {
                    val reviewed = checkNotNull(request.approved(allowed, otherVpn, store.changes.value, uniqueCount))
                    XrayEngine.startAuto(getApplication(), reviewed, request.extended, request.rules, reservation)
                }
                is ConsentTicket -> {
                    val server = checkNotNull(request.approved(allowed, otherVpn, selected, store.changes.value))
                    XrayEngine.start(getApplication(), server, request.rules, reservation)
                }
            }
        } catch (_: Exception) {
            message = R.string.xr_not_started
        } finally {
            // Queue consumed it on a successful dispatch. Denial, stale ticket
            // and failures before queueing need to release it here instead.
            XrayEngine.sessions.releaseConsent(reservation)
        }
    }
}
