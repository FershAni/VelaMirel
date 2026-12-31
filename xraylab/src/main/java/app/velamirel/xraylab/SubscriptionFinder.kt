package app.velamirel.xraylab

import android.app.Application
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun SubscriptionFinder(vm: XrayViewModel, dismiss: () -> Unit, select: (Profile) -> Unit) {
    val scope = rememberCoroutineScope()
    val catalog = vm.finderCatalog
    val session = remember(vm, catalog) { FinderSession(vm, catalog, scope) }
    val owner = LocalLifecycleOwner.current
    DisposableEffect(session) { onDispose { session.close() } }
    LaunchedEffect(session, owner) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            try {
                session.resume()
                while (true) {
                    delay(1000)
                    session.refresh()
                }
            } finally {
                session.pause()
            }
        }
    }

    val state = session.state
    var confirmation by remember(session, state.preview) { mutableStateOf<FinderPreview?>(null) }
    fun close() {
        session.close()
        dismiss()
    }
    FinderDialog(state) { action ->
        when (action) {
            FinderAction.Close -> close()
            FinderAction.Back -> if (!session.back()) close()
            FinderAction.Add -> if (session.ready(state) && state.preview?.capacity?.newSources == 1) {
                confirmation = state.preview
            }
            is FinderAction.Select -> {
                if (action.hit in state.profiles && session.ready(state, localSelection = true)) {
                    close()
                    select(action.hit.profile)
                }
            }
            else -> session.dispatch(action)
        }
    }
    confirmation?.let { approved ->
        AlertDialog(
            onDismissRequest = { confirmation = null },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text(stringResource(R.string.finder_confirm)) },
            text = { Text("${state.repo?.name.orEmpty()} · ${approved.link.title}\n\n" +
                stringResource(R.string.finder_confirm_info), Modifier.verticalScroll(rememberScrollState())) },
            confirmButton = {
                TextButton(onClick = {
                    confirmation = null
                    if (session.ready(state) && session.state.preview === approved) {
                        if (vm.addFinderSource(catalog, approved)) close() else session.unavailable()
                    }
                }) { Text(stringResource(R.string.finder_confirm_add)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmation = null }) { Text(stringResource(R.string.finder_cancel)) }
            },
        )
    }
}

private data class FinderPath(
    val network: Network?, val path: CheckPath?, val transport: TunnelNetworks.Transport?,
    val blocked: Boolean, val epoch: Long,
)

/** Only the visible dialog owns requests, drafts and evidence. Nothing is put in saved state. */
private class FinderSession(
    val vm: XrayViewModel, val catalog: SubscriptionOverview, val scope: CoroutineScope,
) {
    private val app = vm.getApplication<Application>()
    private val cm = app.getSystemService(ConnectivityManager::class.java)
    private var path: FinderPath? = null
    private var task: Job? = null
    private var indexing: Job? = null
    private var active = false
    var state by mutableStateOf(FinderState(sources = catalog.sources))
        private set

    @Suppress("DEPRECATION")
    private fun current(): FinderPath = try {
        val network = cm?.activeNetwork
        val link = network?.let { cm?.checkLink(it) }?.takeIf { it.hasRoute }
        val blocked = XrayEngine.state.value !in setOf(LabState.IDLE, LabState.ERROR) ||
            XrayEngine.vpnActive(app) || cm?.allNetworks?.any {
                cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            } == true
        FinderPath(network, link?.path, link?.category, blocked, vm.finderEpoch)
    } catch (_: RuntimeException) {
        FinderPath(null, null, null, true, vm.finderEpoch)
    }

    fun resume() {
        active = true
        refresh()
        index()
    }

    fun pause() {
        active = false
        if (state.busy) cancel(FinderError.CANCELLED)
    }

    fun close() {
        pause()
        indexing?.cancel()
    }

    fun refresh(invalidated: Boolean = false) {
        val next = current()
        if (!invalidated && next == path) return
        val changed = path != null && (state.busy || state.preview != null || state.report.results.isNotEmpty())
        path = next
        if (changed) cancel(FinderError.CHANGED)
        state = state.copy(
            network = next.transport, blocked = next.blocked, report = FinderReport(),
            preview = null, filter = FinderFilter.ALL,
        )
        if (changed) index() else filter(FinderFilter.ALL)
    }

    fun unavailable() {
        state = state.copy(error = FinderError.BUSY)
    }

    fun ready(displayed: FinderState, localSelection: Boolean = false): Boolean {
        if (!active || displayed !== state || state.busy) return false
        val before = path
        refresh()
        if (path != before || state !== displayed) return false
        if (localSelection) {
            if (!state.canSelect) return false
        } else if (!state.canCheck) return false
        if (!vm.finderCurrent(catalog)) {
            unavailable()
            return false
        }
        return true
    }

    private fun cancel(reason: FinderError) {
        task?.cancel()
        task = null
        state = state.copy(work = FinderWork.IDLE, progress = 0, total = 0, error = reason)
    }

    private fun filter(value: FinderFilter) {
        val visible = when (value) {
            FinderFilter.ALL -> state.matched
            FinderFilter.PASSED -> state.matched.filter { state.report.results[it.profile]?.passed == true }
            FinderFilter.NEW -> state.matched.filterNot { it.known }
        }
        state = state.copy(filter = value, profiles = visible)
    }

    private fun index() {
        indexing?.cancel()
        val snapshot = state
        state = state.copy(matched = emptyList(), profiles = emptyList())
        if (snapshot.tab == FinderTab.GITHUB && snapshot.preview == null) return
        indexing = scope.launch {
            val hits = withContext(Dispatchers.Default) {
                FinderIndex.list(catalog, snapshot.preview,
                    if (snapshot.tab == FinderTab.MINE) snapshot.query else "",
                    FinderFilter.ALL, snapshot.report)
            }
            ensureActive()
            state = state.copy(matched = hits)
            filter(state.filter)
        }
    }

    private fun reset(next: FinderState) {
        state = next.copy(filter = FinderFilter.ALL, error = FinderError.NONE, report = FinderReport())
        index()
    }

    fun back(): Boolean {
        when {
            state.busy -> cancel(FinderError.CANCELLED)
            state.preview != null -> reset(state.copy(preview = null))
            state.repo != null -> reset(state.copy(repo = null, links = emptyList()))
            else -> return false
        }
        return true
    }

    fun dispatch(action: FinderAction) {
        if (!active) return
        if (action == FinderAction.Cancel) {
            cancel(FinderError.CANCELLED)
            return
        }
        if (state.busy) return
        val mine = state.tab == FinderTab.MINE
        when (action) {
            is FinderAction.Tab -> if (action.tab != state.tab) {
                reset(state.copy(tab = action.tab, repo = null, links = emptyList(), preview = null))
            }
            is FinderAction.Query -> if (mine) {
                state = state.copy(query = action.text.take(128), filter = FinderFilter.ALL, error = FinderError.NONE)
                index()
            } else if (state.repo == null) {
                reset(state.copy(publicQuery = action.text.take(128), repos = emptyList(), searched = false))
            }
            is FinderAction.Filter -> filter(action.filter)
            is FinderAction.Order -> if (!mine && state.repo == null) {
                reset(state.copy(order = action.order, repos = emptyList(), searched = false))
            }
            FinderAction.Search -> if (!mine && state.repo == null) run(FinderWork.SEARCH) { http, _ ->
                val json = http.metadata(FinderGithub.search(state.publicQuery, state.order))
                val repos = withContext(Dispatchers.Default) { FinderGithub.parse(json) }
                state.copy(repos = repos, searched = true)
            }
            is FinderAction.Open -> if (!mine && state.repo == null && action.repo in state.repos) {
                run(FinderWork.LINKS) { http, _ ->
                    val text = http.metadata(FinderGithub.readme(action.repo), raw = true)
                    val links = withContext(Dispatchers.Default) { FinderGithub.links(action.repo, text) }
                    if (links.isEmpty()) throw FinderException(FinderError.NO_LINKS)
                    state.copy(repo = action.repo, links = links)
                }
            }
            is FinderAction.Preview -> if (!mine && state.preview == null && action.link in state.links) {
                run(FinderWork.PREVIEW) { http, _ ->
                    val feed = http.preview(action.link)
                    val preview = withContext(Dispatchers.Default) {
                        buildFinderPreview(catalog, action.link, feed, System.currentTimeMillis())
                    }
                    state.copy(preview = preview)
                }
            }
            FinderAction.Check -> if (state.matched.isNotEmpty()) check()
            else -> Unit
        }
    }

    private fun check() {
        val expectedPath = path?.path ?: return
        val previous = state.report.results
        val matches = state.matched.map { it.profile }
        val pending = matches.filterNot { it in previous }
        val batch = pending.ifEmpty { matches }.take(CATALOG_DIAGNOSTIC_LIMIT)
        run(FinderWork.CHECK, batch.size) { http, valid ->
            val result = checkFinderProfiles(XrayEngine.sessions, batch, valid, http::direct,
                probe = { XrayEngine.check(app, it, expectedPath) },
                progress = { state = state.copy(progress = it) },
            )
            val retained = when {
                result.direct != state.report.direct -> emptyMap()
                pending.isEmpty() -> previous - matches.toSet()
                else -> previous
            }
            state.copy(report = result.copy(results = retained + result.results))
        }
    }

    private fun run(
        work: FinderWork, total: Int = 0,
        request: suspend (FinderHttp, () -> Boolean) -> FinderState,
    ) {
        if (!ready(state)) return
        val start = path ?: return
        val network = start.network ?: return
        state = state.copy(work = work, progress = 0, total = total, error = FinderError.NONE)
        task = scope.launch {
            fun valid() = active && vm.finderCurrent(catalog) && start == current()
            try {
                val result = request(FinderHttp(network), ::valid)
                ensureActive()
                if (!valid()) throw FinderException(FinderError.CHANGED)
                state = result.copy(work = FinderWork.IDLE, progress = 0, total = 0)
                if (work == FinderWork.CHECK || work == FinderWork.PREVIEW) index()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                val reason = e.finderError(work)
                refresh(invalidated = reason == FinderError.CHANGED)
                if (state.busy) state = state.copy(work = FinderWork.IDLE, error = reason)
            }
        }
    }
}
