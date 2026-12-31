package app.velamirel.client.ui.screens

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import app.velamirel.client.core.PersonalWarp
import app.velamirel.client.core.PersonalWarpFile
import app.velamirel.client.core.PersonalWarpProbe
import app.velamirel.client.core.PersonalWarpState
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeUnavailable
import app.velamirel.client.core.WarpAction
import app.velamirel.client.core.WarpBlock
import app.velamirel.client.core.WarpCheck
import app.velamirel.client.core.WarpMessage
import app.velamirel.client.core.WarpProfile
import app.velamirel.client.core.WarpSample
import app.velamirel.client.core.WarpSlot
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible

@Composable
internal fun PersonalWarpCard() {
    var open by remember { mutableStateOf(false) }
    PersonalWarpEntry { open = true }
    if (!open) return

    val app = LocalContext.current.applicationContext
    val owner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val session = remember(app, scope) { WarpCardSession(app, scope) }
    val read = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) {
        session.document(WarpAction.IMPORT, it)
    }
    val write = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) {
        session.document(WarpAction.EXPORT, it)
    }
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) { session.pause() }
    LaunchedEffect(session, owner) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (isActive) {
                session.refresh()
                delay(1_000)
            }
        }
    }
    PersonalWarpPanel(session.state, onPick = session::choose) { action ->
        if (session.state.busy && !(session.state.fileBusy && action == WarpAction.CLOSE)) {
            return@PersonalWarpPanel
        }
        when (action) {
            WarpAction.CLOSE -> {
                session.close()
                open = false
            }
            WarpAction.CANCEL -> session.cancelProbe()
            WarpAction.START -> session.measure(WarpCheck.QUICK)
            WarpAction.START_FULL -> session.measure(WarpCheck.FULL)
            WarpAction.APPLY -> session.state.candidate?.let { session.save(it) }
            WarpAction.UNDO -> session.save(null)
            WarpAction.IMPORT -> session.pick(action) { read.launch(arrayOf("application/json")) }
            WarpAction.EXPORT -> session.pick(action) { write.launch("vela-warp-${it.name.lowercase()}.json") }
        }
    }
}

/** One sheet instance owns its probe and document requests. No previews survive recreation. */
private class WarpCardSession(private val app: Context, private val scope: CoroutineScope) {
    var state by mutableStateOf(PersonalWarpState())
        private set
    private var link: ProbeLink? = null
    private var probe: Job? = null
    private var fileJob: Job? = null
    private class Document(val action: WarpAction, val network: ProbeLink, val active: WarpProfile?)
    private var pending: Document? = null

    suspend fun refresh() {
        if (state.busy) return
        val before = state
        val (next, fresh) = try {
            PersonalWarp.snapshot(app)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            null to PersonalWarpState(message = WarpMessage.ERROR)
        }
        if (state !== before) return
        if (next != link || fresh.block != state.block || fresh.active != state.active || fresh.message != null) {
            val discard = state.running || state.samples.isNotEmpty() || state.candidate != null ||
                state.message == WarpMessage.CHANGED
            cancelProbe()
            link = next
            state = if (discard) fresh.copy(message = WarpMessage.CHANGED) else fresh
        } else {
            state = state.copy(liveData = fresh.liveData)
        }
    }

    fun cancelProbe() {
        if (!state.running) return
        probe?.cancel()
        finish(WarpMessage.CANCELLED)
    }

    fun pause() {
        cancelProbe()
        // Opening the system picker also pauses the activity. Its request must survive that pause.
        if (state.fileBusy && pending == null) {
            fileJob?.cancel()
            finish(WarpMessage.CANCELLED)
        }
    }

    fun close() {
        pending = null
        scope.cancel()
        finish(null)
    }

    private fun finish(message: WarpMessage?) {
        state = state.copy(
            busy = false, fileBusy = false, running = false, samples = emptyList(), candidate = null, message = message,
        )
    }

    private fun work(operation: suspend CoroutineScope.() -> Unit): Job = scope.launch {
        try {
            operation()
        } catch (cancelled: CancellationException) {
            if (isActive) finish(WarpMessage.CANCELLED)
            throw cancelled
        } catch (_: ProbeUnavailable) {
            ensureActive()
            finish(WarpMessage.CHANGED)
            refresh()
        } catch (_: Exception) {
            ensureActive()
            finish(WarpMessage.ERROR)
        }
    }

    private suspend fun validate(expected: ProbeLink) {
        val (actual, fresh) = PersonalWarp.snapshot(app)
        if (actual != expected || fresh.active != state.active || fresh.block != state.block) {
            throw ProbeUnavailable(changed = true)
        }
    }

    fun measure(plan: WarpCheck) {
        val network = link ?: return
        val slot = state.slot ?: return
        if (state.running || state.block != WarpBlock.NONE) return
        state = state.copy(running = true, check = plan, samples = emptyList(), candidate = null, message = null)
        val previous = probe
        probe = work {
            // A cancelled native call may still be unwinding its network callback.
            previous?.join()
            val samples = PersonalWarpProbe.measure(app, network, plan) { sample ->
                ensureActive()
                state = state.copy(samples = state.samples + sample)
            }
            validate(network)
            ensureActive()
            val winner = PersonalWarp.best(slot, samples, plan)
            state = state.copy(
                running = false, samples = samples, candidate = winner,
                message = if (samples.none { (it.rttMs ?: 0) > 0 }) WarpMessage.NO_REPLY else null,
            )
        }
    }

    fun choose(sample: WarpSample) {
        if (link == null) return
        val candidate = PersonalWarp.choose(state, sample) ?: return
        state = state.copy(candidate = candidate)
    }

    fun save(profile: WarpProfile?) {
        val network = link ?: return
        if (state.running || state.block != WarpBlock.NONE || (profile == null && state.active == null)) return
        state = state.copy(busy = true)
        work {
            validate(network)
            if (!PersonalWarp.save(app, network, profile)) {
                finish(WarpMessage.ERROR)
                return@work
            }
            val (next, fresh) = PersonalWarp.snapshot(app)
            link = next
            state = fresh.copy(message = when {
                next != network -> WarpMessage.CHANGED
                profile == null -> WarpMessage.RESTORED
                else -> WarpMessage.SAVED
            })
        }
    }

    // Freeze the displayed network and saved profile while the system picker owns the foreground.
    fun pick(action: WarpAction, launch: (WarpSlot) -> Unit) {
        val network = link ?: return
        val slot = state.slot ?: return
        if (state.running) return
        if (action == WarpAction.IMPORT && state.block != WarpBlock.NONE) return
        if (action == WarpAction.EXPORT && state.active == null) return
        pending = Document(action, network, state.active)
        state = state.copy(busy = true, fileBusy = true)
        try {
            launch(slot)
        } catch (_: Exception) {
            pending = null
            finish(WarpMessage.ERROR)
        }
    }

    fun document(action: WarpAction, uri: Uri?) {
        val request = pending?.takeIf { it.action == action } ?: return
        pending = null
        if (uri == null) {
            state = state.copy(busy = false, fileBusy = false)
            return
        }
        fileJob = work {
            validate(request.network)
            val imported = runInterruptible(Dispatchers.IO) {
                val authority = uri.authority?.substringAfterLast('@').orEmpty()
                require(uri.scheme == ContentResolver.SCHEME_CONTENT && authority.isNotBlank())
                require(!authority.equals("${app.packageName}.fileprovider", ignoreCase = true))
                val provider = app.packageManager.resolveContentProvider(authority, 0)
                require(provider != null && provider.applicationInfo.uid != app.applicationInfo.uid)
                ensureActive()
                if (action == WarpAction.EXPORT) {
                    val json = PersonalWarpFile.encode(checkNotNull(request.active))
                    checkNotNull(app.contentResolver.openOutputStream(uri, "wt")).use {
                        ensureActive()
                        it.write(json.encodeToByteArray())
                    }
                    null
                } else {
                    app.contentResolver.openInputStream(uri)?.use {
                        ensureActive()
                        PersonalWarpFile.read(it)
                    }
                }
            }
            validate(request.network)
            ensureActive()
            when {
                action == WarpAction.EXPORT -> state = state.copy(
                    busy = false, fileBusy = false, message = WarpMessage.EXPORTED,
                )
                imported == null || imported.slot != state.slot -> finish(WarpMessage.INVALID_FILE)
                else -> state = state.copy(
                    busy = false, fileBusy = false, samples = emptyList(),
                    candidate = imported, message = WarpMessage.IMPORTED,
                )
            }
        }
    }
}
