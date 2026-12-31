package app.velamirel.client.ui.screens

import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import app.velamirel.client.R
import app.velamirel.client.core.MasqueSni
import app.velamirel.client.core.NetworkModeProbe
import app.velamirel.client.core.ProbeLink
import app.velamirel.client.core.ProbeTransport
import app.velamirel.client.core.ProtocolHistory
import app.velamirel.client.core.SniChanged
import app.velamirel.client.core.SniIdentityMissing
import app.velamirel.client.core.SniLibrary
import app.velamirel.client.core.SniMatch
import app.velamirel.client.core.SniProbe
import app.velamirel.client.core.SniSearch
import app.velamirel.client.core.SniStore
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.vpn.VelaVpnService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun rememberSniPickerState(
    value: String, onSave: (String) -> Unit, close: () -> Unit,
): SniPickerState {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val onSaved by rememberUpdatedState(onSave)
    val onClose by rememberUpdatedState(close)
    val state = remember(value, context) {
        SniPickerState(context, scope, value) { name ->
            if (value != name) onSaved(name)
            onClose()
        }
    }
    val owner = LocalLifecycleOwner.current
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) { state.pause() }
    DisposableEffect(state) { onDispose { state.stop() } }
    LaunchedEffect(state) { state.load() }
    LaunchedEffect(state, owner) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            // Availability callbacks can precede Android switching its default network.
            while (isActive) {
                state.refreshLink()
                delay(1_000)
            }
        }
    }
    return state
}

/** All changes are drafts until Save. The network result never becomes the manual preference. */
internal class SniPickerState(
    private val context: Context,
    private val scope: CoroutineScope,
    private val initial: String,
    private val finish: (String) -> Unit,
) {
    private var original = SniLibrary()
    private var link by mutableStateOf<ProbeLink?>(null)
    private var pending: SniMatch? = null
    private var searchEpoch = 0L
    private var check: Job? = null
    private var resetFor by mutableStateOf<ProbeLink?>(null)
    var library by mutableStateOf(original)
        private set
    var choice by mutableStateOf<String?>(initial)
        private set
    var raw by mutableStateOf("")
        private set
    private var message by mutableStateOf("")
    private var networkNotice by mutableStateOf<Int?>(null)
    var status: String
        get() = networkNotice?.let { context.getString(it) } ?: message
        private set(value) {
            networkNotice = null
            message = value
        }
    var ready by mutableStateOf(false)
        private set
    var busy by mutableStateOf(false)
        private set
    var running by mutableStateOf(false)
        private set
    private val editable get() = ready && !running && !busy
    private val selected get() = choice ?: MasqueSni.normalizeCustom(raw)
    private fun noSpace(name: String) = name.isNotEmpty() && name !in MasqueSni.presets &&
        name !in library.custom && library.custom.size >= SniLibrary.MAX_CUSTOM
    val canSave get() = editable && selected?.let { !noSpace(it) } == true
    val network get() = when (link?.transport) {
        ProbeTransport.WIFI -> context.getString(R.string.sni_wifi)
        ProbeTransport.MOBILE -> context.getString(R.string.sni_mobile)
        else -> ""
    }
    private val draft get() = resetFor?.let {
        library.withResult(it.transport == ProbeTransport.MOBILE, "")
    } ?: library
    val saved get() = link?.let { if (it.transport == ProbeTransport.MOBILE) draft.mobile else draft.wifi }.orEmpty()

    private fun physical() = try {
        NetworkModeProbe.physical(context)?.second?.takeIf {
            it.transport == ProbeTransport.WIFI || it.transport == ProbeTransport.MOBILE
        }
    } catch (_: RuntimeException) {
        null
    }

    suspend fun load() {
        original = withContext(Dispatchers.IO) { SniStore.readOrNull(context) } ?: run {
            status = context.getString(R.string.sni_read_error)
            return
        }
        library = original
        if (initial.isNotEmpty() && initial !in MasqueSni.presets && initial !in original.custom) {
            // Keep a previous single-domain setting visible on upgrade, including a full library.
            if (MasqueSni.normalizeCustom(initial) == initial && !noSpace(initial)) {
                library = original.copy(custom = original.custom + initial)
            } else {
                raw = initial
                choice = null
            }
        }
        ready = true
    }

    suspend fun refreshLink() {
        onLink(withContext(Dispatchers.IO) { physical() })
    }

    internal fun onLink(current: ProbeLink?) {
        if (link == current) return
        networkNotice = null
        if (pending != null || running || resetFor != null) {
            stop()
            resetFor = null
            status = context.getString(R.string.sni_changed)
        }
        link = current
    }

    fun choose(name: String?) {
        if (!editable) return
        if (choice != name) {
            pending = null
            status = ""
            choice = name
        }
    }

    fun edit(text: String) {
        if (!editable) return
        raw = text
        status = if (selected?.let(::noSpace) == true) {
            context.getString(R.string.sni_full, SniLibrary.MAX_CUSTOM)
        } else ""
    }

    fun favorite(name: String) {
        if (!editable) return
        val stars = library.favorites
        library = library.copy(favorites = if (name in stars) stars - name else stars + name)
    }

    fun remove(name: String) {
        if (!editable || name !in library.custom) return
        if (choice == name) choose("")
        pending = null
        library = library.copy(custom = library.custom - name).normalized()
        status = context.getString(R.string.sni_removed, name)
    }

    fun clearResult() {
        if (!editable || choice != "") return
        val current = link ?: return
        pending = null
        resetFor = current
        status = ""
    }

    fun pause() {
        if (running || pending != null) stop()
    }

    fun stop() {
        check?.cancel()
        check = null
        pending = null
        running = false
        status = ""
    }

    fun search() {
        if (!editable || choice != "") return
        if (VelaSettingsStore.state.value.masqueEndpoint.isNotEmpty()) {
            status = context.getString(R.string.sni_custom_endpoint)
            return
        }
        status = ""
        val target = link
        if (target == null) {
            networkNotice = R.string.sni_offline
            return
        }
        pending = null
        running = true
        searchEpoch = ProtocolHistory.epoch
        check = scope.launch(start = kotlinx.coroutines.CoroutineStart.LAZY) {
            try {
                val result = SniSearch.find(
                    names = SniSearch.candidates(draft, target.transport == ProbeTransport.MOBILE),
                    isCurrent = { target == link && searchEpoch == ProtocolHistory.epoch && choice == "" },
                    progress = { i, count -> status = context.getString(R.string.sni_progress, i, count) },
                    probe = { SniProbe.measure(context, target, it) },
                )
                if (withContext(Dispatchers.IO) { physical() } != target) throw SniChanged()
                pending = result
                if (result == null) {
                    status = ""
                    networkNotice = R.string.sni_none
                } else {
                    status = context.getString(R.string.sni_found, result.domain, result.dnsMs)
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: SniIdentityMissing) {
                status = context.getString(R.string.sni_missing)
            } catch (_: SniChanged) {
                status = context.getString(R.string.sni_changed)
            } catch (_: Exception) {
                status = ""
                networkNotice = R.string.sni_search_error
            } finally {
                if (check === coroutineContext[Job]) running = false
            }
        }
        check?.start()
    }

    fun save() {
        if (!canSave) return
        val name = selected ?: return
        val target = link
        val result = pending?.takeIf { name.isEmpty() }
        val reset = resetFor
        var next = draft
        if (name.isNotEmpty() && name !in MasqueSni.presets) next = next.copy(custom = next.custom + name)
        if (result != null && target != null) {
            next = next.withResult(target.transport == ProbeTransport.MOBILE, result.domain)
        }
        val changed = next.wifi != original.wifi || next.mobile != original.mobile
        busy = true
        scope.launch {
            val stored = withContext(Dispatchers.IO) {
                if (reset != null && reset != physical()) return@withContext null
                if (result != null && (target != physical() || searchEpoch != ProtocolHistory.epoch ||
                        VelaSettingsStore.state.value.masqueEndpoint.isNotEmpty())) return@withContext null
                // Set equality alone would lose the priority after un-starring and re-starring.
                val untouched = !changed && original.favorites.toList() == next.favorites.toList() &&
                    original.custom.toList() == next.custom.toList()
                val ok = untouched || SniStore.save(context, original, next)
                if (ok && changed) {
                    ProtocolHistory.invalidatePlans()
                    if (initial.isEmpty() && name.isEmpty()) {
                        VelaVpnService.onLiveTuningChanged(context, masqueSniOnly = true)
                    }
                }
                ok
            }
            busy = false
            when (stored) {
                null -> {
                    pending = null
                    resetFor = null
                    status = context.getString(R.string.sni_changed)
                }
                false -> status = context.getString(R.string.sni_storage_error)
                true -> finish(name)
            }
        }
    }
}
