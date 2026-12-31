package app.velamirel.xraylab

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.lifecycle.ViewModel
import java.util.UUID
import androidx.lifecycle.compose.collectAsStateWithLifecycle

internal fun sharedDraft(action: String?, type: String?, readText: () -> String?): String? {
    if (action != Intent.ACTION_SEND || type != "text/plain") return null
    val text = try {
        readText()
    } catch (_: RuntimeException) {
        null
    }
    return text?.takeIf { it.length <= MAX_PASTE && it.isNotBlank() }
}

internal class SharedDraftHandoff(private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L }) {
    private data class Entry(val text: String, val at: Long)
    private val pending = LinkedHashMap<String, Entry>()

    @Synchronized fun offer(text: String): String {
        require(text.length <= MAX_PASTE && text.isNotBlank())
        val now = clockMs()
        pending.values.removeAll { now - it.at !in 0L until 30_000L }
        if (pending.size >= 8) pending.remove(pending.keys.first())
        return UUID.randomUUID().toString().also { pending[it] = Entry(text, now) }
    }

    @Synchronized fun take(id: String?): String? =
        pending.remove(id)?.takeIf { clockMs() - it.at in 0L until 30_000L }?.text
}

private val sharedDrafts = SharedDraftHandoff()

internal class SharesDraftViewModel : ViewModel() {
    var text by mutableStateOf<String?>(null)
    var opened by mutableStateOf(false)
    var requestedSources = false
}

/** Accept only explicit text; never forward a caller-controlled Intent. */
class ShareToVelaActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val incoming = intent
        setIntent(Intent())
        if (savedInstanceState == null) {
            sharedDraft(incoming.action, incoming.type) { incoming.getStringExtra(Intent.EXTRA_TEXT) }
                ?.let { startActivity(ShareDraftActivity.intent(this, sharedDrafts.offer(it))) }
        }
        finish()
    }
}

/** Stays draft-only even when a session is already running. */
class ShareDraftActivity : ComponentActivity() {
    private val vm: XrayViewModel by viewModels()
    private val held: SharesDraftViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val incoming = intent
        setIntent(Intent())
        if (savedInstanceState == null) held.text = sharedDrafts.take(incoming.getStringExtra(DRAFT))
        if (held.text == null && !held.opened) {
            finish()
            return
        }
        setContent {
            VelaImportTheme(intent) {
                val state by XrayEngine.state.collectAsStateWithLifecycle()
                val primary by XrayEngine.sessions.primaryState.collectAsStateWithLifecycle()
                val safe = state in setOf(LabState.IDLE, LabState.ERROR) && !primary
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding()
                        .verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
                        ImportBackButton(::finish)
                        if (!safe) {
                            Text(stringResource(R.string.xr_share_session_active), style = MaterialTheme.typography.bodyMedium)
                        }
                        if (!held.opened) {
                            OutlinedTextField(
                                value = held.text.orEmpty(),
                                onValueChange = { if (it.length <= MAX_PASTE) held.text = it },
                                enabled = safe,
                                label = { Text(stringResource(R.string.xr_link)) },
                                visualTransformation = PasswordVisualTransformation(),
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Button(onClick = {
                                if (canEditSession()) {
                                    vm.changeDraft(held.text.orEmpty())
                                    held.text = null
                                    held.opened = true
                                    vm.previewDraft()
                                }
                            }, enabled = safe && !held.text.isNullOrBlank()) {
                                Text(stringResource(R.string.xr_preview_action))
                            }
                        } else {
                            val editing = safe && !vm.otherVpn && vm.loaded && !vm.unreadable &&
                                !vm.busy && !vm.awaitingConsent
                            val notice = vm.notice
                            // Local skips were visible in the preview. Remote rows are known only
                            // after consent, and a successful download can still contain rejections.
                            if (notice != null && notice.failed == 0) {
                                if (held.requestedSources && notice.skipped > 0) {
                                    ManagerResult(notice)
                                    Button(onClick = ::finish) { Text(stringResource(android.R.string.ok)) }
                                } else {
                                    LaunchedEffect(notice) { finish() }
                                }
                            } else {
                                if (notice != null) ManagerResult(notice)
                                ImportPanel(vm, editing, openDocument = null, close = ::finish)
                            }
                            if (vm.message != 0) Text(stringResource(vm.message))
                            vm.pendingDocument?.let { document ->
                                val capacity = vm.capacity(document)
                                DocumentConfirmation(document, capacity, editing, dismiss = vm::dismissDocument) {
                                    if (canEditSession()) {
                                        held.requestedSources = document.batch.sources.isNotEmpty()
                                        vm.acceptDocument(capacity)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun canEditSession(): Boolean =
        XrayEngine.state.value in setOf(LabState.IDLE, LabState.ERROR) && !XrayEngine.vpnActive(this)

    internal companion object {
        private const val DRAFT = "app.velamirel.xraylab.SHARED_DRAFT"
        fun intent(context: Context, id: String): Intent =
            Intent(context, ShareDraftActivity::class.java).putExtra(DRAFT, id)
    }
}
